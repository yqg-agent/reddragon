import type { ReliabilityRule } from "../reviewers/dual-review.js";
import { redactSecrets } from "../runner/redact.js";
import type { SqliteStateStore } from "../store/sqlite-store.js";
import type { HumanNotifier, RiskLevel } from "../types.js";

export type ReleaseEnv = "staging" | "production";

export interface HealthProbeResult {
  httpHealthy: boolean;
  smokeHealthy: boolean;
  podRestartsIn5m: number;
  oomKilled?: boolean;
  detail?: string;
}

/**
 * 可插拔发布驱动接口：
 * - MVP 默认实现面向无 K8s 灰度 / Feature Flag / APM 的 ArtifactReleaseDriver；
 * - 未来引入 Argo Rollouts / Prometheus 后可无缝替换驱动实现。
 */
export interface ReleaseDriver {
  deploy(params: {
    releaseId: string;
    env: ReleaseEnv;
    artifactDigest: string;
  }): Promise<void>;
  probe(params: {
    releaseId: string;
    env: ReleaseEnv;
  }): Promise<HealthProbeResult>;
  rollback(params: {
    releaseId: string;
    env: ReleaseEnv;
    targetDigest: string;
    reason: string;
  }): Promise<void>;
}

export interface ReleaseStartInput {
  releaseId: string;
  taskId: string;
  /** 绑定当前发布对应的主干 Commit SHA，用于飞书审批强绑定校验 */
  headSha: string;
  riskLevel: RiskLevel;
  artifactDigest: string;
  previousStableDigest: string | null;
  changedFiles: string[];
  /** Staging 观测时长（分钟） */
  stagingObserveMinutes?: number;
  /** 生产放行后观测时长（分钟） */
  prodObserveMinutes?: number;
  /** 采样间隔（毫秒，默认 30s） */
  pollIntervalMs?: number;
}

export interface EvalCaseDraft {
  id: string;
  taskId: string;
  artifactDigest: string;
  reason: string;
  status: "pending_human_label";
}

export interface ReleaseOutcome {
  status: "AWAITING_PROD_APPROVAL" | "PROMOTED" | "ROLLED_BACK";
  env: ReleaseEnv;
  rollbackReason?: string;
  evalCaseDraft?: EvalCaseDraft;
  suggestedChecklistRule?: ReliabilityRule;
}

export interface ReleaseControllerOptions {
  driver: ReleaseDriver;
  store: SqliteStateStore;
  notifier: HumanNotifier;
  sleepFn?: (ms: number) => Promise<void>;
}

/**
 * 面向“无灰度设施 / 无 APM”场景的制品发布控制器：
 * 1. 自动部署 Staging 并执行持续窗口轻量探活（HTTP 连续 3 次失败 / 冒烟连续 2 次失败 / OOM 或重启 ≥ 2 立即回滚）；
 * 2. Staging 通过后持久化挂起（AWAITING_HUMAN），等待飞书/GitHub Environment 审批；
 * 3. 通过 resumeRelease 从持久化状态恢复放行生产，回滚时自动生成 Eval 案例草案与规则草案。
 */
export class ArtifactReleaseController {
  private readonly sleepFn: (ms: number) => Promise<void>;

  constructor(private readonly opts: ReleaseControllerOptions) {
    this.sleepFn = opts.sleepFn ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  }

  /** 启动发布：自动部署并探活 Staging，成功后挂起等待生产放行 */
  async startRelease(input: ReleaseStartInput): Promise<ReleaseOutcome> {
    this.opts.store.upsertRelease({
      release_id: input.releaseId,
      task_id: input.taskId,
      risk_level: input.riskLevel,
      driver: "artifact",
      env: "staging",
      artifact_digest: input.artifactDigest,
      previous_stable_digest: input.previousStableDigest,
      status: "RUNNING",
    });

    let breach: string | null = null;
    try {
      await this.opts.driver.deploy({
        releaseId: input.releaseId,
        env: "staging",
        artifactDigest: input.artifactDigest,
      });
      const observeMin = input.stagingObserveMinutes ?? defaultStagingMinutes(input.riskLevel);
      const pollMs = input.pollIntervalMs ?? 30_000;
      breach = await this.observeWithSustainedWindow(
        input.releaseId,
        "staging",
        observeMin,
        pollMs
      );
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : String(err));
      return await this.handleRollback(input, "staging", `Staging 部署或探活异常: ${msg}`);
    }

    if (breach) {
      return await this.handleRollback(input, "staging", breach);
    }

    const observeMin = input.stagingObserveMinutes ?? defaultStagingMinutes(input.riskLevel);

    // Staging 探活全绿 -> 持久化挂起并推送飞书生产放行确认卡片
    this.opts.store.upsertRelease({
      release_id: input.releaseId,
      task_id: input.taskId,
      risk_level: input.riskLevel,
      driver: "artifact",
      env: "staging",
      artifact_digest: input.artifactDigest,
      previous_stable_digest: input.previousStableDigest,
      status: "AWAITING_HUMAN",
    });
    this.opts.store.appendAuditEvent(input.taskId, "STAGING_PROBE_PASSED", {
      releaseId: input.releaseId,
      artifactDigest: input.artifactDigest,
    });

    await this.opts.notifier.sendEscalationCard({
      taskId: input.taskId,
      riskLevel: input.riskLevel,
      trigger: "STAGE_CONFIRM_REQUIRED",
      headSha: input.headSha,
      summary: `发布 ${input.releaseId} 已通过 Staging 持续探活（${observeMin}m），请确认是否放行生产环境。`,
      details: [
        `目标制品: ${input.artifactDigest}`,
        `绑定提交: ${input.headSha.slice(0, 12)}`,
        `回滚锚点: ${input.previousStableDigest ?? "无（需 git revert）"}`,
        `风险等级: ${input.riskLevel}`,
      ],
    });

    return { status: "AWAITING_PROD_APPROVAL", env: "staging" };
  }

  /** 人工确认后从持久化状态恢复，执行生产部署与持续探活 */
  async resumeRelease(
    input: ReleaseStartInput,
    approverId: string
  ): Promise<ReleaseOutcome> {
    const persisted = this.opts.store.getRelease(input.releaseId);
    if (!persisted || persisted.status !== "AWAITING_HUMAN") {
      throw new Error(
        `发布 ${input.releaseId} 当前状态为 ${persisted?.status ?? "NOT_FOUND"}，仅 AWAITING_HUMAN 状态允许恢复生产放行。`
      );
    }

    this.opts.store.appendAuditEvent(input.taskId, "PROD_RELEASE_RESUMED", {
      releaseId: input.releaseId,
      approverId,
    });
    this.opts.store.upsertRelease({
      release_id: input.releaseId,
      task_id: input.taskId,
      risk_level: input.riskLevel,
      driver: "artifact",
      env: "production",
      artifact_digest: input.artifactDigest,
      previous_stable_digest: input.previousStableDigest,
      status: "RUNNING",
    });

    let breach: string | null = null;
    try {
      await this.opts.driver.deploy({
        releaseId: input.releaseId,
        env: "production",
        artifactDigest: input.artifactDigest,
      });
      const observeMin = input.prodObserveMinutes ?? 5;
      const pollMs = input.pollIntervalMs ?? 30_000;
      breach = await this.observeWithSustainedWindow(
        input.releaseId,
        "production",
        observeMin,
        pollMs
      );
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : String(err));
      return await this.handleRollback(input, "production", `生产部署或探活异常: ${msg}`);
    }

    if (breach) {
      return await this.handleRollback(input, "production", breach);
    }

    this.opts.store.upsertRelease({
      release_id: input.releaseId,
      task_id: input.taskId,
      risk_level: input.riskLevel,
      driver: "artifact",
      env: "production",
      artifact_digest: input.artifactDigest,
      previous_stable_digest: input.previousStableDigest,
      status: "PROMOTED",
    });
    this.opts.store.appendAuditEvent(input.taskId, "PROD_RELEASE_PROMOTED", {
      releaseId: input.releaseId,
      artifactDigest: input.artifactDigest,
    });

    return { status: "PROMOTED", env: "production" };
  }

  /**
   * 轻量持续窗口探活（防止单次毛刺误回滚）：
   * - OOMKilled 或 5 分钟内异常重启 ≥ 2 次：立即回滚；
   * - HTTP 健康检查连续 ≥ 3 次失败：回滚；
   * - 核心只读冒烟连续 ≥ 2 次失败：回滚。
   */
  private async observeWithSustainedWindow(
    releaseId: string,
    env: ReleaseEnv,
    observeMinutes: number,
    pollIntervalMs: number
  ): Promise<string | null> {
    const polls = Math.max(1, Math.ceil((observeMinutes * 60_000) / pollIntervalMs));
    let httpFailStreak = 0;
    let smokeFailStreak = 0;

    for (let i = 0; i < polls; i++) {
      const snap = await this.opts.driver.probe({ releaseId, env });
      if (snap.oomKilled) {
        return `检测到进程 OOMKilled (${env})`;
      }
      if (snap.podRestartsIn5m >= 2) {
        return `5 分钟内进程异常重启 ${snap.podRestartsIn5m} 次 (${env})`;
      }

      httpFailStreak = snap.httpHealthy ? 0 : httpFailStreak + 1;
      smokeFailStreak = snap.smokeHealthy ? 0 : smokeFailStreak + 1;

      if (httpFailStreak >= 3) {
        return `HTTP 健康检查连续 ${httpFailStreak} 次失败 (${snap.detail ?? env})`;
      }
      if (smokeFailStreak >= 2) {
        return `核心只读冒烟连续 ${smokeFailStreak} 次失败 (${snap.detail ?? env})`;
      }

      if (i < polls - 1) {
        await this.sleepFn(pollIntervalMs);
      }
    }
    return null;
  }

  private async handleRollback(
    input: ReleaseStartInput,
    env: ReleaseEnv,
    reason: string
  ): Promise<ReleaseOutcome> {
    let rollbackError: string | null = null;
    if (input.previousStableDigest) {
      try {
        await this.opts.driver.rollback({
          releaseId: input.releaseId,
          env,
          targetDigest: input.previousStableDigest,
          reason,
        });
      } catch (err) {
        rollbackError = redactSecrets(err instanceof Error ? err.message : String(err));
      }
    }

    this.opts.store.upsertRelease({
      release_id: input.releaseId,
      task_id: input.taskId,
      risk_level: input.riskLevel,
      driver: "artifact",
      env,
      artifact_digest: input.artifactDigest,
      previous_stable_digest: input.previousStableDigest,
      status: "ROLLED_BACK",
    });

    const evalCaseDraft: EvalCaseDraft = {
      id: `eval-pending-${input.taskId}`,
      taskId: input.taskId,
      artifactDigest: input.artifactDigest,
      reason,
      status: "pending_human_label",
    };

    const suggestedChecklistRule: ReliabilityRule = {
      id: `REL-AUTO-${input.taskId}`,
      title: `防范历史回滚故障 (${input.taskId})`,
      status: "observe",
      severity: "Important",
      source_incidents: [input.releaseId],
      triggers: {
        paths: input.changedFiles.length > 0 ? input.changedFiles : ["src/**"],
      },
      check: `历史发布曾在 ${env} 因“${reason}”触发回滚，请确认已补齐对应异常处理或回归测试。`,
    };

    this.opts.store.appendAuditEvent(input.taskId, "RELEASE_ROLLED_BACK", {
      releaseId: input.releaseId,
      env,
      reason,
      hasRollbackAnchor: Boolean(input.previousStableDigest),
      ...(rollbackError ? { rollbackError } : {}),
      evalCaseDraft,
    });

    await this.opts.notifier.sendEscalationCard({
      taskId: input.taskId,
      riskLevel: input.riskLevel,
      trigger: "CANARY_ROLLBACK_TRIGGERED",
      headSha: input.headSha,
      summary: rollbackError
        ? `发布 ${input.releaseId} 在 ${env} 失败且自动回滚异常，需立即人工介入！`
        : `发布 ${input.releaseId} 在 ${env} 触发自动回滚。`,
      details: [
        `回滚原因: ${reason}`,
        `回滚目标: ${input.previousStableDigest ?? "无旧制品，请立即处理自动生成的 git revert PR"}`,
        ...(rollbackError ? [`回滚执行失败: ${rollbackError}`] : []),
        `已生成待确认 Eval 案例草案: ${evalCaseDraft.id}`,
      ],
    });

    return {
      status: "ROLLED_BACK",
      env,
      rollbackReason: reason,
      evalCaseDraft,
      suggestedChecklistRule,
    };
  }
}

function defaultStagingMinutes(level: RiskLevel): number {
  if (level === "L0") return 5;
  if (level === "L1") return 10;
  return 15;
}
