import { msg } from "../i18n.js";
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
 * Pluggable release driver interface:
 * - MVP default targets environments without canary/feature-flag/APM infrastructure;
 * - Can be swapped for Argo Rollouts / Prometheus without touching controller logic.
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
  /** Main-branch commit SHA bound to this release for approval verification. */
  headSha: string;
  riskLevel: RiskLevel;
  artifactDigest: string;
  previousStableDigest: string | null;
  changedFiles: string[];
  /** Staging observation window in minutes. */
  stagingObserveMinutes?: number;
  /** Production post-release observation window in minutes. */
  prodObserveMinutes?: number;
  /** Probe polling interval in milliseconds (default 30s). */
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
 * Artifact release controller for teams without canary or APM infrastructure:
 * 1. Deploys to staging and runs a sustained-window health probe (rollback on 3 HTTP failures / 2 smoke failures / OOM or >= 2 restarts);
 * 2. Persists AWAITING_HUMAN after staging passes and waits for Feishu or GitHub approval;
 * 3. Resumes production rollout via resumeRelease and drafts eval/checklist items on rollback.
 */
export class ArtifactReleaseController {
  private readonly sleepFn: (ms: number) => Promise<void>;

  constructor(private readonly opts: ReleaseControllerOptions) {
    this.sleepFn = opts.sleepFn ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  }

  /** Starts a release: deploys and probes staging, then pauses for production approval. */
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
      const detail = redactSecrets(err instanceof Error ? err.message : String(err));
      return await this.handleRollback(
        input,
        "staging",
        msg(`Staging deploy or probe failed: ${detail}`, `Staging 部署或探活异常: ${detail}`)
      );
    }

    if (breach) {
      return await this.handleRollback(input, "staging", breach);
    }

    const observeMin = input.stagingObserveMinutes ?? defaultStagingMinutes(input.riskLevel);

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
      summary: msg(
        `Release ${input.releaseId} passed sustained staging probing (${observeMin}m). Confirm production rollout.`,
        `发布 ${input.releaseId} 已通过 Staging 持续探活（${observeMin}m），请确认是否放行生产环境。`
      ),
      details: [
        msg(`Target artifact: ${input.artifactDigest}`, `目标制品: ${input.artifactDigest}`),
        msg(`Bound commit: ${input.headSha.slice(0, 12)}`, `绑定提交: ${input.headSha.slice(0, 12)}`),
        msg(
          `Rollback anchor: ${input.previousStableDigest ?? "none (requires git revert)"}`,
          `回滚锚点: ${input.previousStableDigest ?? "无（需 git revert）"}`
        ),
        msg(`Risk level: ${input.riskLevel}`, `风险等级: ${input.riskLevel}`),
      ],
    });

    return { status: "AWAITING_PROD_APPROVAL", env: "staging" };
  }

  /** Resumes production rollout from persisted AWAITING_HUMAN state after approval. */
  async resumeRelease(
    input: ReleaseStartInput,
    approverId: string
  ): Promise<ReleaseOutcome> {
    const persisted = this.opts.store.getRelease(input.releaseId);
    if (!persisted || persisted.status !== "AWAITING_HUMAN") {
      throw new Error(
        msg(
          `Release ${input.releaseId} is in state ${persisted?.status ?? "NOT_FOUND"}; only AWAITING_HUMAN may resume production rollout.`,
          `发布 ${input.releaseId} 当前状态为 ${persisted?.status ?? "NOT_FOUND"}，仅 AWAITING_HUMAN 状态允许恢复生产放行。`
        )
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
      const detail = redactSecrets(err instanceof Error ? err.message : String(err));
      return await this.handleRollback(
        input,
        "production",
        msg(`Production deploy or probe failed: ${detail}`, `生产部署或探活异常: ${detail}`)
      );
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
   * Sustained-window probe loop (avoids rolling back on a single transient blip):
   * - OOMKilled or >= 2 restarts in 5m: immediate rollback;
   * - >= 3 consecutive HTTP failures: rollback;
   * - >= 2 consecutive read-only smoke failures: rollback.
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
        return msg(`Process OOMKilled detected (${env})`, `检测到进程 OOMKilled (${env})`);
      }
      if (snap.podRestartsIn5m >= 2) {
        return msg(
          `Process restarted ${snap.podRestartsIn5m} times within 5 minutes (${env})`,
          `5 分钟内进程异常重启 ${snap.podRestartsIn5m} 次 (${env})`
        );
      }

      httpFailStreak = snap.httpHealthy ? 0 : httpFailStreak + 1;
      smokeFailStreak = snap.smokeHealthy ? 0 : smokeFailStreak + 1;

      if (httpFailStreak >= 3) {
        return msg(
          `HTTP health check failed ${httpFailStreak} consecutive times (${snap.detail ?? env})`,
          `HTTP 健康检查连续 ${httpFailStreak} 次失败 (${snap.detail ?? env})`
        );
      }
      if (smokeFailStreak >= 2) {
        return msg(
          `Read-only smoke check failed ${smokeFailStreak} consecutive times (${snap.detail ?? env})`,
          `核心只读冒烟连续 ${smokeFailStreak} 次失败 (${snap.detail ?? env})`
        );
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
      title: msg(`Prevent historical rollback (${input.taskId})`, `防范历史回滚故障 (${input.taskId})`),
      status: "observe",
      severity: "Important",
      source_incidents: [input.releaseId],
      triggers: {
        paths: input.changedFiles.length > 0 ? input.changedFiles : ["src/**"],
      },
      check: msg(
        `A previous release rolled back in ${env} due to "${reason}". Confirm error handling or regression tests are added.`,
        `历史发布曾在 ${env} 因“${reason}”触发回滚，请确认已补齐对应异常处理或回归测试。`
      ),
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
        ? msg(
            `Release ${input.releaseId} failed in ${env} and auto-rollback errored; immediate human intervention required.`,
            `发布 ${input.releaseId} 在 ${env} 失败且自动回滚异常，需立即人工介入！`
          )
        : msg(
            `Release ${input.releaseId} triggered automatic rollback in ${env}.`,
            `发布 ${input.releaseId} 在 ${env} 触发自动回滚。`
          ),
      details: [
        msg(`Rollback reason: ${reason}`, `回滚原因: ${reason}`),
        msg(
          `Rollback target: ${input.previousStableDigest ?? "none; handle generated git revert PR immediately"}`,
          `回滚目标: ${input.previousStableDigest ?? "无旧制品，请立即处理自动生成的 git revert PR"}`
        ),
        ...(rollbackError
          ? [msg(`Rollback error: ${rollbackError}`, `回滚执行失败: ${rollbackError}`)]
          : []),
        msg(
          `Generated pending eval case draft: ${evalCaseDraft.id}`,
          `已生成待确认 Eval 案例草案: ${evalCaseDraft.id}`
        ),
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
