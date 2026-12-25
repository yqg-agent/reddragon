import { detectRepoToolchains } from "./detector/toolchain-detector.js";
import {
  evaluateRiskLevel,
  getHostHeadSha,
  runHostPostCheck,
} from "./policy/trusted-policy.js";
import { redactSecrets } from "./runner/redact.js";
import type { SqliteStateStore } from "./store/sqlite-store.js";
import type {
  AgentSandboxRunner,
  EscalationTrigger,
  HumanNotifier,
  NormalizedTestSummary,
  RiskLevel,
  RiskPolicyConfig,
  TaskInput,
  ToolchainProfile,
  WorkflowState,
} from "./types.js";

export interface DualReviewSummary {
  passed: boolean;
  blockingMessages: string[];
  /** 结构化阻断发现，供下一轮增量复审回归核验 */
  blockingFindings?: unknown[];
}

export interface OrchestratorContext {
  repoDir: string;
  adapterName: string;
  trustedRef?: string;
  policy: RiskPolicyConfig;
  store: SqliteStateStore;
  runner: AgentSandboxRunner;
  notifier: HumanNotifier;
  /** 可选：注入休眠函数便于单测验证指数退避 */
  sleepFn?: (ms: number) => Promise<void>;
  /** 可选：双轨评审钩子（Phase 2 接入 DualReviewEngine） */
  runDualReview?: (params: {
    baseSha: string;
    headSha: string;
    previousDiffBaseSha: string | null;
    previousBlockingFindings?: unknown[];
    riskLevel: RiskLevel;
    codingModel?: string;
  }) => Promise<DualReviewSummary>;
  /** 可选：获取基线与当前测试/覆盖率指标 */
  collectTestMetrics?: (headSha: string) => Promise<{
    baseline?: NormalizedTestSummary;
    current?: NormalizedTestSummary;
  }>;
}

export interface RunOutcome {
  finalState: WorkflowState;
  headSha: string;
  riskLevel: RiskLevel;
  infraRetriesUsed: number;
  localFixRoundsUsed: number;
  reviewFixRoundsUsed: number;
  escalationTrigger?: EscalationTrigger;
  observedViolations: string[];
}

/**
 * RedDragon v2.1 持久化编排状态机：
 * 1. 所有风险、路径、防作弊裁决仅使用宿主机 Git 真实结果，绝不信任沙箱 result.json；
 * 2. 阶段独立预算（infraRetries / localFixRounds / reviewFixRounds），支持指数退避；
 * 3. 启动自动申请路径互斥锁，离开运行态时保证释放；
 * 4. 每一次关键状态迁移写入 SQLite 与 append-only 审计流水。
 */
export class RedDragonOrchestrator {
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly trustedRef: string;

  constructor(private readonly ctx: OrchestratorContext) {
    this.sleepFn = ctx.sleepFn ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.trustedRef = ctx.trustedRef ?? "origin/main";
  }

  async execute(initialTask: TaskInput): Promise<RunOutcome> {
    let task: TaskInput = structuredClone(initialTask);
    let infraRetries = 0;
    let localFixRounds = 0;
    let reviewFixRounds = 0;
    let totalCostUsd = 0;
    let currentRisk = task.estimated_risk_level;
    let currentHeadSha = task.repo.base_sha;
    let runAttempt = task.run_attempt;
    let previousBlockingFindings: unknown[] = [];
    const observedViolations: string[] = [];

    const maxInfra = this.ctx.policy.defaults.infra_retry_limit;
    const backoffs = this.ctx.policy.defaults.infra_backoff_seconds;
    const maxLocalFix = this.ctx.policy.defaults.local_verify_max_rounds;
    const maxReviewFix = this.ctx.policy.defaults.review_remediate_max_rounds;

    const persistState = (state: WorkflowState): void => {
      this.ctx.store.upsertTask({
        task_id: task.task_id,
        repo: task.repo.name,
        pr_number: null,
        state,
        risk_level: currentRisk,
        trusted_author: task.initiator.trusted_author,
        base_sha: task.repo.base_sha,
        head_sha: currentHeadSha,
        infra_retries: infraRetries,
        local_fix_rounds: localFixRounds,
        review_fix_rounds: reviewFixRounds,
        actual_cost_usd: totalCostUsd,
        locked_paths: task.constraints.allowed_paths,
      });
    };

    // 初始化任务记录并申请模块路径互斥锁
    persistState("INTAKE");
    const lockRes = this.ctx.store.acquirePathLocks(
      task.repo.name,
      task.task_id,
      task.constraints.allowed_paths
    );
    if (!lockRes.acquired) {
      this.ctx.store.appendAuditEvent(task.task_id, "LOCK_CONFLICT", lockRes.conflicts);
      persistState("REJECTED");
      return {
        finalState: "REJECTED",
        headSha: currentHeadSha,
        riskLevel: currentRisk,
        infraRetriesUsed: 0,
        localFixRoundsUsed: 0,
        reviewFixRoundsUsed: 0,
        observedViolations,
      };
    }

    try {
      // 确定性技术栈探测（自动适配不同业务仓库）
      const toolchains = detectRepoToolchains(this.ctx.repoDir, {
        trustedRef: this.trustedRef,
      });
      const primaryToolchain: ToolchainProfile = toolchains[0] ?? {
        stack: "custom",
        root_dir: ".",
        image: "rd-sandbox-base:latest",
        test_command: "",
        report_format: "unknown",
        source: "fallback",
      };
      this.ctx.store.appendAuditEvent(task.task_id, "TOOLCHAIN_DETECTED", primaryToolchain);

      while (true) {
        persistState("SANDBOX_CODING");
        const execRes = await this.ctx.runner.run(this.ctx.adapterName, primaryToolchain, {
          ...task,
          run_attempt: runAttempt,
        });
        runAttempt += 1;

        // 仅累加来自 LLM 网关的真实账本费用，不信任沙箱上报值
        if (execRes.authoritativeFacts) {
          totalCostUsd += execRes.authoritativeFacts.actual_cost_usd;
        }

        // 退出码 40：基础设施瞬时故障 -> 指数退避重试，不消耗代码修复预算
        if (execRes.exitCode === 40) {
          infraRetries += 1;
          if (infraRetries > maxInfra) {
            return await this.escalate({
              task,
              state: "ESCALATED",
              trigger: "INFRA_FAILURE",
              riskLevel: currentRisk,
              headSha: currentHeadSha,
              infraRetries,
              localFixRounds,
              reviewFixRounds,
              totalCostUsd,
              observedViolations,
              details: [
                `沙箱或模型网关连续故障 ${infraRetries} 次`,
                redactSecrets(execRes.stderr.slice(0, 500)),
              ],
              artifactDir: execRes.archivedArtifactsDir,
            });
          }
          const waitSec = backoffs[infraRetries - 1] ?? backoffs[backoffs.length - 1] ?? 10;
          this.ctx.store.appendAuditEvent(task.task_id, "INFRA_RETRY", {
            attempt: infraRetries,
            waitSec,
          });
          await this.sleepFn(waitSec * 1000);
          continue;
        }

        // 退出码 20：Agent 主动请求人类决策
        if (execRes.exitCode === 20) {
          return await this.escalate({
            task,
            state: "ESCALATED",
            trigger: "AGENT_REQUESTED_HUMAN",
            riskLevel: currentRisk,
            headSha: currentHeadSha,
            infraRetries,
            localFixRounds,
            reviewFixRounds,
            totalCostUsd,
            observedViolations,
            details: [
              redactSecrets(
                execRes.untrustedResult?.escalation.reason ?? "Agent 主动声明需要人类决策"
              ),
            ],
            artifactDir: execRes.archivedArtifactsDir,
          });
        }

        // 退出码 30：超时、超轮次或超费用预算
        if (execRes.exitCode === 30) {
          return await this.escalate({
            task,
            state: "ESCALATED",
            trigger: "BUDGET_EXCEEDED",
            riskLevel: currentRisk,
            headSha: currentHeadSha,
            infraRetries,
            localFixRounds,
            reviewFixRounds,
            totalCostUsd,
            observedViolations,
            details: ["执行超出时间、轮次或费用预算，已强制终止并保留现场产物。"],
            artifactDir: execRes.archivedArtifactsDir,
          });
        }

        // 退出码 10：本地验证未通过 -> 独立消耗 localFixRounds 并回灌脱敏日志摘要
        if (execRes.exitCode === 10) {
          localFixRounds += 1;
          const excerpt = redactSecrets(execRes.logExcerpt ?? execRes.stderr.slice(0, 1000));
          if (localFixRounds >= maxLocalFix) {
            return await this.escalate({
              task,
              state: "ESCALATED",
              trigger: "AUTO_REMEDIATE_EXHAUSTED",
              riskLevel: currentRisk,
              headSha: currentHeadSha,
              infraRetries,
              localFixRounds,
              reviewFixRounds,
              totalCostUsd,
              observedViolations,
              details: [`本地验证连续 ${maxLocalFix} 轮自愈失败`, excerpt],
              artifactDir: execRes.archivedArtifactsDir,
            });
          }
          task = {
            ...task,
            mode: "LOCAL_FIX",
            feedback_context: {
              stage: "LOCAL_FIX",
              previous_diff_base_sha: currentHeadSha,
              items: [excerpt],
              log_excerpt_path: execRes.archivedArtifactsDir ?? null,
            },
          };
          continue;
        }

        // 退出码 0：严禁信任沙箱 result.json，宿主机独立执行后置审计与风险重评
        if (execRes.exitCode === 0) {
          persistState("HOST_AUDIT");
          currentHeadSha = getHostHeadSha(this.ctx.repoDir);
          const testMetrics = this.ctx.collectTestMetrics
            ? await this.ctx.collectTestMetrics(currentHeadSha)
            : {};

          const postCheck = runHostPostCheck({
            repoDir: this.ctx.repoDir,
            baseSha: task.repo.base_sha,
            headSha: currentHeadSha,
            forbiddenPaths: task.constraints.forbidden_paths,
            policy: this.ctx.policy,
            baselineTests: testMetrics.baseline,
            currentTests: testMetrics.current,
          });
          observedViolations.push(...postCheck.observedViolations);

          if (!postCheck.ok && postCheck.violation) {
            return await this.escalate({
              task,
              state: "ESCALATED",
              trigger: postCheck.violation,
              riskLevel: currentRisk,
              headSha: currentHeadSha,
              infraRetries,
              localFixRounds,
              reviewFixRounds,
              totalCostUsd,
              observedViolations,
              details: postCheck.details,
              artifactDir: execRes.archivedArtifactsDir,
            });
          }

          // 基于宿主机真实 Diff 文件列表、行数与作者信任度重评风险等级
          currentRisk = evaluateRiskLevel(
            postCheck.changedFiles,
            postCheck.totalChangedLines,
            task.initiator.trusted_author,
            this.ctx.policy
          );
          const levelPolicy = this.ctx.policy.levels[currentRisk];

          // 双轨评审阶段（独立预算，支持增量 Diff）
          persistState("DUAL_REVIEW");
          if (this.ctx.runDualReview) {
            const reviewRes = await this.ctx.runDualReview({
              baseSha: task.repo.base_sha,
              headSha: currentHeadSha,
              previousDiffBaseSha: task.feedback_context.previous_diff_base_sha,
              previousBlockingFindings,
              riskLevel: currentRisk,
              codingModel: execRes.authoritativeFacts?.actual_coding_model,
            });
            if (!reviewRes.passed) {
              previousBlockingFindings = reviewRes.blockingFindings ?? [];
              reviewFixRounds += 1;
              if (reviewFixRounds >= maxReviewFix) {
                return await this.escalate({
                  task,
                  state: "ESCALATED",
                  trigger: "AUTO_REMEDIATE_EXHAUSTED",
                  riskLevel: currentRisk,
                  headSha: currentHeadSha,
                  infraRetries,
                  localFixRounds,
                  reviewFixRounds,
                  totalCostUsd,
                  observedViolations,
                  details: [
                    `双轨评审连续 ${maxReviewFix} 轮整改未通过`,
                    ...reviewRes.blockingMessages,
                  ],
                  artifactDir: execRes.archivedArtifactsDir,
                });
              }
              task = {
                ...task,
                mode: "REVIEW_FIX",
                feedback_context: {
                  stage: "REVIEW_FIX",
                  previous_diff_base_sha: currentHeadSha,
                  items: reviewRes.blockingMessages,
                  log_excerpt_path: null,
                },
              };
              continue;
            }
            previousBlockingFindings = [];
          }

          // 放行判定：只有 L0 + 可信作者 + auto_merge + gate_modes.l0_auto_merge === 'enforce' 才免审入队
          const canAutoMerge =
            currentRisk === "L0" &&
            task.initiator.trusted_author &&
            levelPolicy.auto_merge &&
            this.ctx.policy.gate_modes.l0_auto_merge === "enforce";

          if (!canAutoMerge) {
            persistState("HUMAN_GATE");
            this.ctx.store.appendAuditEvent(task.task_id, "APPROVAL_REQUIRED", {
              headSha: currentHeadSha,
              riskLevel: currentRisk,
              requiredApprovals: levelPolicy.required_human_approvals,
            });
            await this.ctx.notifier.sendEscalationCard({
              taskId: task.task_id,
              riskLevel: currentRisk,
              trigger: "APPROVAL_REQUIRED",
              headSha: currentHeadSha,
              summary: `任务 ${task.task_id} 已通过宿主机校验与评审，风险等级 ${currentRisk}，等待飞书/GitHub 审批。`,
              details: [
                `真实改动文件数: ${postCheck.changedFiles.length}`,
                `真实改动行数: ${postCheck.totalChangedLines}`,
                `提交 SHA: ${currentHeadSha}`,
                `需人类审批数: ${Math.max(1, levelPolicy.required_human_approvals)}`,
              ],
              artifactDir: execRes.archivedArtifactsDir,
            });
            return {
              finalState: "HUMAN_GATE",
              headSha: currentHeadSha,
              riskLevel: currentRisk,
              infraRetriesUsed: infraRetries,
              localFixRoundsUsed: localFixRounds,
              reviewFixRoundsUsed: reviewFixRounds,
              observedViolations,
            };
          }

          persistState("MERGE_QUEUE");
          this.ctx.store.appendAuditEvent(task.task_id, "ENTER_MERGE_QUEUE", {
            headSha: currentHeadSha,
            riskLevel: currentRisk,
          });
          return {
            finalState: "MERGE_QUEUE",
            headSha: currentHeadSha,
            riskLevel: currentRisk,
            infraRetriesUsed: infraRetries,
            localFixRoundsUsed: localFixRounds,
            reviewFixRoundsUsed: reviewFixRounds,
            observedViolations,
          };
        }

        // 未分类退出码：保守升级人工
        return await this.escalate({
          task,
          state: "ESCALATED",
          trigger: "INFRA_FAILURE",
          riskLevel: currentRisk,
          headSha: currentHeadSha,
          infraRetries,
          localFixRounds,
          reviewFixRounds,
          totalCostUsd,
          observedViolations,
          details: [
            `未预期的沙箱退出码: ${execRes.exitCode}`,
            redactSecrets(execRes.stderr.slice(0, 500)),
          ],
          artifactDir: execRes.archivedArtifactsDir,
        });
      }
    } finally {
      this.ctx.store.releasePathLocks(task.task_id);
    }
  }

  private async escalate(params: {
    task: TaskInput;
    state: WorkflowState;
    trigger: EscalationTrigger;
    riskLevel: RiskLevel;
    headSha: string;
    infraRetries: number;
    localFixRounds: number;
    reviewFixRounds: number;
    totalCostUsd: number;
    observedViolations: string[];
    details: string[];
    artifactDir?: string;
  }): Promise<RunOutcome> {
    this.ctx.store.upsertTask({
      task_id: params.task.task_id,
      repo: params.task.repo.name,
      pr_number: null,
      state: params.state,
      risk_level: params.riskLevel,
      trusted_author: params.task.initiator.trusted_author,
      base_sha: params.task.repo.base_sha,
      head_sha: params.headSha,
      infra_retries: params.infraRetries,
      local_fix_rounds: params.localFixRounds,
      review_fix_rounds: params.reviewFixRounds,
      actual_cost_usd: params.totalCostUsd,
      locked_paths: params.task.constraints.allowed_paths,
    });
    this.ctx.store.appendAuditEvent(params.task.task_id, "ESCALATED", {
      trigger: params.trigger,
      details: params.details,
    });
    await this.ctx.notifier.sendEscalationCard({
      taskId: params.task.task_id,
      riskLevel: params.riskLevel,
      trigger: params.trigger,
      headSha: params.headSha,
      summary: `任务 ${params.task.task_id} 触发人工升级 (${params.trigger})`,
      details: params.details,
      artifactDir: params.artifactDir,
    });
    return {
      finalState: params.state,
      headSha: params.headSha,
      riskLevel: params.riskLevel,
      infraRetriesUsed: params.infraRetries,
      localFixRoundsUsed: params.localFixRounds,
      reviewFixRoundsUsed: params.reviewFixRounds,
      escalationTrigger: params.trigger,
      observedViolations: params.observedViolations,
    };
  }
}
