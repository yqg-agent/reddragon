import { detectRepoToolchains } from "./detector/toolchain-detector.js";
import { msg } from "./i18n.js";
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
  /** Structured blocking findings passed to the next incremental review round. */
  blockingFindings?: unknown[];
  /** Optional authoritative LLM cost incurred by this review round (USD). */
  costUsd?: number;
}

export interface OrchestratorContext {
  repoDir: string;
  adapterName: string;
  trustedRef?: string;
  /** Associated GitHub PR number persisted on the task for downstream MergeQueueProcessor execution. */
  prNumber?: number | null;
  policy: RiskPolicyConfig;
  store: SqliteStateStore;
  runner: AgentSandboxRunner;
  notifier: HumanNotifier;
  /** Optional sleep function for testing exponential backoff deterministically. */
  sleepFn?: (ms: number) => Promise<void>;
  /** Optional clock for deterministic testing of cumulative wall-time limits. */
  nowMs?: () => number;
  /** Optional hook invoked immediately after a task enters MERGE_QUEUE (e.g. L0 auto-merge). */
  onMergeQueueEntered?: (taskId: string, headSha: string) => Promise<void>;
  /** Optional dual-track review hook. */
  runDualReview?: (params: {
    baseSha: string;
    headSha: string;
    previousDiffBaseSha: string | null;
    previousBlockingFindings?: unknown[];
    riskLevel: RiskLevel;
    codingModel?: string;
  }) => Promise<DualReviewSummary>;
  /** Optional hook returning baseline and current test/coverage summaries. */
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
 * RedDragon v2.1 durable orchestration state machine:
 * 1. Derives all risk, path, and anti-tamper verdicts from host Git output, never sandbox result.json;
 * 2. Maintains separate budgets (infraRetries / localFixRounds / reviewFixRounds) with exponential backoff;
 * 3. Acquires path mutex locks on start and releases them on terminal/error exits;
 * 4. Persists state transitions and append-only audit events to SQLite.
 */
export class RedDragonOrchestrator {
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly nowMs: () => number;
  private readonly trustedRef: string;

  constructor(private readonly ctx: OrchestratorContext) {
    this.sleepFn = ctx.sleepFn ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.nowMs = ctx.nowMs ?? (() => Date.now());
    this.trustedRef = ctx.trustedRef ?? "origin/main";
  }

  async execute(initialTask: TaskInput): Promise<RunOutcome> {
    let task: TaskInput = structuredClone(initialTask);
    const existingTask = this.ctx.store.getTask(task.task_id);
    let infraRetries = 0;
    let localFixRounds = 0;
    let reviewFixRounds = 0;
    // Inherit prior persisted spend so rework/resume cycles cannot reset the cost circuit breaker.
    let totalCostUsd = existingTask?.actual_cost_usd ?? 0;
    let currentRisk = task.estimated_risk_level;
    let currentHeadSha = task.repo.base_sha;
    let runAttempt = task.run_attempt;
    let previousBlockingFindings: unknown[] = [];
    // Hold path locks while parked in HUMAN_GATE or MERGE_QUEUE; release only on terminal or error exits.
    let keepLocks = false;
    const observedViolations: string[] = [];
    const startedAtMs = this.nowMs();

    const maxInfra = this.ctx.policy.defaults.infra_retry_limit;
    const backoffs = this.ctx.policy.defaults.infra_backoff_seconds;
    const maxLocalFix = this.ctx.policy.defaults.local_verify_max_rounds;
    const maxReviewFix = this.ctx.policy.defaults.review_remediate_max_rounds;
    const maxTotalWallTimeSec = this.ctx.policy.defaults.max_total_wall_time_sec ?? 5400;

    const persistState = (state: WorkflowState): void => {
      this.ctx.store.upsertTask({
        task_id: task.task_id,
        repo: task.repo.name,
        pr_number: this.ctx.prNumber ?? null,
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

    // Initialize task row and acquire path mutex locks.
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
      // Deterministic toolchain detection.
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
        // Cumulative task wall-time guard prevents retry/fix loops from stretching single-run caps indefinitely.
        const elapsedSec = (this.nowMs() - startedAtMs) / 1000;
        if (maxTotalWallTimeSec > 0 && elapsedSec >= maxTotalWallTimeSec) {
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
            details: [
              msg(
                `Task exceeded cumulative wall-time cap (${Math.round(elapsedSec)}s >= ${maxTotalWallTimeSec}s)`,
                `任务累计墙钟耗时达到上限 (${Math.round(elapsedSec)}s >= ${maxTotalWallTimeSec}s)`
              ),
            ],
          });
        }

        persistState("SANDBOX_CODING");
        const execRes = await this.ctx.runner.run(this.ctx.adapterName, primaryToolchain, {
          ...task,
          run_attempt: runAttempt,
        });
        runAttempt += 1;

        // Accumulate only authoritative gateway billing facts, never sandbox self-reports.
        if (execRes.authoritativeFacts) {
          totalCostUsd += execRes.authoritativeFacts.actual_cost_usd;
        }

        // Hard cost circuit breaker: escalate immediately once authoritative spend reaches task budget.
        if (task.budgets.max_cost_usd > 0 && totalCostUsd >= task.budgets.max_cost_usd) {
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
            details: [
              msg(
                `Authoritative task spend $${totalCostUsd.toFixed(4)} reached budget cap $${task.budgets.max_cost_usd.toFixed(4)}`,
                `任务累计真实费用 $${totalCostUsd.toFixed(4)} 已达到或超过预算上限 $${task.budgets.max_cost_usd.toFixed(4)}`
              ),
            ],
            artifactDir: execRes.archivedArtifactsDir,
          });
        }

        // Exit code 40: transient infra failure -> exponential backoff retry without burning fix budgets.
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
                msg(
                  `Sandbox or model gateway failed ${infraRetries} consecutive times`,
                  `沙箱或模型网关连续故障 ${infraRetries} 次`
                ),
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

        // Exit code 20: agent explicitly requested human intervention.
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
                execRes.untrustedResult?.escalation.reason ??
                  msg("Agent explicitly requested human decision", "Agent 主动声明需要人类决策")
              ),
            ],
            artifactDir: execRes.archivedArtifactsDir,
          });
        }

        // Exit code 30: timeout, turn, or cost budget exceeded.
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
            details: [
              msg(
                "Execution exceeded time, turn, or cost budget and was terminated with artifacts preserved.",
                "执行超出时间、轮次或费用预算，已强制终止并保留现场产物。"
              ),
            ],
            artifactDir: execRes.archivedArtifactsDir,
          });
        }

        // Exit code 10: local verification failed -> consume localFixRounds and feed redacted excerpt back.
        if (execRes.exitCode === 10) {
          const excerpt = redactSecrets(execRes.logExcerpt ?? execRes.stderr.slice(0, 1000));
          // Check before incrementing so maxLocalFix=3 grants exactly 3 LOCAL_FIX rounds.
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
              details: [
                msg(
                  `Local verification failed after ${maxLocalFix} consecutive self-heal rounds`,
                  `本地验证连续 ${maxLocalFix} 轮自愈失败`
                ),
                excerpt,
              ],
              artifactDir: execRes.archivedArtifactsDir,
            });
          }
          localFixRounds += 1;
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

        // Exit code 0: ignore sandbox result.json and run independent host post-check and risk evaluation.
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

          // Empty-diff guard: exit code 0 with zero changed files must escalate instead of auto-merging.
          if (postCheck.changedFiles.length === 0) {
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
                msg(
                  "Sandbox exited 0 but the host three-dot diff found zero changed files (empty-diff guard); manual review required.",
                  "沙箱返回成功（退出码 0），但宿主机三点 Diff 未检测到任何文件改动（空 Diff 拦截），请人工核查任务目标或适配器日志。"
                ),
              ],
              artifactDir: execRes.archivedArtifactsDir,
            });
          }

          // Re-evaluate risk level using host-measured changed files, lines, and author trust.
          currentRisk = evaluateRiskLevel(
            postCheck.changedFiles,
            postCheck.totalChangedLines,
            task.initiator.trusted_author,
            this.ctx.policy
          );
          const levelPolicy = this.ctx.policy.levels[currentRisk];

          // Dual-track review stage (independent budget, incremental diff).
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
            // Accumulate optional review LLM cost before deciding whether to loop or proceed.
            if (
              typeof reviewRes.costUsd === "number" &&
              Number.isFinite(reviewRes.costUsd) &&
              reviewRes.costUsd > 0
            ) {
              totalCostUsd += reviewRes.costUsd;
            }
            if (task.budgets.max_cost_usd > 0 && totalCostUsd >= task.budgets.max_cost_usd) {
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
                details: [
                  msg(
                    `Authoritative task spend (including review) $${totalCostUsd.toFixed(4)} reached budget cap $${task.budgets.max_cost_usd.toFixed(4)}`,
                    `任务累计真实费用（含评审）$${totalCostUsd.toFixed(4)} 已达到或超过预算上限 $${task.budgets.max_cost_usd.toFixed(4)}`
                  ),
                ],
                artifactDir: execRes.archivedArtifactsDir,
              });
            }
            if (!reviewRes.passed) {
              previousBlockingFindings = reviewRes.blockingFindings ?? [];
              // Check before incrementing so maxReviewFix=3 grants exactly 3 REVIEW_FIX rounds.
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
                    msg(
                      `Dual-track review failed after ${maxReviewFix} consecutive remediation rounds`,
                      `双轨评审连续 ${maxReviewFix} 轮整改未通过`
                    ),
                    ...reviewRes.blockingMessages,
                  ],
                  artifactDir: execRes.archivedArtifactsDir,
                });
              }
              reviewFixRounds += 1;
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

          // Release check: only L0 + trusted author + auto_merge + gate_modes.l0_auto_merge === 'enforce' skips human gate.
          const canAutoMerge =
            currentRisk === "L0" &&
            task.initiator.trusted_author &&
            levelPolicy.auto_merge &&
            this.ctx.policy.gate_modes.l0_auto_merge === "enforce";

          if (!canAutoMerge) {
            persistState("HUMAN_GATE");
            keepLocks = true;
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
              summary: msg(
                `Task ${task.task_id} passed host checks and review (risk ${currentRisk}); awaiting approval.`,
                `任务 ${task.task_id} 已通过宿主机校验与评审，风险等级 ${currentRisk}，等待飞书/GitHub 审批。`
              ),
              details: [
                msg(`Changed files: ${postCheck.changedFiles.length}`, `真实改动文件数: ${postCheck.changedFiles.length}`),
                msg(`Changed lines: ${postCheck.totalChangedLines}`, `真实改动行数: ${postCheck.totalChangedLines}`),
                msg(`Commit SHA: ${currentHeadSha}`, `提交 SHA: ${currentHeadSha}`),
                msg(
                  `Required human approvals: ${Math.max(1, levelPolicy.required_human_approvals)}`,
                  `需人类审批数: ${Math.max(1, levelPolicy.required_human_approvals)}`
                ),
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
          keepLocks = true;
          this.ctx.store.appendAuditEvent(task.task_id, "ENTER_MERGE_QUEUE", {
            headSha: currentHeadSha,
            riskLevel: currentRisk,
          });
          if (this.ctx.onMergeQueueEntered) {
            await this.ctx.onMergeQueueEntered(task.task_id, currentHeadSha);
          }
          const latestState = this.ctx.store.getTask(task.task_id)?.state ?? "MERGE_QUEUE";
          return {
            finalState: latestState,
            headSha: currentHeadSha,
            riskLevel: currentRisk,
            infraRetriesUsed: infraRetries,
            localFixRoundsUsed: localFixRounds,
            reviewFixRoundsUsed: reviewFixRounds,
            observedViolations,
          };
        }

        // Unclassified exit code: conservatively escalate to human.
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
            msg(`Unexpected sandbox exit code: ${execRes.exitCode}`, `未预期的沙箱退出码: ${execRes.exitCode}`),
            redactSecrets(execRes.stderr.slice(0, 500)),
          ],
          artifactDir: execRes.archivedArtifactsDir,
        });
      }
    } finally {
      // Release locks only on terminal states or uncaught exceptions; parked states rely on approval completion or TTL expiry.
      if (!keepLocks) {
        this.ctx.store.releasePathLocks(task.task_id);
      }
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
      pr_number: this.ctx.prNumber ?? null,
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
      summary: msg(
        `Task ${params.task.task_id} escalated to human (${params.trigger})`,
        `任务 ${params.task.task_id} 触发人工升级 (${params.trigger})`
      ),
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
