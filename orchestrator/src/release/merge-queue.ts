import {
  getGithubPullRequest,
  mergeGithubPullRequest,
  type GithubApiContext,
  type GithubMergeMethod,
} from "../hitl/github-pr-provider.js";
import { msg } from "../i18n.js";
import { redactSecrets } from "../runner/redact.js";
import type { SqliteStateStore } from "../store/sqlite-store.js";
import type {
  EscalationTrigger,
  GateMode,
  HumanNotifier,
  RiskPolicyConfig,
  TaskRecord,
  WorkflowState,
} from "../types.js";

export type MergeQueueOutcomeStatus =
  | "MERGED"
  | "ALREADY_MERGED"
  | "CLOSED"
  | "AWAITING_HUMAN"
  | "REWORK_REQUIRED"
  | "ESCALATED"
  | "RETRYABLE_ERROR"
  | "SKIPPED";

export interface MergeQueueOutcome {
  taskId: string;
  status: MergeQueueOutcomeStatus;
  finalState: WorkflowState;
  mergeCommitSha?: string;
  mode?: "auto_l0" | "human_approved";
  reason: string;
}

export interface MergeQueueProcessorOptions {
  /** Builds GitHub API context for a task repository (supports multi-repo queues). */
  githubCtx: GithubApiContext | ((repo: string) => GithubApiContext);
  policy: RiskPolicyConfig;
  store: SqliteStateStore;
  notifier: HumanNotifier;
  mergeMethod?: GithubMergeMethod;
  /** Optional hook invoked after a PR merges and transitions to STAGING_DEPLOY. */
  onMerged?: (params: {
    task: TaskRecord;
    mergeCommitSha: string;
    mode: "auto_l0" | "human_approved";
  }) => Promise<void>;
}

const GATE_MODE_RANK: Record<GateMode, number> = {
  off: 0,
  observe: 1,
  enforce: 2,
};

/**
 * Consumes tasks parked in MERGE_QUEUE and executes real GitHub PR merges:
 * 1. Re-validates state (must be MERGE_QUEUE), circuit-breaker status, and authorization
 *    (either L0 trusted auto-merge with enforce mode, or sufficient distinct human approvals);
 * 2. Performs live PR checks (open, non-draft, exact head SHA match) and passes `sha`
 *    to GitHub's PUT /pulls/{n}/merge endpoint to prevent TOCTOU races;
 * 3. Releases path locks on terminal/merged/escalated exits and advances to STAGING_DEPLOY;
 * 4. Routes conflicts/SHA mismatches back to REVIEW_FIX (bounded by review_remediate_max_rounds)
 *    and retries transient 429/5xx/network errors (bounded by infra_retry_limit).
 */
export class MergeQueueProcessor {
  private readonly mergeMethod: GithubMergeMethod;

  constructor(private readonly opts: MergeQueueProcessorOptions) {
    this.mergeMethod = opts.mergeMethod ?? "squash";
  }

  /** Processes all tasks currently in MERGE_QUEUE (optionally filtered by repository). */
  async drainQueue(repo?: string): Promise<MergeQueueOutcome[]> {
    const queued = this.opts.store.listTasksByState("MERGE_QUEUE", repo);
    const outcomes: MergeQueueOutcome[] = [];
    for (const task of queued) {
      outcomes.push(await this.processTask(task.task_id));
    }
    return outcomes;
  }

  /** Attempts to merge a single task in MERGE_QUEUE. */
  async processTask(taskId: string): Promise<MergeQueueOutcome> {
    const task = this.opts.store.getTask(taskId);
    if (!task) {
      return {
        taskId,
        status: "SKIPPED",
        finalState: "REJECTED",
        reason: msg(`Task not found: ${taskId}`, `未找到任务: ${taskId}`),
      };
    }

    // Hard invariant: never merge tasks outside MERGE_QUEUE (e.g. ESCALATED, HUMAN_GATE, REJECTED).
    if (task.state !== "MERGE_QUEUE") {
      this.opts.store.appendAuditEvent(task.task_id, "MERGE_SKIPPED_INVALID_STATE", {
        currentState: task.state,
      });
      return {
        taskId: task.task_id,
        status: "SKIPPED",
        finalState: task.state,
        reason: msg(
          `Task ${task.task_id} is in state ${task.state}; only MERGE_QUEUE may be merged.`,
          `任务 ${task.task_id} 当前状态为 ${task.state}，仅 MERGE_QUEUE 允许执行合并。`
        ),
      };
    }

    if (task.pr_number === null || !Number.isInteger(task.pr_number) || task.pr_number <= 0) {
      return await this.escalate(
        task,
        "INFRA_FAILURE",
        msg(
          `Task ${task.task_id} has no valid associated PR number; manual merge required.`,
          `任务 ${task.task_id} 未关联有效的 PR 编号，请人工处理合并。`
        )
      );
    }

    // Re-check authorization at merge time (defense-in-depth against stale or tampered state).
    const auth = this.evaluateMergeAuthorization(task);
    if (!auth.authorized) {
      return await this.escalate(task, auth.trigger, auth.reason);
    }

    const ctx =
      typeof this.opts.githubCtx === "function"
        ? this.opts.githubCtx(task.repo)
        : this.opts.githubCtx;

    if (!/^[^/\s]+\/[^/\s]+$/.test(ctx.repo)) {
      return await this.escalate(
        task,
        "INFRA_FAILURE",
        msg(
          `Invalid GitHub repository identifier "${ctx.repo}"; expected "owner/repo". Pass --repo or set GITHUB_REPOSITORY.`,
          `无效的 GitHub 仓库标识 "${ctx.repo}"，期望格式为 "owner/repo"。请传入 --repo 或设置 GITHUB_REPOSITORY。`
        )
      );
    }

    // Step 1: Fetch live PR state for idempotency and TOCTOU verification.
    let prRes: Awaited<ReturnType<typeof getGithubPullRequest>>;
    try {
      prRes = await getGithubPullRequest(ctx, task.pr_number);
    } catch (err) {
      const detail = redactSecrets(err instanceof Error ? err.message : String(err));
      return await this.handleTransientFailure(
        task,
        msg(`Failed to fetch PR #${task.pr_number}: ${detail}`, `拉取 PR #${task.pr_number} 失败: ${detail}`)
      );
    }

    if (!prRes.ok) {
      if (prRes.status === 429 || prRes.status >= 500) {
        return await this.handleTransientFailure(
          task,
          msg(
            `GitHub API transient error fetching PR #${task.pr_number} (HTTP ${prRes.status}): ${redactSecrets(prRes.message)}`,
            `拉取 PR #${task.pr_number} 遇瞬态异常 (HTTP ${prRes.status}): ${redactSecrets(prRes.message)}`
          )
        );
      }
      return await this.escalate(
        task,
        "INFRA_FAILURE",
        msg(
          `Failed to fetch PR #${task.pr_number} (HTTP ${prRes.status}): ${redactSecrets(prRes.message)}`,
          `拉取 PR #${task.pr_number} 失败 (HTTP ${prRes.status}): ${redactSecrets(prRes.message)}`
        )
      );
    }

    const pr = prRes.pr;

    // Idempotent handling if PR was already merged externally.
    if (pr.merged) {
      const mergeSha = pr.merge_commit_sha ?? pr.head?.sha ?? task.head_sha;
      this.opts.store.releasePathLocks(task.task_id);
      const updated = this.opts.store.upsertTask({ ...task, state: "STAGING_DEPLOY" });
      this.opts.store.appendAuditEvent(task.task_id, "PR_ALREADY_MERGED", {
        prNumber: task.pr_number,
        headSha: task.head_sha,
        mergeCommitSha: mergeSha,
        mode: auth.mode,
      });
      await this.opts.onMerged?.({ task: updated, mergeCommitSha: mergeSha, mode: auth.mode });
      return {
        taskId: task.task_id,
        status: "ALREADY_MERGED",
        finalState: "STAGING_DEPLOY",
        mergeCommitSha: mergeSha,
        mode: auth.mode,
        reason: msg(
          `PR #${task.pr_number} was already merged (${mergeSha}); advanced to STAGING_DEPLOY.`,
          `PR #${task.pr_number} 已处于合并状态 (${mergeSha})，已推进至 STAGING_DEPLOY。`
        ),
      };
    }

    // Closed without merging: release locks and mark CLOSED.
    if (pr.state === "closed") {
      this.opts.store.releasePathLocks(task.task_id);
      this.opts.store.upsertTask({ ...task, state: "CLOSED" });
      this.opts.store.appendAuditEvent(task.task_id, "PR_CLOSED_EXTERNALLY", {
        prNumber: task.pr_number,
        headSha: task.head_sha,
      });
      return {
        taskId: task.task_id,
        status: "CLOSED",
        finalState: "CLOSED",
        reason: msg(
          `PR #${task.pr_number} was closed without merging; task closed and locks released.`,
          `PR #${task.pr_number} 未合并即已关闭，已关闭任务并释放路径锁。`
        ),
      };
    }

    // Draft PRs must not be auto-merged.
    if (pr.draft) {
      this.opts.store.upsertTask({ ...task, state: "HUMAN_GATE" });
      this.opts.store.appendAuditEvent(task.task_id, "MERGE_BLOCKED_DRAFT_PR", {
        prNumber: task.pr_number,
        headSha: task.head_sha,
      });
      await this.opts.notifier.sendEscalationCard({
        taskId: task.task_id,
        riskLevel: task.risk_level,
        trigger: "APPROVAL_REQUIRED",
        headSha: task.head_sha,
        summary: msg(
          `PR #${task.pr_number} is still a draft; moved task ${task.task_id} back to HUMAN_GATE.`,
          `PR #${task.pr_number} 仍为 Draft 状态，任务 ${task.task_id} 已退回 HUMAN_GATE。`
        ),
        details: [
          msg("Mark the PR ready for review and re-approve before merging.", "请先解除 Draft 状态并重新确认后合并。"),
        ],
      });
      return {
        taskId: task.task_id,
        status: "AWAITING_HUMAN",
        finalState: "HUMAN_GATE",
        reason: msg(
          `PR #${task.pr_number} is a draft and cannot be auto-merged.`,
          `PR #${task.pr_number} 为草稿 PR，禁止自动合并。`
        ),
      };
    }

    // Strict commit SHA binding (TOCTOU guard).
    const liveHeadSha = pr.head?.sha ?? "";
    if (!liveHeadSha || liveHeadSha !== task.head_sha) {
      return await this.handleReworkOrEscalate(
        task,
        "MERGE_FAILED_SHA_MISMATCH",
        msg(
          `PR #${task.pr_number} head SHA drifted (${liveHeadSha || "unknown"} != ${task.head_sha}); previous approvals invalidated.`,
          `PR #${task.pr_number} 最新提交 SHA 发生漂移（${liveHeadSha || "unknown"} != ${task.head_sha}），旧审批已失效。`
        )
      );
    }

    if (pr.mergeable === false) {
      return await this.handleReworkOrEscalate(
        task,
        "MERGE_FAILED_CONFLICT",
        msg(
          `PR #${task.pr_number} has merge conflicts with base branch.`,
          `PR #${task.pr_number} 与目标分支存在合并冲突。`
        )
      );
    }

    // Step 2: Execute atomic merge pinned to expectedHeadSha.
    const mergeRes = await mergeGithubPullRequest({
      ctx,
      prNumber: task.pr_number,
      expectedHeadSha: task.head_sha,
      mergeMethod: this.mergeMethod,
      commitTitle: `chore(${task.task_id}): merge PR #${task.pr_number}`,
    });

    if (mergeRes.status === "merged") {
      const mergeSha = mergeRes.sha || task.head_sha;
      this.opts.store.releasePathLocks(task.task_id);
      const updated = this.opts.store.upsertTask({ ...task, state: "STAGING_DEPLOY" });
      this.opts.store.appendAuditEvent(task.task_id, "PR_MERGED", {
        prNumber: task.pr_number,
        headSha: task.head_sha,
        mergeCommitSha: mergeSha,
        mergeMethod: this.mergeMethod,
        mode: auth.mode,
      });
      await this.opts.onMerged?.({ task: updated, mergeCommitSha: mergeSha, mode: auth.mode });
      return {
        taskId: task.task_id,
        status: "MERGED",
        finalState: "STAGING_DEPLOY",
        mergeCommitSha: mergeSha,
        mode: auth.mode,
        reason: msg(
          `Merged PR #${task.pr_number} (${this.mergeMethod}) at ${mergeSha}.`,
          `已通过 ${this.mergeMethod} 合并 PR #${task.pr_number}，合并提交 ${mergeSha}。`
        ),
      };
    }

    if (mergeRes.status === "sha_mismatch") {
      return await this.handleReworkOrEscalate(
        task,
        "MERGE_FAILED_SHA_MISMATCH",
        msg(
          `GitHub rejected merge of PR #${task.pr_number} due to head SHA mismatch: ${redactSecrets(mergeRes.message)}`,
          `GitHub 因 head SHA 不一致拒绝合并 PR #${task.pr_number}：${redactSecrets(mergeRes.message)}`
        )
      );
    }

    if (mergeRes.status === "conflict") {
      return await this.handleReworkOrEscalate(
        task,
        "MERGE_FAILED_CONFLICT",
        msg(
          `GitHub rejected merge of PR #${task.pr_number} (HTTP ${mergeRes.httpStatus}): ${redactSecrets(mergeRes.message)}`,
          `GitHub 拒绝合并 PR #${task.pr_number} (HTTP ${mergeRes.httpStatus})：${redactSecrets(mergeRes.message)}`
        )
      );
    }

    if (mergeRes.status === "transient_error") {
      return await this.handleTransientFailure(
        task,
        msg(
          `Transient error merging PR #${task.pr_number} (HTTP ${mergeRes.httpStatus}): ${redactSecrets(mergeRes.message)}`,
          `合并 PR #${task.pr_number} 遇瞬态异常 (HTTP ${mergeRes.httpStatus})：${redactSecrets(mergeRes.message)}`
        )
      );
    }

    return await this.escalate(
      task,
      "INFRA_FAILURE",
      msg(
        `Permanent merge failure for PR #${task.pr_number} (HTTP ${mergeRes.httpStatus}): ${redactSecrets(mergeRes.message)}`,
        `合并 PR #${task.pr_number} 失败 (HTTP ${mergeRes.httpStatus})：${redactSecrets(mergeRes.message)}`
      )
    );
  }

  private evaluateMergeAuthorization(
    task: TaskRecord
  ):
    | { authorized: true; mode: "auto_l0" | "human_approved" }
    | { authorized: false; trigger: EscalationTrigger; reason: string } {
    const levelPolicy = this.opts.policy.levels[task.risk_level];
    const requiredApprovals = Math.max(1, levelPolicy.required_human_approvals);
    const requiredRoles = levelPolicy.approver_roles ?? [];

    // 1. Check persisted human approvals bound strictly to task.head_sha.
    const approvals = this.opts.store.listApprovedRecords(task.task_id, task.head_sha, "MERGE");
    const uniqueApprovers = new Set(approvals.map((a) => a.approver_id));
    const coveredRoles = new Set(approvals.map((a) => a.role));
    const missingRoles =
      requiredRoles.length > 0
        ? requiredRoles.filter((role) => !coveredRoles.has(role))
        : [];

    if (uniqueApprovers.size >= requiredApprovals && missingRoles.length === 0) {
      return { authorized: true, mode: "human_approved" };
    }

    // 2. Otherwise allow only L0 + trusted author + auto_merge + effective l0_auto_merge === "enforce".
    const breaker = this.opts.store.getCircuitBreakerState(task.repo);
    const policyMode = this.opts.policy.gate_modes.l0_auto_merge;
    const effectiveL0Mode: GateMode =
      breaker && GATE_MODE_RANK[breaker.l0_auto_merge_mode] < GATE_MODE_RANK[policyMode]
        ? breaker.l0_auto_merge_mode
        : policyMode;

    if (
      task.risk_level === "L0" &&
      task.trusted_author &&
      levelPolicy.auto_merge &&
      effectiveL0Mode === "enforce"
    ) {
      return { authorized: true, mode: "auto_l0" };
    }

    const trigger: EscalationTrigger =
      breaker && task.risk_level === "L0" && effectiveL0Mode !== "enforce"
        ? "CIRCUIT_BREAKER_TRIPPED"
        : "APPROVAL_REQUIRED";
    return {
      authorized: false,
      trigger,
      reason: msg(
        `Task ${task.task_id} is not authorized to merge (risk=${task.risk_level}, trusted=${task.trusted_author}, l0_auto_merge=${effectiveL0Mode}, approvals=${uniqueApprovers.size}/${requiredApprovals}).`,
        `任务 ${task.task_id} 未满足合并授权条件（risk=${task.risk_level}, trusted=${task.trusted_author}, l0_auto_merge=${effectiveL0Mode}, approvals=${uniqueApprovers.size}/${requiredApprovals}）。`
      ),
    };
  }

  private async handleReworkOrEscalate(
    task: TaskRecord,
    eventType: "MERGE_FAILED_CONFLICT" | "MERGE_FAILED_SHA_MISMATCH",
    reason: string
  ): Promise<MergeQueueOutcome> {
    const maxReviewFix = this.opts.policy.defaults.review_remediate_max_rounds;
    if (task.review_fix_rounds >= maxReviewFix) {
      return await this.escalate(
        task,
        "AUTO_REMEDIATE_EXHAUSTED",
        msg(
          `${reason} Review/merge remediation budget exhausted (${maxReviewFix}).`,
          `${reason} 评审/合并整改轮次已耗尽（${maxReviewFix}）。`
        )
      );
    }

    const nextRounds = task.review_fix_rounds + 1;
    this.opts.store.upsertTask({
      ...task,
      state: "REVIEW_FIX",
      review_fix_rounds: nextRounds,
    });
    this.opts.store.appendAuditEvent(task.task_id, eventType, {
      prNumber: task.pr_number,
      headSha: task.head_sha,
      reviewFixRounds: nextRounds,
      reason,
    });
    await this.opts.notifier.sendEscalationCard({
      taskId: task.task_id,
      riskLevel: task.risk_level,
      trigger: "APPROVAL_REQUIRED",
      headSha: task.head_sha,
      summary: msg(
        `Merge failed for task ${task.task_id}; returned to REVIEW_FIX (round ${nextRounds}/${maxReviewFix}).`,
        `任务 ${task.task_id} 合并失败，已退回 REVIEW_FIX（第 ${nextRounds}/${maxReviewFix} 轮）。`
      ),
      details: [reason],
    });
    return {
      taskId: task.task_id,
      status: "REWORK_REQUIRED",
      finalState: "REVIEW_FIX",
      reason,
    };
  }

  private async handleTransientFailure(
    task: TaskRecord,
    reason: string
  ): Promise<MergeQueueOutcome> {
    const maxInfra = this.opts.policy.defaults.infra_retry_limit;
    const nextRetries = task.infra_retries + 1;
    if (nextRetries > maxInfra) {
      return await this.escalate(
        { ...task, infra_retries: nextRetries },
        "INFRA_FAILURE",
        msg(
          `${reason} Exceeded infra retry limit (${maxInfra}).`,
          `${reason} 已超过基础设施重试上限（${maxInfra}）。`
        )
      );
    }

    this.opts.store.upsertTask({
      ...task,
      infra_retries: nextRetries,
    });
    this.opts.store.appendAuditEvent(task.task_id, "MERGE_RETRY_SCHEDULED", {
      prNumber: task.pr_number,
      attempt: nextRetries,
      reason,
    });
    return {
      taskId: task.task_id,
      status: "RETRYABLE_ERROR",
      finalState: "MERGE_QUEUE",
      reason,
    };
  }

  private async escalate(
    task: TaskRecord,
    trigger: EscalationTrigger,
    reason: string
  ): Promise<MergeQueueOutcome> {
    this.opts.store.releasePathLocks(task.task_id);
    this.opts.store.upsertTask({ ...task, state: "ESCALATED" });
    this.opts.store.appendAuditEvent(task.task_id, "ESCALATED", {
      trigger,
      stage: "MERGE_QUEUE",
      prNumber: task.pr_number,
      headSha: task.head_sha,
      details: [reason],
    });
    await this.opts.notifier.sendEscalationCard({
      taskId: task.task_id,
      riskLevel: task.risk_level,
      trigger,
      headSha: task.head_sha,
      summary: msg(
        `Task ${task.task_id} escalated from MERGE_QUEUE (${trigger}).`,
        `任务 ${task.task_id} 在 MERGE_QUEUE 阶段升级人工（${trigger}）。`
      ),
      details: [reason],
    });
    return {
      taskId: task.task_id,
      status: "ESCALATED",
      finalState: "ESCALATED",
      reason,
    };
  }
}
