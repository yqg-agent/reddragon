import type { SqliteStateStore } from "../store/sqlite-store.js";
import type { GateMode, HumanNotifier } from "../types.js";

export interface GuardrailSnapshot {
  repo: string;
  /** 过去 14 天 L0 发布总数 */
  l0Releases14d: number;
  /** 过去 14 天 L0 回滚数 */
  l0Rollbacks14d: number;
  /** 最近连续由 L0 引发的 Revert 次数 */
  consecutiveL0Reverts: number;
  /** 过去 7 天防作弊拦截次数 */
  testTamperingHits7d: number;
  /** 连续两周 AI 评审有效率（0~1） */
  aiReviewSignalRate?: number;
  /** 当日 LLM 网关累计支出（美元） */
  dailySpendUsd: number;
  /** 当日 LLM 网关日预算上限（美元） */
  dailyBudgetUsd: number;
  /** 检测到的非白名单模型/出境越界放行次数（正常必须为 0） */
  complianceBreachCount: number;
}

export type CircuitAction =
  | "NONE"
  | "DOWNGRADE_L0_TO_OBSERVE"
  | "PAUSE_AUTO_DISPATCH"
  | "PAUSE_NEW_NON_URGENT"
  | "ALERT_TUNE_REVIEW_MD"
  | "HALT_ALL_COMPLIANCE_P0";

export interface CircuitDecision {
  tripped: boolean;
  actions: CircuitAction[];
  reasons: string[];
  nextL0AutoMergeMode: GateMode;
  allowNewAutoDispatch: boolean;
}

/**
 * 质量与合规护栏自动熔断降级器（对应 doc/specs/METRICS_GUARDRAILS.md §4）：
 * 当护栏指标恶化或出现合规越界时自动收紧自动化权限，避免将评审成本转移到线上救火。
 */
export async function evaluateCircuitBreaker(params: {
  snapshot: GuardrailSnapshot;
  currentL0AutoMergeMode: GateMode;
  store?: SqliteStateStore;
  notifier?: HumanNotifier;
}): Promise<CircuitDecision> {
  const { snapshot, currentL0AutoMergeMode, store, notifier } = params;
  const actions: CircuitAction[] = [];
  const reasons: string[] = [];
  let nextL0Mode = currentL0AutoMergeMode;
  let allowNewAutoDispatch = true;

  // 1. P0 合规红线：任一非白名单/出境越界放行立即全面熔断
  if (snapshot.complianceBreachCount > 0) {
    actions.push("HALT_ALL_COMPLIANCE_P0");
    reasons.push(`检测到 ${snapshot.complianceBreachCount} 次合规/出境越界放行（P0 立即停机）`);
    nextL0Mode = "observe";
    allowNewAutoDispatch = false;
  }

  // 2. L0 质量护栏：14 天回滚率 > 2% 或连续 2 次 Revert 自动收回自动合并权限
  const rollbackRate =
    snapshot.l0Releases14d > 0 ? snapshot.l0Rollbacks14d / snapshot.l0Releases14d : 0;
  if (rollbackRate > 0.02 || snapshot.consecutiveL0Reverts >= 2) {
    actions.push("DOWNGRADE_L0_TO_OBSERVE");
    reasons.push(
      rollbackRate > 0.02
        ? `L0 14 天回滚率达 ${(rollbackRate * 100).toFixed(2)}%（超过 2.00% 阈值）`
        : `L0 连续发生 ${snapshot.consecutiveL0Reverts} 次合并后 Revert`
    );
    if (nextL0Mode === "enforce") {
      nextL0Mode = "observe";
    }
  }

  // 3. 防作弊护栏：7 天内命中 ≥ 3 次暂停该仓无头派发
  if (snapshot.testTamperingHits7d >= 3) {
    actions.push("PAUSE_AUTO_DISPATCH");
    reasons.push(`近 7 天防作弊拦截 ${snapshot.testTamperingHits7d} 次，已暂停无头任务派发`);
    allowNewAutoDispatch = false;
  }

  // 4. 日预算硬上限
  if (snapshot.dailyBudgetUsd > 0 && snapshot.dailySpendUsd >= snapshot.dailyBudgetUsd) {
    actions.push("PAUSE_NEW_NON_URGENT");
    reasons.push(
      `当日 LLM 支出已达预算上限 ($${snapshot.dailySpendUsd.toFixed(2)} / $${snapshot.dailyBudgetUsd.toFixed(2)})`
    );
    allowNewAutoDispatch = false;
  }

  // 5. AI 评审有效率过低提醒
  if (snapshot.aiReviewSignalRate !== undefined && snapshot.aiReviewSignalRate < 0.6) {
    actions.push("ALERT_TUNE_REVIEW_MD");
    reasons.push(
      `AI 评审有效率偏低 (${(snapshot.aiReviewSignalRate * 100).toFixed(1)}% < 60%)，请调优 REVIEW.md`
    );
  }

  const tripped = actions.length > 0;
  if (tripped) {
    // 持久化熔断状态，确保重启后与后续任务派发均受拦截（需人工显式 reset 解除）
    store?.upsertCircuitBreakerState({
      repo: snapshot.repo,
      allow_new_auto_dispatch: allowNewAutoDispatch,
      l0_auto_merge_mode: nextL0Mode,
      actions,
      reasons,
    });
    store?.appendAuditEvent(snapshot.repo, "CIRCUIT_BREAKER_TRIPPED", {
      actions,
      reasons,
      nextL0Mode,
      allowNewAutoDispatch,
    });
    if (notifier) {
      await notifier.sendEscalationCard({
        taskId: `CB-${snapshot.repo}`,
        riskLevel: actions.includes("HALT_ALL_COMPLIANCE_P0") ? "L2" : "L1",
        trigger: "CIRCUIT_BREAKER_TRIPPED",
        summary: `仓库 ${snapshot.repo} 触发自动护栏熔断 (${actions.join(", ")})`,
        details: reasons,
      });
    }
  }

  return {
    tripped,
    actions: tripped ? actions : ["NONE"],
    reasons,
    nextL0AutoMergeMode: nextL0Mode,
    allowNewAutoDispatch,
  };
}
