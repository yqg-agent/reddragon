import { msg } from "../i18n.js";
import type { SqliteStateStore } from "../store/sqlite-store.js";
import type { GateMode, HumanNotifier } from "../types.js";

export interface GuardrailSnapshot {
  repo: string;
  /** L0 releases in the past 14 days. */
  l0Releases14d: number;
  /** L0 rollbacks in the past 14 days. */
  l0Rollbacks14d: number;
  /** Consecutive recent reverts caused by L0 merges. */
  consecutiveL0Reverts: number;
  /** Anti-tamper gate triggers in the past 7 days. */
  testTamperingHits7d: number;
  /** AI review signal rate over the last two weeks (0..1). */
  aiReviewSignalRate?: number;
  /** Daily cumulative LLM gateway spend (USD). */
  dailySpendUsd: number;
  /** Daily LLM gateway spend cap (USD). */
  dailyBudgetUsd: number;
  /** Non-allowlisted model or residency breach escapes (must remain 0). */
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
 * Automatic quality and compliance circuit breaker (see doc/specs/METRICS_GUARDRAILS.md §4).
 * Tightens automation authority when guardrails degrade or compliance breaches occur.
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

  // 1. P0 compliance red line: halt immediately on any unauthorized model/residency escape.
  if (snapshot.complianceBreachCount > 0) {
    actions.push("HALT_ALL_COMPLIANCE_P0");
    reasons.push(
      msg(
        `Detected ${snapshot.complianceBreachCount} compliance/residency breach escape(s) (P0 immediate halt)`,
        `检测到 ${snapshot.complianceBreachCount} 次合规/出境越界放行（P0 立即停机）`
      )
    );
    nextL0Mode = "observe";
    allowNewAutoDispatch = false;
  }

  // 2. L0 quality guardrail: downgrade auto-merge when 14d rollback rate > 2% or 2 consecutive reverts.
  const rollbackRate =
    snapshot.l0Releases14d > 0 ? snapshot.l0Rollbacks14d / snapshot.l0Releases14d : 0;
  if (rollbackRate > 0.02 || snapshot.consecutiveL0Reverts >= 2) {
    actions.push("DOWNGRADE_L0_TO_OBSERVE");
    reasons.push(
      rollbackRate > 0.02
        ? msg(
            `L0 14-day rollback rate reached ${(rollbackRate * 100).toFixed(2)}% (threshold 2.00%)`,
            `L0 14 天回滚率达 ${(rollbackRate * 100).toFixed(2)}%（超过 2.00% 阈值）`
          )
        : msg(
            `L0 had ${snapshot.consecutiveL0Reverts} consecutive post-merge reverts`,
            `L0 连续发生 ${snapshot.consecutiveL0Reverts} 次合并后 Revert`
          )
    );
    if (nextL0Mode === "enforce") {
      nextL0Mode = "observe";
    }
  }

  // 3. Anti-tamper guardrail: pause headless dispatch after >= 3 hits in 7 days.
  if (snapshot.testTamperingHits7d >= 3) {
    actions.push("PAUSE_AUTO_DISPATCH");
    reasons.push(
      msg(
        `${snapshot.testTamperingHits7d} anti-tamper blocks in 7 days; headless dispatch paused`,
        `近 7 天防作弊拦截 ${snapshot.testTamperingHits7d} 次，已暂停无头任务派发`
      )
    );
    allowNewAutoDispatch = false;
  }

  // 4. Daily spend hard cap.
  if (snapshot.dailyBudgetUsd > 0 && snapshot.dailySpendUsd >= snapshot.dailyBudgetUsd) {
    actions.push("PAUSE_NEW_NON_URGENT");
    reasons.push(
      msg(
        `Daily LLM spend hit budget cap ($${snapshot.dailySpendUsd.toFixed(2)} / $${snapshot.dailyBudgetUsd.toFixed(2)})`,
        `当日 LLM 支出已达预算上限 ($${snapshot.dailySpendUsd.toFixed(2)} / $${snapshot.dailyBudgetUsd.toFixed(2)})`
      )
    );
    allowNewAutoDispatch = false;
  }

  // 5. Low AI review signal-rate alert.
  if (snapshot.aiReviewSignalRate !== undefined && snapshot.aiReviewSignalRate < 0.6) {
    actions.push("ALERT_TUNE_REVIEW_MD");
    reasons.push(
      msg(
        `AI review signal rate is low (${(snapshot.aiReviewSignalRate * 100).toFixed(1)}% < 60%); tune REVIEW.md`,
        `AI 评审有效率偏低 (${(snapshot.aiReviewSignalRate * 100).toFixed(1)}% < 60%)，请调优 REVIEW.md`
      )
    );
  }

  const tripped = actions.length > 0;
  if (tripped) {
    // Persist circuit-breaker state across restarts until explicit human reset.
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
        summary: msg(
          `Repository ${snapshot.repo} tripped guardrail circuit breaker (${actions.join(", ")})`,
          `仓库 ${snapshot.repo} 触发自动护栏熔断 (${actions.join(", ")})`
        ),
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
