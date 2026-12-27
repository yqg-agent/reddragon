import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { evaluateCircuitBreaker } from "../src/release/circuit-breaker.js";
import { SqliteStateStore } from "../src/store/sqlite-store.js";
import type { EscalationCardPayload } from "../src/types.js";

describe("CircuitBreaker 自动熔断降级测试", () => {
  it("所有指标健康时保持放行且不发送告警", async () => {
    const cards: EscalationCardPayload[] = [];
    const res = await evaluateCircuitBreaker({
      snapshot: {
        repo: "yqg-agent/reddragon",
        l0Releases14d: 100,
        l0Rollbacks14d: 1,
        consecutiveL0Reverts: 0,
        testTamperingHits7d: 0,
        aiReviewSignalRate: 0.82,
        dailySpendUsd: 12,
        dailyBudgetUsd: 100,
        complianceBreachCount: 0,
      },
      currentL0AutoMergeMode: "enforce",
      notifier: { sendEscalationCard: async (p) => void cards.push(p) },
    });
    assert.equal(res.tripped, false);
    assert.equal(res.nextL0AutoMergeMode, "enforce");
    assert.equal(res.allowNewAutoDispatch, true);
    assert.equal(cards.length, 0);
  });

  it("L0 回滚率超 2% 或连续 Revert 自动降级为 observe 并推送飞书告警", async () => {
    const cards: EscalationCardPayload[] = [];
    const res = await evaluateCircuitBreaker({
      snapshot: {
        repo: "yqg-agent/reddragon",
        l0Releases14d: 20,
        l0Rollbacks14d: 1,
        consecutiveL0Reverts: 0,
        testTamperingHits7d: 0,
        dailySpendUsd: 10,
        dailyBudgetUsd: 100,
        complianceBreachCount: 0,
      },
      currentL0AutoMergeMode: "enforce",
      notifier: { sendEscalationCard: async (p) => void cards.push(p) },
    });
    assert.equal(res.tripped, true);
    assert.ok(res.actions.includes("DOWNGRADE_L0_TO_OBSERVE"));
    assert.equal(res.nextL0AutoMergeMode, "observe");
    assert.equal(cards[0]?.trigger, "CIRCUIT_BREAKER_TRIPPED");
  });

  it("出现合规越界放行或日预算耗尽时立即暂停无头派发", async () => {
    const res = await evaluateCircuitBreaker({
      snapshot: {
        repo: "yqg-agent/reddragon",
        l0Releases14d: 10,
        l0Rollbacks14d: 0,
        consecutiveL0Reverts: 0,
        testTamperingHits7d: 3,
        dailySpendUsd: 105,
        dailyBudgetUsd: 100,
        complianceBreachCount: 1,
      },
      currentL0AutoMergeMode: "enforce",
    });
    assert.equal(res.tripped, true);
    assert.ok(res.actions.includes("HALT_ALL_COMPLIANCE_P0"));
    assert.ok(res.actions.includes("PAUSE_AUTO_DISPATCH"));
    assert.ok(res.actions.includes("PAUSE_NEW_NON_URGENT"));
    assert.equal(res.allowNewAutoDispatch, false);
    assert.equal(res.nextL0AutoMergeMode, "observe");
  });

  it("熔断状态写入 SQLite 持久化并在显式 reset 前保持拦截", async () => {
    const dir = mkdtempSync(join(tmpdir(), "rd-cb-"));
    const dbPath = join(dir, "state.db");
    let store = new SqliteStateStore(dbPath);
    try {
      await evaluateCircuitBreaker({
        snapshot: {
          repo: "yqg-agent/reddragon",
          l0Releases14d: 10,
          l0Rollbacks14d: 1,
          consecutiveL0Reverts: 0,
          testTamperingHits7d: 3,
          dailySpendUsd: 5,
          dailyBudgetUsd: 100,
          complianceBreachCount: 0,
        },
        currentL0AutoMergeMode: "enforce",
        store,
      });
      store.close();

      store = new SqliteStateStore(dbPath);
      const persisted = store.getCircuitBreakerState("yqg-agent/reddragon");
      assert.ok(persisted);
      assert.equal(persisted.allow_new_auto_dispatch, false);
      assert.equal(persisted.l0_auto_merge_mode, "observe");

      store.resetCircuitBreaker("yqg-agent/reddragon");
      assert.equal(store.getCircuitBreakerState("yqg-agent/reddragon"), null);
    } finally {
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
