import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import {
  ArtifactReleaseController,
  type HealthProbeResult,
  type ReleaseDriver,
} from "../src/release/release-controller.js";
import { SqliteStateStore } from "../src/store/sqlite-store.js";
import type { EscalationCardPayload, HumanNotifier } from "../src/types.js";

describe("ArtifactReleaseController 持续探活、恢复与回滚测试", () => {
  let tempDir: string;
  let store: SqliteStateStore;
  let cards: EscalationCardPayload[];
  let notifier: HumanNotifier;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "rd-rel-"));
    store = new SqliteStateStore(join(tempDir, "state.db"));
    cards = [];
    notifier = {
      sendEscalationCard: async (p) => {
        cards.push(p);
      },
    };
    store.upsertTask({
      task_id: "RD-REL-1",
      repo: "yqg-agent/reddragon",
      pr_number: 10,
      state: "MERGE_QUEUE",
      risk_level: "L1",
      trusted_author: true,
      base_sha: "b",
      head_sha: "h",
      infra_retries: 0,
      local_fix_rounds: 0,
      review_fix_rounds: 0,
      actual_cost_usd: 1,
      locked_paths: ["src"],
    });
  });

  afterEach(() => {
    store.close();
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("单次 HTTP 毛刺不误回滚，Staging 稳定后挂起，resumeRelease 放行生产成功", async () => {
    const deployed: string[] = [];
    const rolledBack: string[] = [];
    const probes: HealthProbeResult[] = [
      { httpHealthy: false, smokeHealthy: true, podRestartsIn5m: 0, detail: "瞬时抖动" },
      { httpHealthy: true, smokeHealthy: true, podRestartsIn5m: 0 },
      { httpHealthy: true, smokeHealthy: true, podRestartsIn5m: 0 },
      { httpHealthy: true, smokeHealthy: true, podRestartsIn5m: 0 },
    ];
    let probeIdx = 0;

    const driver: ReleaseDriver = {
      deploy: async ({ env, artifactDigest }) => {
        deployed.push(`${env}:${artifactDigest}`);
      },
      probe: async () => probes[probeIdx++] ?? { httpHealthy: true, smokeHealthy: true, podRestartsIn5m: 0 },
      rollback: async ({ targetDigest }) => {
        rolledBack.push(targetDigest);
      },
    };

    const ctrl = new ArtifactReleaseController({
      driver,
      store,
      notifier,
      sleepFn: async () => {},
    });

    const input = {
      releaseId: "rel-001",
      taskId: "RD-REL-1",
      headSha: "h",
      riskLevel: "L1" as const,
      artifactDigest: "sha256:new",
      previousStableDigest: "sha256:old",
      changedFiles: ["src/api.ts"],
      stagingObserveMinutes: 3,
      prodObserveMinutes: 2,
      pollIntervalMs: 60_000,
    };

    const stageRes = await ctrl.startRelease(input);
    assert.equal(stageRes.status, "AWAITING_PROD_APPROVAL");
    assert.equal(rolledBack.length, 0);
    assert.equal(cards[0]?.trigger, "STAGE_CONFIRM_REQUIRED");

    const prodRes = await ctrl.resumeRelease(input, "alice");
    assert.equal(prodRes.status, "PROMOTED");
    assert.deepEqual(deployed, ["staging:sha256:new", "production:sha256:new"]);
  });

  it("HTTP 连续 3 次失败触发自动回滚并产出 Eval 与 observe 规则草案", async () => {
    const rolledBack: string[] = [];
    const driver: ReleaseDriver = {
      deploy: async () => {},
      probe: async () => ({
        httpHealthy: false,
        smokeHealthy: true,
        podRestartsIn5m: 0,
        detail: "503",
      }),
      rollback: async ({ targetDigest }) => {
        rolledBack.push(targetDigest);
      },
    };

    const ctrl = new ArtifactReleaseController({
      driver,
      store,
      notifier,
      sleepFn: async () => {},
    });

    const res = await ctrl.startRelease({
      releaseId: "rel-002",
      taskId: "RD-REL-1",
      headSha: "h",
      riskLevel: "L2",
      artifactDigest: "sha256:bad",
      previousStableDigest: "sha256:good",
      changedFiles: ["src/auth/login.ts"],
      stagingObserveMinutes: 4,
      pollIntervalMs: 60_000,
    });

    assert.equal(res.status, "ROLLED_BACK");
    assert.deepEqual(rolledBack, ["sha256:good"]);
    assert.equal(cards[0]?.trigger, "CANARY_ROLLBACK_TRIGGERED");
    assert.equal(res.evalCaseDraft?.status, "pending_human_label");
    assert.equal(res.suggestedChecklistRule?.status, "observe");
  });
});
