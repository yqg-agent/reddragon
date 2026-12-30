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

describe("ArtifactReleaseController sustained probing, resume, and rollback", () => {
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

  it("does not roll back on single HTTP blip, pauses after staging, and promotes on resumeRelease", async () => {
    const deployed: string[] = [];
    const rolledBack: string[] = [];
    const probes: HealthProbeResult[] = [
      { httpHealthy: false, smokeHealthy: true, podRestartsIn5m: 0, detail: "transient blip" },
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

  it("rolls back after 3 consecutive HTTP failures and emits eval and observe checklist drafts", async () => {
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

  it("leaves RUNNING and sends redacted rollback alert when staging or prod deploy throws", async () => {
    const rolledBack: string[] = [];
    const driver: ReleaseDriver = {
      deploy: async ({ env }) => {
        if (env === "staging") {
          throw new Error("deploy failed with token sk-1234567890abcdef");
        }
      },
      probe: async () => ({ httpHealthy: true, smokeHealthy: true, podRestartsIn5m: 0 }),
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
      releaseId: "rel-deploy-err",
      taskId: "RD-REL-1",
      headSha: "h",
      riskLevel: "L1",
      artifactDigest: "sha256:bad",
      previousStableDigest: "sha256:good",
      changedFiles: ["src/a.ts"],
    });

    assert.equal(res.status, "ROLLED_BACK");
    assert.equal(store.getRelease("rel-deploy-err")?.status, "ROLLED_BACK");
    assert.deepEqual(rolledBack, ["sha256:good"]);
    assert.ok(!res.rollbackReason?.includes("sk-123456"));
    assert.equal(cards[0]?.trigger, "CANARY_ROLLBACK_TRIGGERED");

    // Simulate prod deploy failing and rollback throwing too: must still exit RUNNING and note rollback error.
    store.upsertRelease({
      release_id: "rel-prod-err",
      task_id: "RD-REL-1",
      risk_level: "L1",
      driver: "artifact",
      env: "staging",
      artifact_digest: "sha256:bad",
      previous_stable_digest: "sha256:good",
      status: "AWAITING_HUMAN",
    });
    const badCtrl = new ArtifactReleaseController({
      driver: {
        deploy: async () => {
          throw new Error("prod deploy crashed");
        },
        probe: async () => ({ httpHealthy: true, smokeHealthy: true, podRestartsIn5m: 0 }),
        rollback: async () => {
          throw new Error("rollback crashed");
        },
      },
      store,
      notifier,
      sleepFn: async () => {},
    });
    const prodRes = await badCtrl.resumeRelease(
      {
        releaseId: "rel-prod-err",
        taskId: "RD-REL-1",
        headSha: "h",
        riskLevel: "L1",
        artifactDigest: "sha256:bad",
        previousStableDigest: "sha256:good",
        changedFiles: ["src/a.ts"],
      },
      "alice"
    );
    assert.equal(prodRes.status, "ROLLED_BACK");
    assert.equal(store.getRelease("rel-prod-err")?.status, "ROLLED_BACK");
    assert.ok(cards[1]?.summary.includes("auto-rollback errored"));
  });
});
