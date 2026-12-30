import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import {
  createFeishuCallbackHandlerWithMergeQueue,
  createFeishuCallbackServer,
} from "../src/entries/callback-server.js";
import { FeishuCallbackHandler } from "../src/hitl/feishu-callback.js";
import { SqliteStateStore } from "../src/store/sqlite-store.js";
import type { RiskPolicyConfig } from "../src/types.js";

const POLICY: RiskPolicyConfig = {
  schema_version: "2.1",
  trusted_policy_origin: { branch: "origin/main", protected_files: [] },
  trusted_authors: { teams: [], users: [], allow_bots: [] },
  defaults: {
    infra_retry_limit: 2,
    infra_backoff_seconds: [10, 30],
    local_verify_max_rounds: 3,
    review_remediate_max_rounds: 3,
    max_wall_time_sec: 1800,
    invalidate_approvals_on_new_commit: true,
  },
  gate_modes: {
    anti_tamper: "enforce",
    reliability_checklist: "enforce",
    ai_bug_review: "enforce",
    ai_security_review: "enforce",
    l0_auto_merge: "off",
  },
  levels: {
    L0: {
      max_changed_files: 10,
      max_changed_lines: 300,
      max_cost_usd: 2,
      required_human_approvals: 0,
      approver_roles: [],
      require_trusted_author: true,
      auto_merge: true,
      require_e2e_verify: false,
      require_heterogeneous_security_review: false,
      release_strategy: "staging_auto_prod_manual",
    },
    L1: {
      max_changed_files: 40,
      max_changed_lines: 1200,
      max_cost_usd: 5,
      required_human_approvals: 1,
      approver_roles: ["module_owner"],
      require_trusted_author: false,
      auto_merge: false,
      require_e2e_verify: true,
      require_heterogeneous_security_review: true,
      release_strategy: "staging_auto_prod_manual",
    },
    L2: {
      max_changed_files: null,
      max_changed_lines: null,
      max_cost_usd: 10,
      required_human_approvals: 2,
      approver_roles: ["module_owner", "security_or_arch_lead"],
      require_trusted_author: false,
      auto_merge: false,
      require_e2e_verify: true,
      require_heterogeneous_security_review: true,
      release_strategy: "staging_auto_prod_dual_confirm",
    },
  },
  path_rules: { L2: [], L1: [], L0: [] },
  anti_tamper: {
    block_test_skip_patterns: [],
    warn_suppression_patterns: [],
    assertion_patterns: [],
    test_file_patterns: [],
    block_assertion_net_decrease: true,
    block_test_file_deletion: true,
    block_skipped_count_increase: true,
    block_executed_count_decrease: true,
    max_coverage_drop_percent: 1,
    block_agent_dismiss_alerts: true,
  },
};

describe("createFeishuCallbackServer HTTP server", () => {
  let tempDir: string;
  let store: SqliteStateStore;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "rd-cb-srv-"));
    store = new SqliteStateStore(join(tempDir, "state.db"));
  });

  afterEach(() => {
    store.close();
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("supports /healthz probe, signed callbacks, and 413 rejection for oversized bodies", async () => {
    const now = Math.floor(Date.now() / 1000);
    const handler = new FeishuCallbackHandler({
      encryptKey: "enc_k",
      verificationToken: "vt_k",
      store,
      policy: POLICY,
      userDirectory: { ou_1: { githubLogin: "alice", roles: ["module_owner"] } },
      nowSec: () => now,
    });
    const server = createFeishuCallbackServer({ handler, maxBodyBytes: 512 });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      const health = await fetch(`${base}/healthz`);
      assert.equal(health.status, 200);
      assert.deepEqual(await health.json(), { ok: true, service: "reddragon-feishu-callback" });

      // url_verification
      const raw = JSON.stringify({ type: "url_verification", token: "vt_k", challenge: "c123" });
      const sig = createHash("sha256").update(`${now}n1enc_k${raw}`).digest("hex");
      const chal = await fetch(`${base}/feishu/callback`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-lark-request-timestamp": String(now),
          "x-lark-request-nonce": "n1",
          "x-lark-signature": sig,
        },
        body: raw,
      });
      assert.equal(chal.status, 200);
      assert.deepEqual(await chal.json(), { challenge: "c123" });

      // Oversized payload is rejected with HTTP 413.
      const big = await fetch(`${base}/feishu/callback`, {
        method: "POST",
        body: "x".repeat(1024),
      });
      assert.equal(big.status, 413);
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
    }
  });

  it("wires Feishu APPROVE callback to MergeQueueProcessor and advances approved L1 PR to STAGING_DEPLOY", async () => {
    const headSha = "a".repeat(40);
    const mergeSha = "e".repeat(40);
    store.upsertTask({
      task_id: "RD-FEISHU-MQ",
      repo: "yqg-agent/reddragon",
      pr_number: 88,
      state: "HUMAN_GATE",
      risk_level: "L1",
      trusted_author: true,
      base_sha: "0".repeat(40),
      head_sha: headSha,
      infra_retries: 0,
      local_fix_rounds: 0,
      review_fix_rounds: 0,
      actual_cost_usd: 0.5,
      locked_paths: ["src"],
    });
    store.acquirePathLocks("yqg-agent/reddragon", "RD-FEISHU-MQ", ["src"]);

    let mergeCalled = false;
    const { handler } = createFeishuCallbackHandlerWithMergeQueue({
      encryptKey: "enc_k",
      store,
      policy: POLICY,
      userDirectory: { ou_owner: { githubLogin: "alice", roles: ["module_owner"] } },
      nowSec: () => Math.floor(Date.now() / 1000),
      githubToken: "tok",
      notifier: { sendEscalationCard: async () => {} },
      githubFetchFn: async (_url, init) => {
        if (init?.method === "PUT") {
          mergeCalled = true;
          return new Response(JSON.stringify({ merged: true, sha: mergeSha }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        return new Response(
          JSON.stringify({
            number: 88,
            state: "open",
            merged: false,
            draft: false,
            mergeable: true,
            head: { sha: headSha },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      },
    });

    const server = createFeishuCallbackServer({ handler });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;
    const now = Math.floor(Date.now() / 1000);

    try {
      const raw = JSON.stringify({
        header: { event_id: "evt-mq-1" },
        event: {
          operator: { open_id: "ou_owner" },
          action: {
            value: {
              card_id: "card-1",
              task_id: "RD-FEISHU-MQ",
              head_sha: headSha,
              trigger: "APPROVAL_REQUIRED",
              action: "APPROVE",
            },
          },
        },
      });
      const sig = createHash("sha256").update(`${now}n2enc_k${raw}`).digest("hex");
      const resp = await fetch(`http://127.0.0.1:${port}/feishu/callback`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-lark-request-timestamp": String(now),
          "x-lark-request-nonce": "n2",
          "x-lark-signature": sig,
        },
        body: raw,
      });

      assert.equal(resp.status, 200);
      assert.equal(mergeCalled, true);
      assert.equal(store.getTask("RD-FEISHU-MQ")?.state, "STAGING_DEPLOY");
      store.upsertTask({
        ...store.getTask("RD-FEISHU-MQ")!,
        task_id: "RD-LOCK-CHECK",
        state: "INTAKE",
      });
      assert.equal(
        store.acquirePathLocks("yqg-agent/reddragon", "RD-LOCK-CHECK", ["src"]).acquired,
        true
      );
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
    }
  });
});
