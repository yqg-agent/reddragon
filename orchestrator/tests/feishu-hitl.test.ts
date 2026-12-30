import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import {
  FeishuCallbackHandler,
  verifyFeishuSignature,
} from "../src/hitl/feishu-callback.js";
import { FeishuAppNotifier } from "../src/hitl/feishu-client.js";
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

function sign(ts: string, nonce: string, key: string, rawBody: string): string {
  return createHash("sha256").update(`${ts}${nonce}${key}${rawBody}`, "utf-8").digest("hex");
}

describe("FeishuAppNotifier and FeishuCallbackHandler", () => {
  let tempDir: string;
  let store: SqliteStateStore;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "rd-feishu-"));
    store = new SqliteStateStore(join(tempDir, "state.db"));
    store.upsertTask({
      task_id: "RD-L2-1",
      repo: "yqg-agent/reddragon",
      pr_number: 99,
      state: "HUMAN_GATE",
      risk_level: "L2",
      trusted_author: true,
      base_sha: "base0",
      head_sha: "sha_latest",
      infra_retries: 0,
      local_fix_rounds: 0,
      review_fix_rounds: 0,
      actual_cost_usd: 1.5,
      locked_paths: ["src/auth"],
    });
  });

  afterEach(() => {
    store.close();
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("throws when HTTP 200 returns business code !== 0 and redacts card payloads", async () => {
    let calls = 0;
    const mockFetch: typeof fetch = async (input) => {
      calls += 1;
      const url = String(input);
      if (url.includes("tenant_access_token")) {
        return new Response(
          JSON.stringify({ code: 0, msg: "ok", tenant_access_token: "t_token", expire: 7200 }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ code: 19024, msg: "card invalid" }), { status: 200 });
    };

    const notifier = new FeishuAppNotifier({
      appId: "app_1",
      appSecret: "sec_1",
      receiveId: "oc_group",
      maxRetries: 0,
      fetchFn: mockFetch,
    });

    await assert.rejects(
      () =>
        notifier.sendEscalationCard({
          taskId: "RD-L2-1",
          riskLevel: "L2",
          trigger: "APPROVAL_REQUIRED",
          headSha: "sha_latest",
          summary: "Contains secret sk-abcdefghijklmnop",
          details: [],
        }),
      /code=19024/
    );
    assert.equal(calls, 2);

    const card = notifier.buildCard(
      "c1",
      {
        taskId: "RD-L2-1",
        riskLevel: "L2",
        trigger: "APPROVAL_REQUIRED",
        headSha: "sha_latest",
        summary: "Contains secret sk-abcdefghijklmnop",
        details: [],
      },
      "ACTIVE"
    );
    assert.ok(!JSON.stringify(card).includes("sk-abcdef"));
  });

  it("enforces signature check, replay protection, bot blocking, SHA binding, and L2 dual approval", async () => {
    const merged: string[] = [];
    const handler = new FeishuCallbackHandler({
      encryptKey: "enc_secret",
      verificationToken: "vt_ok",
      store,
      policy: POLICY,
      userDirectory: {
        ou_alice: { githubLogin: "alice", roles: ["module_owner"] },
        ou_bob: { githubLogin: "bob", roles: ["security_or_arch_lead"] },
        ou_bot: { githubLogin: "rd-bot", roles: ["module_owner"], isBot: true },
      },
      nowSec: () => 1_700_000_000,
      onMergeApproved: async (taskId, sha) => {
        merged.push(`${taskId}@${sha}`);
      },
    });

    // 1. url_verification handshake.
    const challengeRes = await handler.handle(
      JSON.stringify({ type: "url_verification", token: "vt_ok", challenge: "chal_1" }),
      {}
    );
    assert.equal(challengeRes.httpStatus, 200);
    assert.equal(challengeRes.body.challenge, "chal_1");

    // 2. Reject invalid signature.
    const badSigRes = await handler.handle("{}", {
      timestamp: "1700000000",
      nonce: "n1",
      signature: "bad",
    });
    assert.equal(badSigRes.httpStatus, 401);
    assert.equal(
      verifyFeishuSignature({
        timestamp: "1700000000",
        nonce: "n1",
        encryptKey: "enc_secret",
        rawBody: "{}",
        signature: sign("1700000000", "n1", "enc_secret", "{}"),
      }),
      true
    );

    const makeEvt = (eventId: string, openId: string, headSha: string) => {
      const raw = JSON.stringify({
        header: { event_id: eventId },
        open_id: openId,
        action: {
          value: {
            card_id: "c1",
            task_id: "RD-L2-1",
            head_sha: headSha,
            trigger: "APPROVAL_REQUIRED",
            action: "APPROVE",
          },
        },
      });
      return {
        raw,
        headers: {
          timestamp: "1700000000",
          nonce: eventId,
          signature: sign("1700000000", eventId, "enc_secret", raw),
        },
      };
    };

    // 3. Reject stale commit SHA.
    const stale = makeEvt("e-stale", "ou_alice", "old_sha");
    const staleRes = await handler.handle(stale.raw, stale.headers);
    assert.ok(JSON.stringify(staleRes.body).toLowerCase().includes("stale"));

    // 4. Reject bot account.
    const bot = makeEvt("e-bot", "ou_bot", "sha_latest");
    const botRes = await handler.handle(bot.raw, bot.headers);
    assert.ok(JSON.stringify(botRes.body).toLowerCase().includes("permission"));

    // 5. Alice casts vote 1/2 (stays in HUMAN_GATE).
    const p1 = makeEvt("e-alice-1", "ou_alice", "sha_latest");
    await handler.handle(p1.raw, p1.headers);
    assert.equal(store.getTask("RD-L2-1")?.state, "HUMAN_GATE");

    // 6. Reject replayed event_id.
    const replay = await handler.handle(p1.raw, p1.headers);
    assert.ok(JSON.stringify(replay.body).toLowerCase().includes("already processed"));

    // 7. Bob casts vote 2/2 (advances to MERGE_QUEUE).
    const p2 = makeEvt("e-bob-1", "ou_bob", "sha_latest");
    await handler.handle(p2.raw, p2.headers);
    assert.equal(store.getTask("RD-L2-1")?.state, "MERGE_QUEUE");
    assert.deepEqual(merged, ["RD-L2-1@sha_latest"]);
  });
});
