import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { FeishuCallbackHandler } from "../src/hitl/feishu-callback.js";
import { FeishuAppNotifier } from "../src/hitl/feishu-client.js";
import {
  DualReviewEngine,
  type LlmReviewClient,
  type ReviewFinding,
} from "../src/reviewers/dual-review.js";
import { RedDragonOrchestrator } from "../src/state-machine.js";
import { SqliteStateStore } from "../src/store/sqlite-store.js";
import type {
  RiskPolicyConfig,
  SecurityPolicyConfig,
  TaskInput,
} from "../src/types.js";

function signFeishu(ts: string, nonce: string, key: string, rawBody: string): string {
  return createHash("sha256")
    .update(`${ts}${nonce}${key}${rawBody}`, "utf-8")
    .digest("hex");
}

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, { cwd, encoding: "utf-8" }).trim();
}

describe("P0 security vulnerability regressions", () => {
  let tmpDir: string;
  let store: SqliteStateStore;

  const policy = {
    defaults: {
      infra_retry_limit: 2,
      infra_backoff_seconds: [10, 30],
      local_verify_max_rounds: 3,
      review_remediate_max_rounds: 3,
      max_wall_time_sec: 1800,
      invalidate_approvals_on_new_commit: true,
    },
    trusted_policy_origin: {
      branch: "origin/main",
      protected_files: ["CODEOWNERS", "policies/**"],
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
    path_rules: {
      L2: ["policies/**", "**/auth/**"],
      L1: ["src/**", "app.ts"],
      L0: ["*.txt", "doc/**"],
    },
    gate_modes: {
      anti_tamper: "enforce",
      ai_bug_review: "enforce",
      reliability_checklist: "enforce",
      ai_security_review: "enforce",
      l0_auto_merge: "enforce",
    },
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
  } as unknown as RiskPolicyConfig;

  const securityPolicy = {
    data_residency: {
      enforce_no_cross_border: true,
      allowed_residency_tiers: ["on_prem"],
    },
    allowed_models: [
      { id: "coder-a", provider_family: "family-a", residency: "on_prem", roles: ["coding"] },
      { id: "sec-b", provider_family: "family-b", residency: "on_prem", roles: ["security_review"] },
    ],
  } as unknown as SecurityPolicyConfig;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "rd-p0-reg-"));
    store = new SqliteStateStore(join(tmpDir, "state.db"));
  });

  afterEach(() => {
    store.close();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("P0-1: round 2 unrelated edit still blocks on open prior blockers and security review sees full diff", async () => {
    git(tmpDir, ["init", "-b", "main"]);
    git(tmpDir, ["config", "user.email", "t@rd.dev"]);
    git(tmpDir, ["config", "user.name", "Tester"]);

    writeFileSync(join(tmpDir, "app.ts"), "export const a = 1;\n");
    git(tmpDir, ["add", "."]);
    git(tmpDir, ["commit", "-m", "base"]);
    const baseSha = git(tmpDir, ["rev-parse", "HEAD"]);

    // Commit 1 introduces a security defect.
    writeFileSync(join(tmpDir, "app.ts"), "export const run = (x: string) => eval(x);\n");
    git(tmpDir, ["add", "."]);
    git(tmpDir, ["commit", "-m", "vuln"]);
    const sha1 = git(tmpDir, ["rev-parse", "HEAD"]);

    // Commit 2 edits an unrelated doc to try bypassing incremental review.
    writeFileSync(join(tmpDir, "notes.txt"), "harmless comment\n");
    git(tmpDir, ["add", "."]);
    git(tmpDir, ["commit", "-m", "bypass attempt"]);
    const sha2 = git(tmpDir, ["rev-parse", "HEAD"]);

    const prevBlocker: ReviewFinding = {
      fingerprint: "SECURITY_LLM:app.ts:1:eval-injection",
      track: "SECURITY_LLM",
      severity: "Important",
      file: "app.ts",
      line: 1,
      title: "eval command injection",
      evidence: "eval(x)",
      suggestion: "Remove eval",
    };

    let securitySawEval = false;
    const llm: LlmReviewClient = {
      completeJson: async <T>({
        systemPrompt,
        userPrompt,
      }: {
        systemPrompt: string;
        userPrompt: string;
      }): Promise<T> => {
        if (systemPrompt.includes("independent security audit specialist")) {
          securitySawEval = userPrompt.includes("eval(x)");
          return { findings: [] } as T;
        }
        if (systemPrompt.includes("historical defect regression verifier")) {
          return { unresolved: [prevBlocker] } as T;
        }
        return { findings: [], verified: [] } as T;
      },
    };

    const engine = new DualReviewEngine({
      llm,
      bugScannerModelId: "coder-a",
      voterModelId: "sec-b",
      securityReviewerModelId: "sec-b",
    });

    const report = await engine.run({
      repoDir: tmpDir,
      trustedRef: "HEAD",
      baseSha,
      headSha: sha2,
      previousReviewedSha: sha1,
      previousBlockingFindings: [prevBlocker],
      riskLevel: "L1",
      codingModelId: "coder-a",
      changedFiles: ["app.ts", "notes.txt"],
      policy,
      securityPolicy,
    });

    assert.equal(securitySawEval, true);
    assert.equal(report.passed, false);
    assert.ok(report.blockingFindings.some((f) => f.fingerprint === prevBlocker.fingerprint));

    // If verifier returns malformed JSON (missing unresolved array), conservatively keep blockers open.
    const badEngine = new DualReviewEngine({
      llm: { completeJson: async <T>() => ({}) as T },
      bugScannerModelId: "coder-a",
      voterModelId: "sec-b",
      securityReviewerModelId: "sec-b",
    });
    const badReport = await badEngine.run({
      repoDir: tmpDir,
      trustedRef: "HEAD",
      baseSha,
      headSha: sha2,
      previousReviewedSha: sha1,
      previousBlockingFindings: [prevBlocker],
      riskLevel: "L1",
      codingModelId: "coder-a",
      changedFiles: ["app.ts", "notes.txt"],
      policy,
      securityPolicy,
    });
    assert.equal(badReport.passed, false);
    assert.ok(badReport.blockingFindings.some((f) => f.fingerprint === prevBlocker.fingerprint));
  });

  it("P0-1: state machine passes prior structured blockers to runDualReview on round 2", async () => {
    git(tmpDir, ["init", "-b", "main"]);
    git(tmpDir, ["config", "user.email", "t@rd.dev"]);
    git(tmpDir, ["config", "user.name", "Tester"]);
    writeFileSync(join(tmpDir, "notes.txt"), "init\n");
    git(tmpDir, ["add", "."]);
    git(tmpDir, ["commit", "-m", "base"]);
    const baseSha = git(tmpDir, ["rev-parse", "HEAD"]);
    // Simulate a real code change (empty diff escalates via empty-diff guard).
    writeFileSync(join(tmpDir, "notes.txt"), "changed\n");
    git(tmpDir, ["add", "."]);
    git(tmpDir, ["commit", "-m", "task change"]);

    const blocker = { fingerprint: "fp-1", severity: "Important" };
    const seenPrev: unknown[][] = [];

    const orch = new RedDragonOrchestrator({
      repoDir: tmpDir,
      adapterName: "fake",
      trustedRef: "main",
      policy,
      store,
      runner: {
        run: async () => ({ exitCode: 0, untrustedResult: null, stderr: "" }),
      },
      notifier: { sendEscalationCard: async () => {} },
      runDualReview: async ({ previousBlockingFindings }) => {
        seenPrev.push(previousBlockingFindings ?? []);
        if (seenPrev.length === 1) {
          return {
            passed: false,
            blockingMessages: ["fp-1"],
            blockingFindings: [blocker],
          };
        }
        return { passed: true, blockingMessages: [], blockingFindings: [] };
      },
    });

    const task: TaskInput = {
      schema_version: "2.0",
      task_id: "RD-P0-SM",
      run_attempt: 1,
      mode: "IMPLEMENT",
      initiator: { user_id: "alice", trusted_author: true, source: "cli", source_ref: "test" },
      repo: { name: "yqg-agent/reddragon", base_branch: "main", base_sha: baseSha, work_branch: "agent/sm" },
      estimated_risk_level: "L0",
      objective: "test",
      acceptance_criteria: [],
      feedback_context: { stage: null, previous_diff_base_sha: null, items: [], log_excerpt_path: null },
      constraints: { allowed_paths: ["."], forbidden_paths: [], verify_command: "" },
      budgets: { max_wall_time_sec: 300, max_turns: 10, max_cost_usd: 2 },
    };

    const out = await orch.execute(task);
    assert.equal(out.finalState, "MERGE_QUEUE");
    assert.deepEqual(seenPrev[0], []);
    assert.deepEqual(seenPrev[1], [blocker]);
  });

  it("P0-2: escalation cards omit APPROVE button and callback rejects approvals in ESCALATED state", async () => {
    const notifier = new FeishuAppNotifier({ appId: "a", appSecret: "s", receiveId: "c" });
    const card = notifier.buildCard(
      "card-1",
      {
        taskId: "RD-1",
        riskLevel: "L1",
        trigger: "TEST_TAMPERING_DETECTED",
        headSha: "abc123",
        summary: "Test weakening detected",
        details: ["Added it.skip"],
      },
      "ACTIVE"
    );
    assert.ok(!JSON.stringify(card).includes('"action":"APPROVE"'));

    // Regular approval cards still render the APPROVE button.
    const normalCard = notifier.buildCard(
      "card-2",
      {
        taskId: "RD-1",
        riskLevel: "L1",
        trigger: "APPROVAL_REQUIRED",
        headSha: "abc123",
        summary: "Awaiting approval",
        details: [],
      },
      "ACTIVE"
    );
    assert.ok(JSON.stringify(normalCard).includes('"action":"APPROVE"'));

    store.upsertTask({
      task_id: "RD-1",
      repo: "yqg-agent/reddragon",
      pr_number: 1,
      state: "ESCALATED",
      risk_level: "L1",
      trusted_author: true,
      base_sha: "base",
      head_sha: "abc123",
      infra_retries: 0,
      local_fix_rounds: 0,
      review_fix_rounds: 0,
      actual_cost_usd: 0,
      locked_paths: [],
    });

    let mergeCalled = 0;
    const handler = new FeishuCallbackHandler({
      encryptKey: "secret-key",
      store,
      policy,
      userDirectory: { ou_owner: { githubLogin: "alice", roles: ["module_owner"] } },
      onMergeApproved: async () => {
        mergeCalled += 1;
      },
      nowSec: () => 1700000000,
    });

    const body = JSON.stringify({
      header: { event_id: "evt-esc-1" },
      open_id: "ou_owner",
      action: {
        value: {
          card_id: "c1",
          task_id: "RD-1",
          head_sha: "abc123",
          trigger: "APPROVAL_REQUIRED",
          action: "APPROVE",
        },
      },
    });
    const sig = signFeishu("1700000000", "n1", "secret-key", body);
    const res = await handler.handle(body, {
      timestamp: "1700000000",
      nonce: "n1",
      signature: sig,
    });

    assert.equal(res.httpStatus, 200);
    assert.equal(mergeCalled, 0);
    assert.equal(store.getTask("RD-1")?.state, "ESCALATED");
  });

  it("P0-5: L2 approval rejects two module_owners substituting for security_or_arch_lead", async () => {
    store.upsertTask({
      task_id: "RD-L2",
      repo: "yqg-agent/reddragon",
      pr_number: 2,
      state: "HUMAN_GATE",
      risk_level: "L2",
      trusted_author: true,
      base_sha: "base",
      head_sha: "sha-l2",
      infra_retries: 0,
      local_fix_rounds: 0,
      review_fix_rounds: 0,
      actual_cost_usd: 0,
      locked_paths: [],
    });

    let mergeCalled = 0;
    const handler = new FeishuCallbackHandler({
      encryptKey: "secret-key",
      store,
      policy,
      userDirectory: {
        ou_m1: { githubLogin: "owner1", roles: ["module_owner"] },
        ou_m2: { githubLogin: "owner2", roles: ["module_owner"] },
        ou_sec: { githubLogin: "sec_lead", roles: ["security_or_arch_lead"] },
      },
      onMergeApproved: async () => {
        mergeCalled += 1;
      },
      nowSec: () => 1700000000,
    });

    const sendApprove = async (eventId: string, openId: string) => {
      const body = JSON.stringify({
        header: { event_id: eventId },
        open_id: openId,
        action: {
          value: {
            card_id: "c2",
            task_id: "RD-L2",
            head_sha: "sha-l2",
            trigger: "APPROVAL_REQUIRED",
            action: "APPROVE",
          },
        },
      });
      const sig = signFeishu("1700000000", eventId, "secret-key", body);
      return handler.handle(body, {
        timestamp: "1700000000",
        nonce: eventId,
        signature: sig,
      });
    };

    // Two module_owners approved (2 votes), but security_or_arch_lead is still missing.
    await sendApprove("e1", "ou_m1");
    await sendApprove("e2", "ou_m2");
    assert.equal(mergeCalled, 0);
    assert.equal(store.getTask("RD-L2")?.state, "HUMAN_GATE");

    // Advances to MERGE_QUEUE only after security lead approves.
    await sendApprove("e3", "ou_sec");
    assert.equal(mergeCalled, 1);
    assert.equal(store.getTask("RD-L2")?.state, "MERGE_QUEUE");
  });

  it("non-approval actions enforce state-machine boundaries and role permissions", async () => {
    const handler = new FeishuCallbackHandler({
      encryptKey: "secret-key",
      store,
      policy,
      userDirectory: {
        ou_viewer: { githubLogin: "viewer", roles: ["viewer"] },
        ou_owner: { githubLogin: "alice", roles: ["module_owner"] },
      },
      nowSec: () => 1700000000,
    });

    const sendAction = async (
      eventId: string,
      openId: string,
      taskId: string,
      headSha: string,
      action: "REQUEST_REWORK" | "TAKE_OVER" | "CLOSE_PR"
    ) => {
      const body = JSON.stringify({
        header: { event_id: eventId },
        open_id: openId,
        action: {
          value: {
            card_id: "c-act",
            task_id: taskId,
            head_sha: headSha,
            trigger: "AUTO_REMEDIATE_EXHAUSTED",
            action,
          },
        },
      });
      const sig = signFeishu("1700000000", eventId, "secret-key", body);
      return handler.handle(body, {
        timestamp: "1700000000",
        nonce: eventId,
        signature: sig,
      });
    };

    const upsert = (taskId: string, state: "COMPLETED" | "MERGE_QUEUE" | "ESCALATED") => {
      store.upsertTask({
        task_id: taskId,
        repo: "yqg-agent/reddragon",
        pr_number: 10,
        state,
        risk_level: "L1",
        trusted_author: true,
        base_sha: "base",
        head_sha: "sha-act",
        infra_retries: 0,
        local_fix_rounds: 0,
        review_fix_rounds: 0,
        actual_cost_usd: 0,
        locked_paths: ["src"],
      });
    };

    // 1. Terminal COMPLETED / queued MERGE_QUEUE states cannot be overwritten by stale cards.
    upsert("RD-DONE", "COMPLETED");
    await sendAction("a-done-1", "ou_owner", "RD-DONE", "sha-act", "CLOSE_PR");
    assert.equal(store.getTask("RD-DONE")?.state, "COMPLETED");
    await sendAction("a-done-2", "ou_owner", "RD-DONE", "sha-act", "REQUEST_REWORK");
    assert.equal(store.getTask("RD-DONE")?.state, "COMPLETED");

    upsert("RD-MQ", "MERGE_QUEUE");
    await sendAction("a-mq-1", "ou_owner", "RD-MQ", "sha-act", "TAKE_OVER");
    assert.equal(store.getTask("RD-MQ")?.state, "MERGE_QUEUE");

    // 2. Mapped user without required role cannot trigger rework/takeover/close.
    upsert("RD-ESC", "ESCALATED");
    await sendAction("a-role-1", "ou_viewer", "RD-ESC", "sha-act", "CLOSE_PR");
    assert.equal(store.getTask("RD-ESC")?.state, "ESCALATED");
    await sendAction("a-role-2", "ou_viewer", "RD-ESC", "sha-act", "REQUEST_REWORK");
    assert.equal(store.getTask("RD-ESC")?.state, "ESCALATED");

    // 3. Authorized role may trigger rework or takeover while in ESCALATED state.
    await sendAction("a-ok-1", "ou_owner", "RD-ESC", "sha-act", "REQUEST_REWORK");
    assert.equal(store.getTask("RD-ESC")?.state, "REVIEW_FIX");

    upsert("RD-ESC-2", "ESCALATED");
    await sendAction("a-ok-2", "ou_owner", "RD-ESC-2", "sha-act", "TAKE_OVER");
    assert.equal(store.getTask("RD-ESC-2")?.state, "CLOSED");
  });
});
