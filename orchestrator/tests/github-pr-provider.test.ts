import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import {
  computeFilesSig,
  countReviewFixRoundsFromGithub,
  evaluateGithubPrApprovals,
  executeSoloL2Confirm,
  formatCheckRunTitle,
  GITHUB_ACTIONS_APP_ID,
  GithubPrHitlProvider,
  publishCheckRunWith403Fallback,
} from "../src/hitl/github-pr-provider.js";
import type { ApproversConfig } from "../src/types.js";

function jsonResp(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

describe("github-pr zero-infra approval and cross-round loop guard", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "rd-ghpr-"));
  });

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("mode: team enforces commit SHA binding, no self/bot approval, and L2 dual-role separation", async () => {
    const sha = "a".repeat(40);
    const approvers: ApproversConfig = {
      schema_version: "1.0",
      mode: "team",
      roles: {
        module_owner: ["alice", "bob"],
        security_or_arch_lead: ["alice", "charlie"],
      },
    };

    // Alice alone must be rejected even if she holds both roles.
    const singleFetch: typeof fetch = async () =>
      jsonResp([
        { user: { login: "alice", type: "User" }, state: "APPROVED", commit_id: sha, submitted_at: "2026-01-01T00:00:00Z" },
        { user: { login: "bot-ci", type: "Bot" }, state: "APPROVED", commit_id: sha, submitted_at: "2026-01-01T00:00:01Z" },
        { user: { login: "author", type: "User" }, state: "APPROVED", commit_id: sha, submitted_at: "2026-01-01T00:00:02Z" },
        { user: { login: "charlie", type: "User" }, state: "APPROVED", commit_id: "b".repeat(40), submitted_at: "2026-01-01T00:00:03Z" }, // stale SHA
      ]);

    const res1 = await evaluateGithubPrApprovals({
      ctx: { repo: "org/repo", token: "t", fetchFn: singleFetch },
      prNumber: 1,
      prAuthorLogin: "author",
      headSha: sha,
      riskLevel: "L2",
      requiredApprovals: 2,
      requiredRoles: ["module_owner", "security_or_arch_lead"],
      approvers,
    });
    assert.equal(res1.approved, false);
    assert.deepEqual(res1.validApprovers, ["alice"]);

    // Alice + Charlie approving the same commit SHA passes (distinct roles).
    const dualFetch: typeof fetch = async () =>
      jsonResp([
        { user: { login: "alice", type: "User" }, state: "APPROVED", commit_id: sha, submitted_at: "2026-01-01T00:00:00Z" },
        { user: { login: "charlie", type: "User" }, state: "APPROVED", commit_id: sha, submitted_at: "2026-01-01T00:01:00Z" },
      ]);
    const res2 = await evaluateGithubPrApprovals({
      ctx: { repo: "org/repo", token: "t", fetchFn: dualFetch },
      prNumber: 1,
      prAuthorLogin: "author",
      headSha: sha,
      riskLevel: "L2",
      requiredApprovals: 2,
      requiredRoles: ["module_owner", "security_or_arch_lead"],
      approvers,
    });
    assert.equal(res2.approved, true);
    assert.deepEqual(res2.missingRoles, []);
  });

  it("mode: solo verifies [SOLO_CONFIRMED] credentials and blocks deterministic waivers and TOCTOU", async () => {
    const sha = "c".repeat(40);
    const approvers: ApproversConfig = {
      schema_version: "1.0",
      mode: "solo",
      roles: {},
      solo_policy: { maintainer: "yqghlx", allow_l2_single_human_confirm: true },
    };

    // 1. Refuse waiving [BLOCKED:DETERMINISTIC].
    const blockedFetch: typeof fetch = async (url) => {
      const u = String(url);
      if (u.endsWith("/pulls/9")) return jsonResp({ head: { sha } });
      return jsonResp({
        check_runs: [
          { app: { id: GITHUB_ACTIONS_APP_ID }, output: { title: "[BLOCKED:DETERMINISTIC][sig:12345678]" } },
        ],
      });
    };
    const denied = await executeSoloL2Confirm({
      ctx: { repo: "org/repo", token: "t", fetchFn: blockedFetch },
      actor: "yqghlx",
      prNumber: 9,
      headSha: sha,
      reason: "I have carefully reviewed this change",
      approvers,
    });
    assert.equal(denied.ok, false);
    assert.match(denied.message, /\[BLOCKED:DETERMINISTIC\]/);

    // 2. Normal confirmation writes immutable credential and passes evaluation.
    let wroteCheckRun = false;
    let reran = false;
    const okFetch: typeof fetch = async (url, init) => {
      const u = String(url);
      if (u.endsWith("/pulls/9")) return jsonResp({ head: { sha } });
      if (u.includes("/check-runs") && init?.method === "POST") {
        wroteCheckRun = true;
        return jsonResp({ id: 1 }, 201);
      }
      if (u.endsWith("/rerun-failed-jobs")) {
        reran = true;
        return jsonResp({}, 201);
      }
      if (u.includes("/pulls/9/reviews")) return jsonResp([]);
      if (u.includes("reddragon%2Fl2-approval")) {
        return jsonResp({
          check_runs: [
            {
              app: { id: GITHUB_ACTIONS_APP_ID },
              conclusion: "success",
              output: { title: "[SOLO_CONFIRMED] by @yqghlx" },
            },
          ],
        });
      }
      return jsonResp({ check_runs: [{ app: { id: GITHUB_ACTIONS_APP_ID }, output: { title: "[AWAITING_APPROVAL][sig:abcd1234]" } }] });
    };
    const confirmed = await executeSoloL2Confirm({
      ctx: { repo: "org/repo", token: "t", fetchFn: okFetch },
      actor: "yqghlx",
      prNumber: 9,
      headSha: sha,
      reason: "Manual security review completed and confirmed",
      approvers,
      failedGateRunId: 99,
    });
    assert.equal(confirmed.ok, true);
    assert.equal(wroteCheckRun, true);
    assert.equal(reran, true);

    const evalRes = await evaluateGithubPrApprovals({
      ctx: { repo: "org/repo", token: "t", fetchFn: okFetch },
      prNumber: 9,
      prAuthorLogin: "yqghlx",
      headSha: sha,
      riskLevel: "L2",
      requiredApprovals: 2,
      requiredRoles: ["module_owner", "security_or_arch_lead"],
      approvers,
    });
    assert.equal(evalRes.approved, true);
    assert.equal(evalRes.soloConfirmed, true);
  });

  it("counts only [BLOCKED:REVIEW]+sig via real API chain and stops safely on low rate limit", async () => {
    const sig = computeFilesSig(["src/b.ts", "src/a.ts"]);
    assert.equal(sig, computeFilesSig(["src/a.ts", "src/b.ts"]));
    assert.equal(formatCheckRunTitle("[BLOCKED:REVIEW]", sig), `[BLOCKED:REVIEW][sig:${sig}]`);

    const mockFetch: typeof fetch = async (url) => {
      const u = String(url);
      if (u.includes("/actions/workflows/")) {
        return jsonResp(
          {
            workflow_runs: [
              { head_sha: "sha1", conclusion: "failure", actor: { login: "alice" }, pull_requests: [{ number: 5 }] },
              { head_sha: "sha1", conclusion: "failure", actor: { login: "alice" }, pull_requests: [{ number: 5 }] }, // duplicate rerun deduped
              { head_sha: "sha2", conclusion: "failure", actor: { login: "alice" }, pull_requests: [{ number: 5 }] },
              { head_sha: "sha3", conclusion: "failure", actor: { login: "alice" }, pull_requests: [{ number: 5 }] },
              { head_sha: "sha4", conclusion: "failure", actor: { login: "alice" }, pull_requests: [{ number: 5 }] },
            ],
          },
          200,
          { "x-ratelimit-remaining": "500" }
        );
      }
      if (u.includes("/commits/sha1/")) {
        return jsonResp(
          { check_runs: [{ app: { id: GITHUB_ACTIONS_APP_ID }, output: { title: `[BLOCKED:REVIEW][sig:${sig}]` } }] },
          200,
          { "x-ratelimit-remaining": "499" }
        );
      }
      if (u.includes("/commits/sha2/")) {
        return jsonResp(
          { check_runs: [{ app: { id: GITHUB_ACTIONS_APP_ID }, output: { title: "[INFRA_ERROR]" } }] },
          200,
          { "x-ratelimit-remaining": "498" }
        );
      }
      if (u.includes("/commits/sha3/")) {
        return jsonResp(
          { check_runs: [{ app: { id: GITHUB_ACTIONS_APP_ID }, output: { title: `[BLOCKED:DETERMINISTIC][sig:${sig}]` } }] },
          200,
          { "x-ratelimit-remaining": "50" } // below 100 triggers truncation before sha4
        );
      }
      throw new Error(`Should not query URL truncated by rate limit guard: ${u}`);
    };

    const res = await countReviewFixRoundsFromGithub({
      ctx: { repo: "org/repo", token: "t", fetchFn: mockFetch },
      workflowId: "reddragon-gate.yml",
      prNumber: 5,
      prAuthorLogin: "alice",
      filesSig: sig,
    });
    assert.equal(res.rounds, 1);
    assert.equal(res.inspectedShas, 3);
    assert.equal(res.rateLimited, true);
  });

  it("falls back to Step Summary on HTTP 403 read-only token without throwing", async () => {
    const res = await publishCheckRunWith403Fallback({
      ctx: {
        repo: "org/repo",
        token: "ro",
        fetchFn: async () => jsonResp({ message: "Resource not accessible by integration" }, 403),
      },
      name: "RedDragon Gate",
      headSha: "d".repeat(40),
      conclusion: "failure",
      title: "[BLOCKED:REVIEW][sig:11112222]",
      summary: "details",
    });
    assert.equal(res.ok, false);
    assert.equal(res.downgraded403, true);

    const summaryPath = join(tmpDir, "step-summary.md");
    const provider = new GithubPrHitlProvider({ summaryPath });
    await provider.notify({
      taskId: "RD-GH-1",
      riskLevel: "L1",
      trigger: "APPROVAL_REQUIRED",
      headSha: "d".repeat(40),
      summary: "Awaiting review",
      details: ["Detail 1"],
    });
    const content = readFileSync(summaryPath, "utf-8");
    assert.ok(content.includes("RD-GH-1"));
  });
});
