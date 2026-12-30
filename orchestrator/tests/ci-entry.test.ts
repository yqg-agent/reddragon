import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { afterEach, beforeEach, describe, it } from "node:test";
import { buildCiDualReviewFromEnv, runCiGate } from "../src/entries/ci-entry.js";
import type { SecurityPolicyConfig } from "../src/types.js";

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, { cwd, encoding: "utf-8" }).trim();
}

function commitFile(repoDir: string, relPath: string, content: string, msg: string): string {
  const full = join(repoDir, relPath);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, content, "utf-8");
  git(repoDir, ["add", relPath]);
  git(repoDir, ["commit", "-m", msg]);
  return git(repoDir, ["rev-parse", "HEAD"]);
}

const RISK_YAML = `
schema_version: "2.1"
trusted_policy_origin:
  branch: "origin/main"
  protected_files: ["policies/**", "AGENTS.md"]
trusted_authors:
  teams: ["maintainers"]
  users: ["Yqghlx"]
  allow_bots: []
defaults:
  infra_retry_limit: 2
  infra_backoff_seconds: [10, 30]
  local_verify_max_rounds: 3
  review_remediate_max_rounds: 3
  max_wall_time_sec: 1800
  invalidate_approvals_on_new_commit: true
gate_modes:
  anti_tamper: "enforce"
  reliability_checklist: "enforce"
  ai_bug_review: "enforce"
  ai_security_review: "enforce"
  l0_auto_merge: "off"
levels:
  L0:
    max_changed_files: 10
    max_changed_lines: 300
    max_cost_usd: 2.0
    required_human_approvals: 0
    approver_roles: []
    require_trusted_author: true
    auto_merge: true
    require_e2e_verify: false
    require_heterogeneous_security_review: false
    release_strategy: "staging_auto_prod_manual"
  L1:
    max_changed_files: 40
    max_changed_lines: 1200
    max_cost_usd: 5.0
    required_human_approvals: 1
    approver_roles: ["module_owner"]
    require_trusted_author: false
    auto_merge: false
    require_e2e_verify: true
    require_heterogeneous_security_review: true
    release_strategy: "staging_auto_prod_manual"
  L2:
    max_changed_files: null
    max_changed_lines: null
    max_cost_usd: 10.0
    required_human_approvals: 2
    approver_roles: ["module_owner", "security_or_arch_lead"]
    require_trusted_author: false
    auto_merge: false
    require_e2e_verify: true
    require_heterogeneous_security_review: true
    release_strategy: "staging_auto_prod_dual_confirm"
path_rules:
  L2: ["policies/**"]
  L1: ["src/**"]
  L0: ["doc/**"]
anti_tamper:
  block_test_skip_patterns: ["\\\\.skip\\\\("]
  warn_suppression_patterns: []
  assertion_patterns: ["\\\\bexpect\\\\("]
  test_file_patterns: ["tests/**"]
  block_assertion_net_decrease: true
  block_test_file_deletion: true
  block_skipped_count_increase: true
  block_executed_count_decrease: true
  max_coverage_drop_percent: 1.0
  block_agent_dismiss_alerts: true
`;

const SEC_YAML = `
schema_version: "2.1"
data_residency:
  enforce_no_cross_border: true
  allowed_residency_tiers: ["on_prem", "cn_compliant"]
  block_cli_telemetry: true
  forbidden_egress_methods: ["POST"]
  allow_post_only_to: ["reddragon-llm-gateway"]
allowed_models: []
scanner_mapping:
  gitleaks:
    default: "Important"
  semgrep:
    CRITICAL: "Important"
    HIGH: "Important"
    MEDIUM:
      L0: "Nit"
      L1: "Nit"
      L2: "Important"
    LOW: "Nit"
  osv_scanner:
    min_blocking_cvss: 7.0
  license:
    blocked_licenses: ["AGPL-3.0-only"]
trigger_auth:
  allowed_author_associations: ["OWNER", "MEMBER"]
  max_concurrent_tasks_per_repo: 3
  daily_budget_usd: 100.0
`;

describe("ci-entry dual-workspace gate and security report merging", () => {
  let trustedDir: string;
  let prDir: string;
  let reportDir: string;
  let baseSha: string;
  let headSha: string;

  beforeEach(() => {
    trustedDir = mkdtempSync(join(tmpdir(), "rd-ci-trusted-"));
    prDir = mkdtempSync(join(tmpdir(), "rd-ci-pr-"));
    reportDir = mkdtempSync(join(tmpdir(), "rd-ci-rep-"));

    git(trustedDir, ["init", "-b", "main"]);
    git(trustedDir, ["config", "user.email", "t@reddragon.invalid"]);
    git(trustedDir, ["config", "user.name", "Test"]);
    commitFile(trustedDir, "policies/risk-policy.yaml", RISK_YAML, "risk");
    commitFile(trustedDir, "policies/security-policy.yaml", SEC_YAML, "sec");

    git(prDir, ["init", "-b", "main"]);
    git(prDir, ["config", "user.email", "t@reddragon.invalid"]);
    git(prDir, ["config", "user.name", "Test"]);
    baseSha = commitFile(prDir, "README.md", "# pr\n", "base");
    headSha = commitFile(prDir, "doc/change.md", "ok\n", "pr change");
  });

  afterEach(() => {
    rmSync(trustedDir, { recursive: true, force: true });
    rmSync(prDir, { recursive: true, force: true });
    rmSync(reportDir, { recursive: true, force: true });
  });

  it("merges Gitleaks / Semgrep reports and blocks on high-severity findings", async () => {
    const gitleaksPath = join(reportDir, "gitleaks.json");
    const semgrepPath = join(reportDir, "semgrep.json");
    writeFileSync(
      gitleaksPath,
      JSON.stringify([{ RuleID: "generic-key", File: "doc/change.md", StartLine: 1, Description: "key" }]),
      "utf-8"
    );
    writeFileSync(
      semgrepPath,
      JSON.stringify({
        results: [
          {
            check_id: "cmd-inj",
            path: "doc/change.md",
            start: { line: 1 },
            extra: { severity: "ERROR", message: "injection" },
          },
        ],
      }),
      "utf-8"
    );

    const res = await runCiGate({
      prRepoDir: prDir,
      trustedRepoDir: trustedDir,
      trustedRef: "main",
      baseSha,
      headSha,
      trustedAuthor: true,
      gitleaksReportPath: gitleaksPath,
      semgrepReportPath: semgrepPath,
    });
    assert.equal(res.passed, false);
    assert.equal(res.riskLevel, "L0");
    assert.equal(res.blockingSecurityFindings.length, 2);
    assert.ok(res.summaryMarkdown.includes("BLOCKED"));
  });

  it("passes with no security alerts or protected-path edits and escalates untrusted L0 to L1", async () => {
    const res = await runCiGate({
      prRepoDir: prDir,
      trustedRepoDir: trustedDir,
      trustedRef: "main",
      baseSha,
      headSha,
      trustedAuthor: false,
    });
    assert.equal(res.passed, true);
    assert.equal(res.riskLevel, "L1");
    assert.ok(res.summaryMarkdown.includes("PASS"));
  });

  it("escalates maintainer non-agent/* protected-path PRs to L2 with warning; hard-blocks agent/* and untrusted authors", async () => {
    const protSha = commitFile(prDir, "policies/risk-policy.yaml", "schema_version: '2.1'\n", "modify policy");

    // 1. Maintainer human branch -> escalate to L2 + pinned warning for CODEOWNER review (passed=true).
    const maintainerRes = await runCiGate({
      prRepoDir: prDir,
      trustedRepoDir: trustedDir,
      trustedRef: "main",
      baseSha,
      headSha: protSha,
      headRef: "feat/update-workflow",
      trustedAuthor: true,
    });
    assert.equal(maintainerRes.passed, true);
    assert.equal(maintainerRes.riskLevel, "L2");
    assert.equal(maintainerRes.protectedPathsTouched.length, 1);
    assert.ok(maintainerRes.summaryMarkdown.includes("Protected Path Warning"));

    // 2. agent/* branch -> still hard-blocked (exit 10) even when trustedAuthor=true.
    const agentRes = await runCiGate({
      prRepoDir: prDir,
      trustedRepoDir: trustedDir,
      trustedRef: "main",
      baseSha,
      headSha: protSha,
      headRef: "agent/task-123",
      trustedAuthor: true,
    });
    assert.equal(agentRes.passed, false);
    assert.equal(agentRes.exitCode, 10);

    // 3. Untrusted author -> still hard-blocked (exit 10).
    const untrustedRes = await runCiGate({
      prRepoDir: prDir,
      trustedRepoDir: trustedDir,
      trustedRef: "main",
      baseSha,
      headSha: protSha,
      headRef: "feat/update-workflow",
      trustedAuthor: false,
    });
    assert.equal(untrustedRes.passed, false);
    assert.equal(untrustedRes.exitCode, 10);
  });

  it("allows same-repo human maintainers in trusted_authors.users while hard-blocking forks, agent/*, and bots", async () => {
    const protectedHead = commitFile(prDir, "AGENTS.md", "# updated\n", "touch protected");

    // Same-repo allowlisted login escalates to L2 even when author_association is COLLABORATOR (trustedAuthor=false).
    const allowedRes = await runCiGate({
      prRepoDir: prDir,
      trustedRepoDir: trustedDir,
      trustedRef: "main",
      baseSha,
      headSha: protectedHead,
      trustedAuthor: false,
      authorLogin: "yqghlx",
      isFork: false,
    });
    assert.equal(allowedRes.passed, true);
    assert.equal(allowedRes.riskLevel, "L2");
    assert.ok(allowedRes.summaryMarkdown.includes("Trusted Author: Yes"));

    // External fork PR is blocked even with a matching login.
    const forkRes = await runCiGate({
      prRepoDir: prDir,
      trustedRepoDir: trustedDir,
      trustedRef: "main",
      baseSha,
      headSha: protectedHead,
      trustedAuthor: false,
      authorLogin: "Yqghlx",
      isFork: true,
    });
    assert.equal(forkRes.passed, false);
    assert.equal(forkRes.exitCode, 10);

    // agent/* branch is blocked even with a matching login.
    const agentRes = await runCiGate({
      prRepoDir: prDir,
      trustedRepoDir: trustedDir,
      trustedRef: "main",
      baseSha,
      headSha: protectedHead,
      headRef: "agent/rd-1",
      trustedAuthor: false,
      authorLogin: "Yqghlx",
      isFork: false,
    });
    assert.equal(agentRes.passed, false);
    assert.equal(agentRes.exitCode, 10);

    // Bot account is blocked even if listed.
    const botRes = await runCiGate({
      prRepoDir: prDir,
      trustedRepoDir: trustedDir,
      trustedRef: "main",
      baseSha,
      headSha: protectedHead,
      trustedAuthor: false,
      authorLogin: "dependabot[bot]",
      isFork: false,
    });
    assert.equal(botRes.passed, false);
    assert.equal(botRes.exitCode, 10);
  });

  it("allows stale branches/forks with three-dot diff while hard-blocking orphan histories without a merge-base", async () => {
    // Fork a stale PR branch from baseSha, then advance main to diverge histories.
    git(prDir, ["checkout", "-b", "fork-branch", baseSha]);
    const forkHead = commitFile(prDir, "doc/fork-doc.md", "fork\n", "fork change");
    git(prDir, ["checkout", "main"]);
    const advancedBase = commitFile(prDir, "upstream.md", "upstream advance\n", "advance main");

    const forkRes = await runCiGate({
      prRepoDir: prDir,
      trustedRepoDir: trustedDir,
      trustedRef: "main",
      baseSha: advancedBase,
      headSha: forkHead,
      trustedAuthor: false,
      isFork: true,
    });
    assert.equal(forkRes.passed, true);
    assert.equal(forkRes.riskLevel, "L1");
    assert.ok(forkRes.summaryMarkdown.includes("1 file(s)"));

    // Orphan commits with no common merge-base must still be hard-blocked.
    git(prDir, ["checkout", "--orphan", "orphan-branch"]);
    git(prDir, ["rm", "-rf", "."]);
    const orphanHead = commitFile(prDir, "doc/orphan.md", "orphan\n", "orphan commit");
    const orphanRes = await runCiGate({
      prRepoDir: prDir,
      trustedRepoDir: trustedDir,
      trustedRef: "main",
      baseSha: advancedBase,
      headSha: orphanHead,
      trustedAuthor: false,
      isFork: true,
    });
    assert.equal(orphanRes.passed, false);
    assert.equal(orphanRes.exitCode, 10);
    assert.ok(orphanRes.summaryMarkdown.includes("merge-base"));
  });

  it("buildCiDualReviewFromEnv skips when credentials are unset and builds engine when configured", () => {
    const mockPolicy = {
      schema_version: "2.1",
      data_residency: {
        enforce_no_cross_border: false,
        allowed_residency_tiers: ["on_prem", "cn_compliant", "global_zdr"],
        block_cli_telemetry: true,
        forbidden_egress_methods: ["POST"],
        allow_post_only_to: ["reddragon-llm-gateway"],
      },
      allowed_models: [],
      scanner_mapping: {
        gitleaks: { default: "Important" },
        semgrep: {
          CRITICAL: "Important",
          HIGH: "Important",
          MEDIUM: { L0: "Nit", L1: "Nit", L2: "Important" },
          LOW: "Nit",
        },
        osv_scanner: { min_blocking_cvss: 7 },
        license: { blocked_licenses: [] },
      },
      trigger_auth: {
        allowed_author_associations: ["OWNER"],
        max_concurrent_tasks_per_repo: 3,
        daily_budget_usd: 100,
      },
    } satisfies SecurityPolicyConfig;

    assert.equal(buildCiDualReviewFromEnv(mockPolicy, {}), undefined);
    const configured = buildCiDualReviewFromEnv(mockPolicy, {
      ZHIPU_API_KEY: "dummy-zhipu",
      REDDRAGON_CODING_MODEL: "glm-5.3-flash",
    });
    assert.ok(configured);
    assert.equal(configured.codingModelId, "glm-5.3-flash");
  });

  it("folds previously reported review fingerprints and emits HTML marker for dedupe/metrics", async () => {
    const headSha = commitFile(prDir, "src/dedupe.ts", "export const v = 1;\n", "dedupe change");
    const mockEngine = {
      run: async () => ({
        headSha,
        diffRange: `${baseSha}...${headSha}`,
        incremental: false,
        passed: false,
        blockingFindings: [
          {
            fingerprint: "fp-old",
            track: "BUG",
            severity: "Important",
            file: "src/dedupe.ts",
            line: 1,
            title: "Old open issue",
            evidence: "ev",
            suggestion: "fix",
          },
          {
            fingerprint: "fp-new",
            track: "BUG",
            severity: "Important",
            file: "src/dedupe.ts",
            line: 1,
            title: "New blocking issue",
            evidence: "ev",
            suggestion: "fix",
          },
        ],
        nitFindings: [],
        preExistingFindings: [],
        observedFindings: [],
        matchedReliabilityRules: [],
        voterStats: {
          rawCandidates: 2,
          bypassedVoter: 0,
          postVoterVerified: 2,
          droppedByVoter: 0,
          rejectedUnknownFingerprints: 0,
        },
        summary: "2 Important / 0 Nit / 0 Pre-existing",
        modelsUsed: {},
      }),
    };

    const res = await runCiGate({
      prRepoDir: prDir,
      trustedRepoDir: trustedDir,
      trustedRef: "main",
      baseSha,
      headSha,
      trustedAuthor: true,
      previousFingerprints: ["fp-old"],
      dualReview: {
        engine: mockEngine as never,
        codingModelId: "onprem-deepseek",
      },
    });
    assert.equal(res.passed, false);
    assert.ok(res.summaryMarkdown.includes("<!-- reddragon-review fingerprints=fp-old,fp-new -->"));
    assert.ok(res.summaryMarkdown.includes("New blocking issue"));
    assert.ok(res.summaryMarkdown.includes("<details><summary>"));
    assert.ok(res.summaryMarkdown.includes("Old open issue"));
  });

  it("parses optional OSV-Scanner reports in observe (default) and enforce modes", async () => {
    const headSha = commitFile(prDir, "package-lock.json", "{}\n", "lockfile update");
    const osvPath = join(prDir, "..", "osv-mock.json");
    writeFileSync(
      osvPath,
      JSON.stringify({
        results: [
          {
            source: { path: "package-lock.json" },
            packages: [
              {
                package: { name: "vuln-pkg", version: "1.0.0" },
                vulnerabilities: [
                  {
                    id: "GHSA-0000-0000-0000",
                    summary: "Remote code execution",
                    database_specific: { severity: "HIGH" },
                    severity: [{ score: "8.8" }],
                  },
                ],
              },
            ],
          },
        ],
      }),
      "utf-8"
    );

    const obsRes = await runCiGate({
      prRepoDir: prDir,
      trustedRepoDir: trustedDir,
      trustedRef: "main",
      baseSha,
      headSha,
      trustedAuthor: true,
      osvReportPath: osvPath,
    });
    assert.equal(obsRes.passed, true);
    assert.ok(obsRes.observedViolations.some((v) => v.includes("GHSA-0000-0000-0000")));

    const enfRes = await runCiGate({
      prRepoDir: prDir,
      trustedRepoDir: trustedDir,
      trustedRef: "main",
      baseSha,
      headSha,
      trustedAuthor: true,
      osvReportPath: osvPath,
      osvMode: "enforce",
    });
    assert.equal(enfRes.passed, false);
    assert.ok(enfRes.blockingSecurityFindings.some((f) => f.title.includes("GHSA-0000-0000-0000")));
  });
});
