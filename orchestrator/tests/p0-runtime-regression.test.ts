import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import {
  parseGitleaksReport,
  parseSemgrepReport,
  runCiGate,
} from "../src/entries/ci-entry.js";
import {
  ArtifactReleaseController,
  type ReleaseDriver,
  type ReleaseStartInput,
} from "../src/release/release-controller.js";
import type { DualReviewEngine } from "../src/reviewers/dual-review.js";
import { DockerSandboxRunner } from "../src/runner/docker-runner.js";
import { SqliteStateStore } from "../src/store/sqlite-store.js";
import type {
  EscalationCardPayload,
  HumanNotifier,
  SecurityPolicyConfig,
  TaskInput,
} from "../src/types.js";

describe("Runtime P0 security and end-to-end regressions", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "rd-p0-rt-"));
  });

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("P0-1 & P0-4: artifact archiving blocks symlinks and redacts secrets in logs", () => {
    const repoDir = join(tmpDir, "repo");
    const archiveDir = join(tmpDir, "archive");
    const artifactsDir = join(tmpDir, "artifacts");
    mkdirSync(repoDir, { recursive: true });
    mkdirSync(artifactsDir, { recursive: true });

    // Create a log containing a sensitive token and a symlink pointing outside the sandbox.
    const secretHostFile = join(tmpDir, "host-secret.txt");
    writeFileSync(secretHostFile, "TOP_SECRET_HOST_DATA", "utf-8");
    writeFileSync(
      join(artifactsDir, "verify.log"),
      "Authorization: Bearer sk-1234567890abcdef1234567890abcdef\n",
      "utf-8"
    );
    symlinkSync(secretHostFile, join(artifactsDir, "evil-link.log"));

    const runner = new DockerSandboxRunner({
      network: "sandbox-isolated",
      repoWorktreeDir: repoDir,
      archiveRootDir: archiveDir,
    });

    const task = { task_id: "RD-ART-1", run_attempt: 1 } as TaskInput;
    const outDir = runner.archiveArtifacts(task, artifactsDir, "");

    assert.equal(existsSync(join(outDir, "evil-link.log")), false);
    const archivedLog = readFileSync(join(outDir, "verify.log"), "utf-8");
    assert.ok(!archivedLog.includes("sk-1234567890abcdef1234567890abcdef"));
    const stderrLog = readFileSync(join(outDir, "runner-stderr.log"), "utf-8");
    assert.ok(stderrLog.includes("evil-link.log"));
  });

  it("P0-1: exported policy snapshot includes executable skills/verify/run.sh", () => {
    const repoDir = join(tmpDir, "verify-repo");
    const policyDir = join(tmpDir, "policy-snap");
    mkdirSync(join(repoDir, "skills/verify"), { recursive: true });
    mkdirSync(policyDir, { recursive: true });

    execFileSync("git", ["init", "-b", "main"], { cwd: repoDir });
    execFileSync("git", ["config", "user.email", "t@rd.dev"], { cwd: repoDir });
    execFileSync("git", ["config", "user.name", "Tester"], { cwd: repoDir });
    writeFileSync(join(repoDir, "skills/verify/run.sh"), "#!/usr/bin/env bash\necho ok\n", "utf-8");
    execFileSync("git", ["add", "."], { cwd: repoDir });
    execFileSync("git", ["commit", "-m", "add verify"], { cwd: repoDir });

    const runner = new DockerSandboxRunner({
      network: "sandbox-isolated",
      repoWorktreeDir: repoDir,
      archiveRootDir: join(tmpDir, "archive"),
      trustedRef: "main",
    });
    // Invoke internal snapshot exporter to verify real file contents and executable mode.
    (runner as unknown as { exportTrustedPolicySnapshot(dir: string): void }).exportTrustedPolicySnapshot(
      policyDir
    );
    const exported = join(policyDir, "skills/verify/run.sh");
    assert.equal(existsSync(exported), true);
    assert.ok((statSync(exported).mode & 0o111) !== 0);
  });

  it("P0-2: release controller passes headSha to cards and rejects duplicate resumes outside AWAITING_HUMAN", async () => {
    const store = new SqliteStateStore(join(tmpDir, "state.db"));
    try {
      store.upsertTask({
        task_id: "RD-REL-1",
        repo: "yqg-agent/reddragon",
        pr_number: 1,
        state: "MERGE_QUEUE",
        risk_level: "L1",
        trusted_author: true,
        base_sha: "base",
        head_sha: "deadbeef1234567890",
        infra_retries: 0,
        local_fix_rounds: 0,
        review_fix_rounds: 0,
        actual_cost_usd: 0,
        locked_paths: [],
      });

      let deployCalls = 0;
      const driver: ReleaseDriver = {
        deploy: async () => {
          deployCalls += 1;
        },
        probe: async () => ({
          httpHealthy: true,
          smokeHealthy: true,
          podRestartsIn5m: 0,
        }),
        rollback: async () => {},
      };
      const cards: EscalationCardPayload[] = [];
      const notifier: HumanNotifier = {
        sendEscalationCard: async (p) => {
          cards.push(p);
        },
      };

      const ctrl = new ArtifactReleaseController({
        driver,
        store,
        notifier,
        sleepFn: async () => {},
      });

      const input: ReleaseStartInput = {
        releaseId: "rel-001",
        taskId: "RD-REL-1",
        headSha: "deadbeef1234567890",
        riskLevel: "L1",
        artifactDigest: "sha256:aaa",
        previousStableDigest: "sha256:prev",
        changedFiles: ["src/app.ts"],
        stagingObserveMinutes: 0.01,
        prodObserveMinutes: 0.01,
        pollIntervalMs: 1000,
      };

      const startRes = await ctrl.startRelease(input);
      assert.equal(startRes.status, "AWAITING_PROD_APPROVAL");
      assert.equal(cards[0]?.trigger, "STAGE_CONFIRM_REQUIRED");
      assert.equal(cards[0]?.headSha, "deadbeef1234567890");

      const resumeRes = await ctrl.resumeRelease(input, "alice");
      assert.equal(resumeRes.status, "PROMOTED");

      // Second resume must be rejected by persisted state check.
      await assert.rejects(() => ctrl.resumeRelease(input, "alice"), /AWAITING_HUMAN/);
      assert.equal(deployCalls, 2);
    } finally {
      store.close();
    }
  });

  it("P0-3: missing or empty CI reports fail closed, and dual-review blockers block the gate", async () => {
    const secPolicy = {
      scanner_mapping: {
        gitleaks: { default: "Important" },
        semgrep: {
          CRITICAL: "Important",
          HIGH: "Important",
          MEDIUM: { L0: "Nit", L1: "Important", L2: "Important" },
          LOW: "Nit",
        },
      },
    } as unknown as SecurityPolicyConfig;

    assert.throws(() => parseGitleaksReport(join(tmpDir, "missing-gl.json"), secPolicy), /Fail-Closed/);
    assert.throws(() => parseSemgrepReport(join(tmpDir, "missing-sg.json"), "L1", secPolicy), /Fail-Closed/);

    const emptyFile = join(tmpDir, "empty.json");
    writeFileSync(emptyFile, "   \n", "utf-8");
    assert.throws(() => parseGitleaksReport(emptyFile, secPolicy), /Fail-Closed/);
    assert.throws(() => parseSemgrepReport(emptyFile, "L1", secPolicy), /Fail-Closed/);

    const repoDir = join(tmpDir, "ci-repo");
    mkdirSync(join(repoDir, "policies"), { recursive: true });
    execFileSync("git", ["init", "-b", "main"], { cwd: repoDir });
    execFileSync("git", ["config", "user.email", "t@rd.dev"], { cwd: repoDir });
    execFileSync("git", ["config", "user.name", "Tester"], { cwd: repoDir });

    writeFileSync(
      join(repoDir, "policies/risk-policy.yaml"),
      `schema_version: "2.1"
trusted_policy_origin: { branch: "origin/main", protected_files: ["CODEOWNERS"] }
gate_modes: { anti_tamper: "enforce", ai_bug_review: "enforce", reliability_checklist: "enforce", ai_security_review: "enforce", l0_auto_merge: "observe" }
levels:
  L0: { auto_merge: true, required_human_approvals: 0, approver_roles: [], require_heterogeneous_security_review: false, max_changed_files: 10, max_changed_lines: 300, require_trusted_author: true }
  L1: { auto_merge: false, required_human_approvals: 1, approver_roles: ["module_owner"], require_heterogeneous_security_review: true, max_changed_files: null, max_changed_lines: null, require_trusted_author: false }
  L2: { auto_merge: false, required_human_approvals: 2, approver_roles: ["module_owner"], require_heterogeneous_security_review: true, max_changed_files: null, max_changed_lines: null, require_trusted_author: false }
path_rules: { L2: [], L1: ["src/**"], L0: ["doc/**"] }
anti_tamper: { test_file_patterns: ["**/*.test.ts"], block_test_file_deletion: true, block_test_skip_patterns: [], warn_suppression_patterns: [], assertion_patterns: [], block_assertion_net_decrease: false, block_skipped_count_increase: false, block_executed_count_decrease: false, max_coverage_drop_percent: 1.0 }
`
    );
    writeFileSync(
      join(repoDir, "policies/security-policy.yaml"),
      `scanner_mapping: { gitleaks: { default: "Important" }, semgrep: { CRITICAL: "Important", HIGH: "Important", MEDIUM: { L0: "Nit", L1: "Important", L2: "Important" }, LOW: "Nit" } }\n`
    );
    execFileSync("git", ["add", "."], { cwd: repoDir });
    execFileSync("git", ["commit", "-m", "base"], { cwd: repoDir });
    const baseSha = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repoDir, encoding: "utf-8" }).trim();

    mkdirSync(join(repoDir, "src"), { recursive: true });
    writeFileSync(join(repoDir, "src/a.ts"), "export const x = 1;\n");
    execFileSync("git", ["add", "."], { cwd: repoDir });
    execFileSync("git", ["commit", "-m", "feat"], { cwd: repoDir });
    const headSha = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repoDir, encoding: "utf-8" }).trim();

    const mockEngine = {
      run: async () => ({
        headSha,
        diffRange: `${baseSha}...${headSha}`,
        incremental: false,
        passed: false,
        blockingFindings: [
          {
            fingerprint: "fp1",
            track: "BUG",
            severity: "Important",
            file: "src/a.ts",
            line: 1,
            title: "Null pointer dereference",
            evidence: "x",
            suggestion: "Add null check",
          },
        ],
        nitFindings: [],
        preExistingFindings: [],
        observedFindings: [],
        matchedReliabilityRules: [],
        summary: "1 Important",
        modelsUsed: {},
      }),
    } as unknown as DualReviewEngine;

    const res = await runCiGate({
      prRepoDir: repoDir,
      trustedRepoDir: repoDir,
      trustedRef: "HEAD",
      baseSha,
      headSha,
      trustedAuthor: true,
      dualReview: { engine: mockEngine, codingModelId: "glm-5.3-flash" },
    });

    assert.equal(res.passed, false);
    assert.equal(res.blockingReviewFindings.length, 1);
    assert.ok(res.summaryMarkdown.includes("Dual-Track AI Review Blockers"));
  });
});
