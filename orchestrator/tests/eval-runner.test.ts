import assert from "node:assert/strict";
import { resolve } from "node:path";
import { describe, it } from "node:test";
import {
  isEvalRegressionFree,
  loadEvalCasesFromDir,
  runEvalSuiteReplay,
  scoreEvalSuite,
  type EvalCase,
} from "../src/entries/eval-runner.js";
import { DualReviewEngine, type LlmReviewClient, type ReviewFinding } from "../src/reviewers/dual-review.js";
import type { RiskPolicyConfig, SecurityPolicyConfig } from "../src/types.js";

const makeFinding = (
  fingerprint: string,
  file: string,
  title: string,
  severity: ReviewFinding["severity"] = "Important"
): ReviewFinding => ({
  fingerprint,
  track: "BUG",
  severity,
  file,
  line: 10,
  title,
  evidence: "",
  suggestion: "",
});

describe("eval-runner staged recall and regression gating", () => {
  it("breaks down raw / postVoter / final recall and identifies Voter false negatives", () => {
    const cases: EvalCase[] = [
      {
        id: "pos-1",
        kind: "positive",
        expected_bug_summary: "Missing timeout",
        expected_file: "a.ts",
        expected_keywords: ["timeout"],
      },
      {
        id: "pos-2",
        kind: "positive",
        expected_bug_summary: "Null pointer crash",
        expected_file: "b.ts",
        expected_keywords: ["null pointer"],
      },
      {
        id: "neg-1",
        kind: "negative",
        expected_bug_summary: "Clean PR",
        expected_keywords: [],
      },
    ];

    const report = scoreEvalSuite(cases, [
      {
        caseId: "pos-1",
        rawFindings: [makeFinding("f1", "a.ts", "fetch missing timeout")],
        postVoterFindings: [makeFinding("f1", "a.ts", "fetch missing timeout")],
        finalFindings: [makeFinding("f1", "a.ts", "fetch missing timeout")],
      },
      {
        caseId: "pos-2",
        rawFindings: [makeFinding("f2", "b.ts", "Possible null pointer")],
        postVoterFindings: [],
        finalFindings: [],
      },
      {
        caseId: "neg-1",
        rawFindings: [],
        postVoterFindings: [],
        finalFindings: [makeFinding("fp1", "c.ts", "False positive blocker", "Important")],
      },
    ]);

    assert.equal(report.rawRecall, 1);
    assert.equal(report.postVoterRecall, 0.5);
    assert.equal(report.finalRecall, 0.5);
    assert.equal(report.falsePositiveRate, 1);
    assert.deepEqual(report.droppedByVoterCases, ["pos-2"]);
    assert.deepEqual(report.falsePositiveCases, ["neg-1"]);

    const regCheck = isEvalRegressionFree(
      { ...report, finalRecall: 1, falsePositiveRate: 0 },
      report
    );
    assert.equal(regCheck.ok, false);
    assert.equal(regCheck.reasons.length, 2);
  });

  it("loads and replays all 14 public evals .diff fixtures through DualReviewEngine", async () => {
    const tuningDir = resolve(process.cwd(), "..", "evals/tuning");
    const holdoutDir = resolve(process.cwd(), "..", "evals/holdout");
    const tuning = loadEvalCasesFromDir(tuningDir);
    const holdout = loadEvalCasesFromDir(holdoutDir);
    assert.ok(tuning.length >= 8, `Insufficient tuning cases: ${tuning.length}`);
    assert.ok(holdout.length >= 6, `Insufficient holdout cases: ${holdout.length}`);

    for (const c of [...tuning, ...holdout]) {
      assert.ok(c.id && c.expected_bug_summary && c.diff_file);
      assert.ok(c.kind === "positive" || c.kind === "negative");
      if (c.kind === "positive") {
        assert.ok(c.expected_keywords.length > 0, `${c.id} positive case is missing expected_keywords`);
      }
    }

    const riskPolicy: RiskPolicyConfig = {
      schema_version: "2.1",
      trusted_policy_origin: { branch: "main", protected_files: [] },
      trusted_authors: { teams: [], users: [], allow_bots: [] },
      defaults: {
        infra_retry_limit: 2,
        infra_backoff_seconds: [1, 2],
        local_verify_max_rounds: 3,
        review_remediate_max_rounds: 3,
        max_wall_time_sec: 1800,
        invalidate_approvals_on_new_commit: true,
      },
      gate_modes: {
        anti_tamper: "enforce",
        reliability_checklist: "off",
        ai_bug_review: "enforce",
        ai_security_review: "off",
        l0_auto_merge: "off",
      },
      levels: {
        L0: { max_changed_files: 10, max_changed_lines: 300, max_cost_usd: 2, required_human_approvals: 0, approver_roles: [], require_trusted_author: true, auto_merge: true, require_e2e_verify: false, require_heterogeneous_security_review: false, release_strategy: "staging_auto_prod_manual" },
        L1: { max_changed_files: 40, max_changed_lines: 1200, max_cost_usd: 5, required_human_approvals: 1, approver_roles: ["module_owner"], require_trusted_author: false, auto_merge: false, require_e2e_verify: true, require_heterogeneous_security_review: false, release_strategy: "staging_auto_prod_manual" },
        L2: { max_changed_files: null, max_changed_lines: null, max_cost_usd: 10, required_human_approvals: 2, approver_roles: ["module_owner"], require_trusted_author: false, auto_merge: false, require_e2e_verify: true, require_heterogeneous_security_review: false, release_strategy: "staging_auto_prod_dual_confirm" },
      },
      path_rules: { L2: [], L1: ["**"], L0: [] },
      anti_tamper: {
        block_test_skip_patterns: [],
        warn_suppression_patterns: [],
        assertion_patterns: [],
        test_file_patterns: [],
        block_assertion_net_decrease: false,
        block_test_file_deletion: false,
        block_skipped_count_increase: false,
        block_executed_count_decrease: false,
        max_coverage_drop_percent: 1,
        block_agent_dismiss_alerts: false,
      },
    };
    const secPolicy: SecurityPolicyConfig = {
      schema_version: "2.1",
      data_residency: {
        enforce_no_cross_border: false,
        allowed_residency_tiers: ["on_prem"],
        block_cli_telemetry: true,
        forbidden_egress_methods: ["POST"],
        allow_post_only_to: ["reddragon-llm-gateway"],
      },
      allowed_models: [
        { id: "mock-a", provider_family: "a", residency: "on_prem", roles: ["coding", "bug_review", "voter"] },
      ],
      scanner_mapping: {
        gitleaks: { default: "Important" },
        semgrep: { CRITICAL: "Important", HIGH: "Important", MEDIUM: { L0: "Nit", L1: "Nit", L2: "Important" }, LOW: "Nit" },
        osv_scanner: { min_blocking_cvss: 7 },
        license: { blocked_licenses: [] },
      },
      trigger_auth: { allowed_author_associations: ["OWNER"], max_concurrent_tasks_per_repo: 1, daily_budget_usd: 10 },
    };

    const byFile = new Map(
      [...tuning, ...holdout]
        .filter((c) => c.kind === "positive" && c.expected_file)
        .map((c) => [c.expected_file!, c])
    );

    const makeMockEngine = (dropCaseId?: string): DualReviewEngine => {
      const llm: LlmReviewClient = {
        completeJson: async <T>(req: { systemPrompt: string; userPrompt: string }) => {
          if (req.systemPrompt.includes("skeptical review verifier")) {
            const match = req.userPrompt.match(/Candidate findings:\n([\s\S]*?)\n\n<untrusted_/);
            const candidates = match ? (JSON.parse(match[1] ?? "[]") as ReviewFinding[]) : [];
            return {
              verified: candidates.filter((f) => f.fingerprint !== `fp-${dropCaseId}`),
            } as T;
          }
          for (const [file, c] of byFile.entries()) {
            if (req.userPrompt.includes(`+++ b/${file}`)) {
              return {
                findings: [
                  makeFinding(`fp-${c.id}`, file, c.expected_keywords[0] ?? "bug"),
                ],
              } as T;
            }
          }
          return { findings: [] } as T;
        },
      };
      return new DualReviewEngine({
        llm,
        bugScannerModelId: "mock-a",
        voterModelId: "mock-a",
        securityReviewerModelId: "mock-a",
      });
    };

    // Full tuning suite replay applies cleanly.
    const tuningRes = await runEvalSuiteReplay({
      suiteDir: tuningDir,
      cases: tuning,
      engine: makeMockEngine(),
      policy: riskPolicy,
      securityPolicy: secPolicy,
      codingModelId: "mock-a",
    });
    assert.equal(tuningRes.report.finalRecall, 1);
    assert.equal(tuningRes.report.falsePositiveRate, 0);

    // Holdout replay detects Voter dropping hold-001.
    const baseline = await runEvalSuiteReplay({
      suiteDir: holdoutDir,
      cases: holdout,
      engine: makeMockEngine(),
      policy: riskPolicy,
      securityPolicy: secPolicy,
      codingModelId: "mock-a",
    });
    const regressed = await runEvalSuiteReplay({
      suiteDir: holdoutDir,
      cases: holdout,
      engine: makeMockEngine("hold-001"),
      policy: riskPolicy,
      securityPolicy: secPolicy,
      codingModelId: "mock-a",
    });
    assert.equal(regressed.report.rawRecall, 1);
    assert.deepEqual(regressed.report.droppedByVoterCases, ["hold-001"]);
    const regCheck = isEvalRegressionFree(baseline.report, regressed.report, 0, 0);
    assert.equal(regCheck.ok, false);
    assert.ok(regCheck.reasons.length >= 2);
  });
});
