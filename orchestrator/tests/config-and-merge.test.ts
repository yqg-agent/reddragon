import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { afterEach, beforeEach, describe, it } from "node:test";
import { loadEffectiveConfigBundle, loadPreset } from "../src/config/loader.js";
import {
  mergeRiskPolicyMonotonic,
  mergeSecurityPolicyMonotonic,
} from "../src/config/merge-policy.js";
import {
  detectPolicyWeakening,
  formatPolicyWeakeningMarkdown,
} from "../src/config/policy-diff-guard.js";
import { validateCompliantHeterogeneousPair } from "../src/policy/trusted-policy.js";
import type { RiskPolicyConfig, SecurityPolicyConfig } from "../src/types.js";

function makeBaseRisk(): RiskPolicyConfig {
  return {
    schema_version: "2.1",
    trusted_policy_origin: { branch: "origin/main", protected_files: ["CODEOWNERS"] },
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
      anti_tamper: "off",
      reliability_checklist: "observe",
      ai_bug_review: "observe",
      ai_security_review: "observe",
      l0_auto_merge: "off",
    },
    levels: {
      L0: {
        max_changed_files: 20,
        max_changed_lines: 500,
        max_cost_usd: 2,
        required_human_approvals: 0,
        approver_roles: [],
        require_trusted_author: false,
        auto_merge: true,
        require_e2e_verify: false,
        require_heterogeneous_security_review: false,
        release_strategy: "staging_auto_prod_manual",
      },
      L1: {
        max_changed_files: 50,
        max_changed_lines: 2000,
        max_cost_usd: 5,
        required_human_approvals: 1,
        approver_roles: ["module_owner"],
        require_trusted_author: false,
        auto_merge: false,
        require_e2e_verify: true,
        require_heterogeneous_security_review: false,
        release_strategy: "staging_auto_prod_manual",
      },
      L2: {
        max_changed_files: null,
        max_changed_lines: null,
        max_cost_usd: 10,
        required_human_approvals: 1,
        approver_roles: ["module_owner", "security_or_arch_lead"],
        require_trusted_author: false,
        auto_merge: false,
        require_e2e_verify: true,
        require_heterogeneous_security_review: false,
        release_strategy: "staging_auto_prod_dual_confirm",
      },
    },
    path_rules: { L2: ["**/auth/**", "policies/**"], L1: ["src/**"], L0: ["doc/**"] },
    anti_tamper: {
      block_test_skip_patterns: ["\\.skip\\("],
      warn_suppression_patterns: [],
      assertion_patterns: ["\\bexpect\\("],
      test_file_patterns: ["tests/**"],
      block_assertion_net_decrease: true,
      block_test_file_deletion: false,
      block_skipped_count_increase: true,
      block_executed_count_decrease: true,
      max_coverage_drop_percent: 5.0,
      block_agent_dismiss_alerts: true,
    },
  };
}

function makeBaseSec(): SecurityPolicyConfig {
  return {
    schema_version: "2.1",
    data_residency: {
      enforce_no_cross_border: false,
      allowed_residency_tiers: ["on_prem", "cn_compliant", "global_zdr"],
      block_cli_telemetry: true,
      forbidden_egress_methods: ["POST"],
      allow_post_only_to: [],
    },
    allowed_models: [],
    model_policy: {
      mode: "endpoint_and_prefix",
      allowed_endpoint_hosts: ["api.deepseek.com", "api.anthropic.com"],
      provider_family_prefixes: {
        deepseek: ["deepseek-"],
        anthropic: ["claude-"],
        openai: ["gpt-"],
      },
      loopback_hosts: ["127.0.0.1", "localhost", "::1"],
    },
    scanner_mapping: {
      gitleaks: { default: "Important" },
      semgrep: {
        CRITICAL: "Important",
        HIGH: "Important",
        MEDIUM: { L0: "Nit", L1: "Nit", L2: "Important" },
        LOW: "Nit",
      },
      osv_scanner: { min_blocking_cvss: 7 },
      license: { blocked_licenses: ["AGPL-3.0-only"] },
    },
    trigger_auth: {
      allowed_author_associations: ["OWNER"],
      max_concurrent_tasks_per_repo: 2,
      daily_budget_usd: 50,
    },
  };
}

describe("Config hierarchy, 3 presets, monotonic merge, and Policy Diff Guard", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "rd-cfg-"));
  });

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("loads all 3 built-in presets and validates core floor fields", () => {
    const pub = loadPreset("public-cloud");
    const solo = loadPreset("local-solo");
    const ent = loadPreset("airgapped-enterprise");

    assert.equal(pub.floor.model_policy_mode, "endpoint_and_prefix");
    assert.equal(solo.floor.model_policy_mode, "loopback_only");
    assert.equal(ent.floor.model_policy_mode, "strict_id");
    assert.equal(ent.floor.enforce_no_cross_border, true);
    assert.equal(ent.hitl_provider, "feishu");
  });

  it("monotonic merge forbids weakening gate modes, dropping protected paths, or relaxing thresholds", () => {
    const risk = mergeRiskPolicyMonotonic(makeBaseRisk(), [
      {
        protected_files: ["extra-locked/**"],
        gate_modes: { anti_tamper: "enforce", ai_security_review: "enforce" },
        block_test_file_deletion: true,
        require_trusted_author_for_l0: true,
        require_heterogeneous_security_review: true,
        required_human_approvals: { L2: 2 },
        max_changed_files: { L0: 10 },
        max_changed_lines: { L0: 300 },
        max_coverage_drop_percent: 1.0,
      },
    ]);

    assert.ok(risk.policy.trusted_policy_origin.protected_files.includes("CODEOWNERS"));
    assert.ok(risk.policy.trusted_policy_origin.protected_files.includes(".reddragon/**"));
    assert.ok(risk.policy.trusted_policy_origin.protected_files.includes("extra-locked/**"));
    assert.equal(risk.policy.gate_modes.anti_tamper, "enforce");
    assert.equal(risk.policy.anti_tamper.block_test_file_deletion, true);
    assert.equal(risk.policy.levels.L0.require_trusted_author, true);
    assert.equal(risk.policy.levels.L1.require_heterogeneous_security_review, true);
    assert.equal(risk.policy.levels.L2.required_human_approvals, 2);
    assert.equal(risk.policy.levels.L0.max_changed_files, 10);
    assert.equal(risk.policy.levels.L0.max_changed_lines, 300);
    assert.equal(risk.policy.anti_tamper.max_coverage_drop_percent, 1.0);
    assert.ok(risk.clampedWarnings.length >= 6);

    const sec = mergeSecurityPolicyMonotonic(makeBaseSec(), [
      { model_policy_mode: "strict_id", enforce_no_cross_border: true },
    ]);
    assert.equal(sec.policy.model_policy?.mode, "strict_id");
    assert.equal(sec.policy.data_residency.enforce_no_cross_border, true);
  });

  it("Policy Diff Guard detects all relaxations and renders warning Markdown", () => {
    const baseRisk = makeBaseRisk();
    baseRisk.gate_modes.anti_tamper = "enforce";
    baseRisk.levels.L2.required_human_approvals = 2;
    const headRisk = structuredClone(baseRisk);
    headRisk.gate_modes.anti_tamper = "observe";
    headRisk.levels.L2.required_human_approvals = 1;
    headRisk.path_rules.L2 = ["policies/**"]; // removed **/auth/**

    const baseSec = makeBaseSec();
    baseSec.data_residency.enforce_no_cross_border = true;
    baseSec.model_policy!.mode = "strict_id";
    const headSec = structuredClone(baseSec);
    headSec.data_residency.enforce_no_cross_border = false;
    headSec.model_policy!.mode = "endpoint_and_prefix";

    const items = detectPolicyWeakening({ baseRisk, headRisk, baseSecurity: baseSec, headSecurity: headSec });
    assert.ok(items.some((i) => i.field === "gate_modes.anti_tamper"));
    assert.ok(items.some((i) => i.field === "levels.L2.required_human_approvals"));
    assert.ok(items.some((i) => i.field === "path_rules.L2"));
    assert.ok(items.some((i) => i.field === "data_residency.enforce_no_cross_border"));
    assert.ok(items.some((i) => i.field === "model_policy.mode"));

    const md = formatPolicyWeakeningMarkdown(items);
    assert.ok(md.includes("Policy Diff Guard"));
  });

  it("model_policy_mode enforces endpoint_and_prefix and loopback_only rules", () => {
    const sec = makeBaseSec();

    // Public cloud allows allowlisted hosts with heterogeneous vendor prefixes.
    assert.equal(
      validateCompliantHeterogeneousPair({
        codingModelId: "deepseek-chat",
        securityModelId: "claude-sonnet-4-5",
        securityPolicy: sec,
        codingEndpointUrl: "https://api.deepseek.com/v1",
        securityEndpointUrl: "https://api.anthropic.com",
      }).ok,
      true
    );

    // Public cloud blocks unapproved hosts.
    assert.equal(
      validateCompliantHeterogeneousPair({
        codingModelId: "deepseek-chat",
        securityModelId: "claude-sonnet-4-5",
        securityPolicy: sec,
        codingEndpointUrl: "https://evil.example.com/v1",
        securityEndpointUrl: "https://api.anthropic.com",
      }).ok,
      false
    );

    // Public cloud blocks same-vendor pseudo-heterogeneous pairs.
    assert.equal(
      validateCompliantHeterogeneousPair({
        codingModelId: "deepseek-chat",
        securityModelId: "deepseek-reasoner",
        securityPolicy: sec,
        codingEndpointUrl: "https://api.deepseek.com/v1",
        securityEndpointUrl: "https://api.deepseek.com/v1",
      }).ok,
      false
    );

    // Public cloud fails closed on missing URL or plaintext HTTP.
    assert.equal(
      validateCompliantHeterogeneousPair({
        codingModelId: "deepseek-chat",
        securityModelId: "claude-sonnet-4-5",
        securityPolicy: sec,
      }).ok,
      false
    );
    assert.equal(
      validateCompliantHeterogeneousPair({
        codingModelId: "deepseek-chat",
        securityModelId: "claude-sonnet-4-5",
        securityPolicy: sec,
        codingEndpointUrl: "http://api.deepseek.com/v1",
        securityEndpointUrl: "https://api.anthropic.com",
      }).ok,
      false
    );

    // loopback_only blocks public hosts and missing URLs, allows IPv4/IPv6 loopback, and warns on same family.
    const localSec = structuredClone(sec);
    localSec.model_policy!.mode = "loopback_only";
    assert.equal(
      validateCompliantHeterogeneousPair({
        codingModelId: "qwen2.5-coder",
        securityModelId: "qwen2.5-coder",
        securityPolicy: localSec,
        codingEndpointUrl: "https://api.openai.com/v1",
        securityEndpointUrl: "http://127.0.0.1:11434/v1",
      }).ok,
      false
    );
    assert.equal(
      validateCompliantHeterogeneousPair({
        codingModelId: "my-local-model",
        securityModelId: "my-local-model",
        securityPolicy: localSec,
        codingEndpointUrl: "http://127.0.0.1:11434/v1",
      }).ok,
      false
    );
    const localOk = validateCompliantHeterogeneousPair({
      codingModelId: "my-local-model",
      securityModelId: "my-local-model",
      securityPolicy: localSec,
      codingEndpointUrl: "http://127.0.0.1:11434/v1",
      securityEndpointUrl: "http://[::1]:11434/v1",
    });
    assert.equal(localOk.ok, true);
    assert.ok(localOk.warning);
  });

  it("mergeModelPolicyMode rejects leaving loopback_only and intersects host allowlists case-insensitively", () => {
    const baseSec = makeBaseSec();
    baseSec.model_policy!.mode = "endpoint_and_prefix";
    baseSec.model_policy!.allowed_endpoint_hosts = ["API.OPENAI.COM", "evil.example.com"];

    // loopback_only floor cannot be relaxed to endpoint_and_prefix or strict_id.
    const lockedLocal = mergeSecurityPolicyMonotonic(baseSec, [
      {
        model_policy_mode: "loopback_only",
        allowed_endpoint_hosts: ["api.openai.com", "api.anthropic.com"],
      },
    ]);
    assert.equal(lockedLocal.policy.model_policy?.mode, "loopback_only");
    assert.deepEqual(lockedLocal.policy.model_policy?.allowed_endpoint_hosts, ["api.openai.com"]);

    // Empty intersection stays [] (fail-closed).
    const emptyIntersect = mergeSecurityPolicyMonotonic(baseSec, [
      {
        allowed_endpoint_hosts: ["api.zhipu.example"],
      },
    ]);
    assert.deepEqual(emptyIntersect.policy.model_policy?.allowed_endpoint_hosts, []);

    // Policy Diff Guard catches leaving loopback_only, new hosts, expanded trusted authors, and global_zdr relaxations.
    const baseRisk = makeBaseRisk();
    const headRisk = structuredClone(baseRisk);
    headRisk.trusted_authors.users.push("new-outsider");

    const guardBaseSec = makeBaseSec();
    guardBaseSec.model_policy!.mode = "loopback_only";
    const guardHeadSec = structuredClone(guardBaseSec);
    guardHeadSec.model_policy!.mode = "endpoint_and_prefix";
    guardHeadSec.model_policy!.allowed_endpoint_hosts!.push("new-evil.example.com");
    guardHeadSec.allowed_models.push({
      id: "new-zdr",
      provider_family: "openai",
      residency: "global_zdr",
      zero_data_retention: true,
      roles: ["coding"],
    });
    const findings = detectPolicyWeakening({
      baseRisk,
      headRisk,
      baseSecurity: guardBaseSec,
      headSecurity: guardHeadSec,
    });
    const fields = new Set(findings.map((f) => f.field));
    assert.ok(fields.has("model_policy.mode"));
    assert.ok(fields.has("model_policy.allowed_endpoint_hosts"));
    assert.ok(fields.has("trusted_authors.users"));
    assert.ok(fields.has("allowed_models.new-zdr"));
  });

  it("loadEffectiveConfigBundle loads from the protected base branch and applies preset floors", () => {
    const repo = join(tmpDir, "repo");
    mkdirSync(repo, { recursive: true });
    execFileSync("git", ["init", "-b", "main"], { cwd: repo });
    execFileSync("git", ["config", "user.email", "t@rd.dev"], { cwd: repo });
    execFileSync("git", ["config", "user.name", "Tester"], { cwd: repo });

    const write = (rel: string, content: string) => {
      mkdirSync(dirname(join(repo, rel)), { recursive: true });
      writeFileSync(join(repo, rel), content, "utf-8");
    };
    write(".reddragon/config.yaml", `schema_version: "1.0"\npreset: "airgapped-enterprise"\n`);
    write("policies/risk-policy.yaml", JSON.stringify(makeBaseRisk()));
    write("policies/security-policy.yaml", JSON.stringify(makeBaseSec()));
    write(".reddragon/approvers.yaml", `schema_version: "1.0"\nmode: "solo"\nroles: {}\nsolo_policy:\n  maintainer: "alice"\n  allow_l2_single_human_confirm: true\n`);
    execFileSync("git", ["add", "."], { cwd: repo });
    execFileSync("git", ["commit", "-m", "init"], { cwd: repo });

    const bundle = loadEffectiveConfigBundle({ repoDir: repo, trustedRef: "main" });
    assert.equal(bundle.preset.name, "airgapped-enterprise");
    assert.equal(bundle.securityPolicy.model_policy?.mode, "strict_id");
    assert.equal(bundle.securityPolicy.data_residency.enforce_no_cross_border, true);
    assert.equal(bundle.riskPolicy.gate_modes.anti_tamper, "enforce");
    assert.equal(bundle.approvers?.solo_policy?.maintainer, "alice");
  });
});
