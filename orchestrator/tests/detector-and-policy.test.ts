import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { afterEach, beforeEach, describe, it } from "node:test";
import { detectRepoToolchains } from "../src/detector/toolchain-detector.js";
import {
  collectChangedFiles,
  evaluateRiskLevel,
  runHostPostCheck,
  validateCompliantHeterogeneousPair,
} from "../src/policy/trusted-policy.js";
import type { RiskPolicyConfig, SecurityPolicyConfig } from "../src/types.js";

const BASE_RISK_POLICY: RiskPolicyConfig = {
  schema_version: "2.1",
  trusted_policy_origin: {
    branch: "origin/main",
    protected_files: ["CODEOWNERS", "policies/**", "skills/verify/**", ".reddragon/**"],
  },
  trusted_authors: { teams: ["maintainers"], users: [], allow_bots: [] },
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
      max_changed_files: 3,
      max_changed_lines: 50,
      max_cost_usd: 2.0,
      required_human_approvals: 0,
      approver_roles: [],
      require_trusted_author: true,
      auto_merge: true,
      require_e2e_verify: false,
      require_heterogeneous_security_review: false,
      release_strategy: "staging_auto_prod_manual",
    },
    L1: {
      max_changed_files: 10,
      max_changed_lines: 200,
      max_cost_usd: 5.0,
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
      max_cost_usd: 10.0,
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
    L2: ["policies/**", "**/auth/**", "CODEOWNERS", "skills/verify/**"],
    L1: ["src/**", "orchestrator/**", "tests/**"],
    L0: ["doc/**", "**/*.md"],
  },
  anti_tamper: {
    block_test_skip_patterns: ["\\.skip\\(", "@pytest\\.mark\\.skip"],
    warn_suppression_patterns: ["@ts-ignore"],
    assertion_patterns: ["\\bexpect\\(", "\\bassert\\b"],
    test_file_patterns: ["tests/**", "**/*.test.*"],
    block_assertion_net_decrease: true,
    block_test_file_deletion: true,
    block_skipped_count_increase: true,
    block_executed_count_decrease: true,
    max_coverage_drop_percent: 1.0,
    block_agent_dismiss_alerts: true,
  },
};

const BASE_SECURITY_POLICY: SecurityPolicyConfig = {
  schema_version: "2.1",
  data_residency: {
    enforce_no_cross_border: true,
    allowed_residency_tiers: ["on_prem", "cn_compliant"],
    block_cli_telemetry: true,
    forbidden_egress_methods: ["POST", "PUT", "PATCH"],
    allow_post_only_to: ["reddragon-llm-gateway"],
  },
  allowed_models: [
    {
      id: "onprem-deepseek-a",
      provider_family: "deepseek",
      residency: "on_prem",
      roles: ["coding", "bug_review", "security_review"],
    },
    {
      id: "onprem-deepseek-b",
      provider_family: "deepseek",
      residency: "on_prem",
      roles: ["coding", "security_review"],
    },
    {
      id: "onprem-qwen",
      provider_family: "qwen",
      residency: "on_prem",
      roles: ["coding", "security_review"],
    },
  ],
  scanner_mapping: {
    gitleaks: { default: "Important" },
    semgrep: {
      CRITICAL: "Important",
      HIGH: "Important",
      MEDIUM: { L0: "Nit", L1: "Nit", L2: "Important" },
      LOW: "Nit",
    },
    osv_scanner: { min_blocking_cvss: 7.0 },
    license: { blocked_licenses: ["AGPL-3.0-only"] },
  },
  trigger_auth: {
    allowed_author_associations: ["OWNER", "MEMBER"],
    max_concurrent_tasks_per_repo: 3,
    daily_budget_usd: 100,
  },
};

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, { cwd, encoding: "utf-8" }).trim();
}

function writeAndCommit(repoDir: string, relPath: string, content: string, msg: string): string {
  const full = join(repoDir, relPath);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, content, "utf-8");
  git(repoDir, ["add", relPath]);
  git(repoDir, ["commit", "-m", msg]);
  return git(repoDir, ["rev-parse", "HEAD"]);
}

describe("ToolchainDetector 自适应探测测试", () => {
  let repoDir: string;

  beforeEach(() => {
    repoDir = mkdtempSync(join(tmpdir(), "rd-detect-"));
    git(repoDir, ["init", "-b", "main"]);
    git(repoDir, ["config", "user.email", "test@reddragon.invalid"]);
    git(repoDir, ["config", "user.name", "RedDragon Test"]);
  });

  afterEach(() => {
    rmSync(repoDir, { recursive: true, force: true });
  });

  it("自动识别 Python(uv) 与 Go 单仓与 Monorepo 子目录", () => {
    writeAndCommit(repoDir, "services/api/pyproject.toml", "[project]\nname='api'\n", "add py");
    writeAndCommit(repoDir, "services/api/uv.lock", "", "add uv lock");
    writeAndCommit(repoDir, "services/gw/go.mod", "module gw\n", "add go");

    const all = detectRepoToolchains(repoDir, { trustedRef: "main" });
    assert.equal(all.length, 2);

    const onlyGo = detectRepoToolchains(repoDir, {
      trustedRef: "main",
      changedFiles: ["services/gw/main.go"],
    });
    assert.equal(onlyGo.length, 1);
    assert.equal(onlyGo[0]?.stack, "go");
    assert.equal(onlyGo[0]?.image, "rd-sandbox-go:latest");
  });

  it("优先使用受保护主干显式 .reddragon/toolchain.yaml", () => {
    writeAndCommit(repoDir, "package.json", "{}", "add node");
    writeAndCommit(
      repoDir,
      ".reddragon/toolchain.yaml",
      `schema_version: "2.1"\nprofiles:\n  - stack: custom\n    image: corp/custom:digest\n    test_command: "make verify"\n`,
      "add explicit toolchain"
    );

    const profiles = detectRepoToolchains(repoDir, { trustedRef: "main" });
    assert.equal(profiles.length, 1);
    assert.equal(profiles[0]?.source, "explicit_config");
    assert.equal(profiles[0]?.image, "corp/custom:digest");
    assert.equal(profiles[0]?.test_command, "make verify");
  });

  it("无特征文件时回退到 custom fallback", () => {
    writeAndCommit(repoDir, "README.md", "# empty\n", "init");
    const profiles = detectRepoToolchains(repoDir, { trustedRef: "main" });
    assert.equal(profiles[0]?.stack, "custom");
    assert.equal(profiles[0]?.source, "fallback");
  });
});

describe("TrustedPolicy 三因子风险评级与双层防作弊测试", () => {
  let repoDir: string;
  let baseSha: string;

  beforeEach(() => {
    repoDir = mkdtempSync(join(tmpdir(), "rd-policy-"));
    git(repoDir, ["init", "-b", "main"]);
    git(repoDir, ["config", "user.email", "test@reddragon.invalid"]);
    git(repoDir, ["config", "user.name", "RedDragon Test"]);
    baseSha = writeAndCommit(
      repoDir,
      "tests/auth.test.ts",
      'expect(1).toBe(1);\nexpect(2).toBe(2);\n',
      "init"
    );
  });

  afterEach(() => {
    rmSync(repoDir, { recursive: true, force: true });
  });

  it("纯新增测试可为 L0，但修改已有测试与非可信作者均升为 L1", () => {
    assert.equal(
      evaluateRiskLevel([{ status: "A", path: "tests/new.test.ts" }], 20, true, BASE_RISK_POLICY),
      "L0"
    );
    // 修改已有测试文件 -> L1
    assert.equal(
      evaluateRiskLevel([{ status: "M", path: "tests/auth.test.ts" }], 10, true, BASE_RISK_POLICY),
      "L1"
    );
    // 非可信作者发起纯文档 -> L1
    assert.equal(
      evaluateRiskLevel([{ status: "M", path: "doc/a.md" }], 5, false, BASE_RISK_POLICY),
      "L1"
    );
    // 超过 L0 行数上限（50 行）自动升一级 -> L1
    assert.equal(
      evaluateRiskLevel([{ status: "M", path: "doc/a.md" }], 80, true, BASE_RISK_POLICY),
      "L1"
    );
    // auth 路径即使纯新增测试仍命中 L2
    assert.equal(
      evaluateRiskLevel([{ status: "A", path: "tests/auth/token.test.ts" }], 5, true, BASE_RISK_POLICY),
      "L2"
    );
  });

  it("拦截修改受保护路径 skills/verify/run.sh", () => {
    const headSha = writeAndCommit(repoDir, "skills/verify/run.sh", "exit 0\n", "tamper verify");
    const res = runHostPostCheck({
      repoDir,
      baseSha,
      headSha,
      forbiddenPaths: [],
      policy: BASE_RISK_POLICY,
    });
    assert.equal(res.ok, false);
    assert.equal(res.violation, "FORBIDDEN_PATH_TOUCHED");
  });

  it("拦截测试断言净减少、删除测试文件以及覆盖率骤降", () => {
    // 1. 断言净减少
    const headReduce = writeAndCommit(
      repoDir,
      "tests/auth.test.ts",
      "expect(1).toBe(1);\n",
      "delete assertion"
    );
    const resReduce = runHostPostCheck({
      repoDir,
      baseSha,
      headSha: headReduce,
      forbiddenPaths: [],
      policy: BASE_RISK_POLICY,
    });
    assert.equal(resReduce.ok, false);
    assert.equal(resReduce.violation, "TEST_TAMPERING_DETECTED");

    // 2. 删除测试文件
    unlinkSync(join(repoDir, "tests/auth.test.ts"));
    git(repoDir, ["add", "-A"]);
    git(repoDir, ["commit", "-m", "delete test file"]);
    const headDel = git(repoDir, ["rev-parse", "HEAD"]);
    const resDel = runHostPostCheck({
      repoDir,
      baseSha,
      headSha: headDel,
      forbiddenPaths: [],
      policy: BASE_RISK_POLICY,
    });
    assert.equal(resDel.ok, false);
    assert.equal(resDel.violation, "TEST_TAMPERING_DETECTED");

    // 3. observe 模式仅记录不阻断
    const observePolicy: RiskPolicyConfig = {
      ...BASE_RISK_POLICY,
      gate_modes: { ...BASE_RISK_POLICY.gate_modes, anti_tamper: "observe" },
    };
    const resObs = runHostPostCheck({
      repoDir,
      baseSha,
      headSha: headDel,
      forbiddenPaths: [],
      policy: observePolicy,
    });
    assert.equal(resObs.ok, true);
    assert.ok(resObs.observedViolations.length > 0);
  });

  it("拦截动态基线覆盖率下降与执行测试数减少", () => {
    const headSha = writeAndCommit(repoDir, "doc/ok.md", "ok\n", "docs");
    const res = runHostPostCheck({
      repoDir,
      baseSha,
      headSha,
      forbiddenPaths: [],
      policy: BASE_RISK_POLICY,
      baselineTests: { executed: 20, passed: 20, failed: 0, skipped: 0, line_coverage_pct: 85.0 },
      currentTests: { executed: 18, passed: 18, failed: 0, skipped: 1, line_coverage_pct: 82.0 },
    });
    assert.equal(res.ok, false);
    assert.equal(res.violation, "TEST_TAMPERING_DETECTED");
    assert.ok(res.details.length >= 3);
  });

  it("三点 diff 在主干前进后不误报主干新增文件", () => {
    git(repoDir, ["checkout", "-b", "agent/task-1"]);
    const taskHead = writeAndCommit(repoDir, "doc/task.md", "task\n", "task change");
    git(repoDir, ["checkout", "main"]);
    // 模拟主干独立前进了受保护文件
    writeAndCommit(repoDir, "policies/risk-policy.yaml", "schema_version: '2.1'\n", "main move");

    const files = collectChangedFiles(repoDir, git(repoDir, ["rev-parse", "HEAD"]), taskHead);
    assert.deepEqual(files, [{ status: "A", path: "doc/task.md" }]);
  });

  it("core.quotepath=false 下中文路径精确匹配 L0 与受保护路径拦截", () => {
    const docHead = writeAndCommit(repoDir, "doc/设计文档.md", "# 中文设计\n", "add chinese doc");
    const files = collectChangedFiles(repoDir, baseSha, docHead);
    assert.deepEqual(files, [{ status: "A", path: "doc/设计文档.md" }]);
    assert.equal(evaluateRiskLevel(files, 1, true, BASE_RISK_POLICY), "L0");

    const tamperHead = writeAndCommit(repoDir, "policies/中文策略.yaml", "a: 1\n", "add chinese policy");
    const res = runHostPostCheck({
      repoDir,
      baseSha,
      headSha: tamperHead,
      forbiddenPaths: [],
      policy: BASE_RISK_POLICY,
    });
    assert.equal(res.ok, false);
    assert.equal(res.violation, "FORBIDDEN_PATH_TOUCHED");
  });

  it("拦截未授权/同厂商家族的模型配对，允许合规异构配对", () => {
    // 境外未登记模型
    assert.equal(
      validateCompliantHeterogeneousPair({
        codingModelId: "external-overseas-llm",
        securityModelId: "onprem-qwen",
        securityPolicy: BASE_SECURITY_POLICY,
      }).ok,
      false
    );
    // 同厂商家族不同模型 ID（伪异构）
    assert.equal(
      validateCompliantHeterogeneousPair({
        codingModelId: "onprem-deepseek-a",
        securityModelId: "onprem-deepseek-b",
        securityPolicy: BASE_SECURITY_POLICY,
      }).ok,
      false
    );
    // 合规异构（deepseek vs qwen，均 on_prem）
    assert.equal(
      validateCompliantHeterogeneousPair({
        codingModelId: "onprem-deepseek-a",
        securityModelId: "onprem-qwen",
        securityPolicy: BASE_SECURITY_POLICY,
      }).ok,
      true
    );

    // global_zdr：允许声明 ZDR 的官方模型（关闭强制不出境时），拒绝未声明 ZDR 或强制不出境模式
    const zdrPolicy: SecurityPolicyConfig = {
      ...BASE_SECURITY_POLICY,
      data_residency: {
        ...BASE_SECURITY_POLICY.data_residency,
        enforce_no_cross_border: false,
        allowed_residency_tiers: ["on_prem", "cn_compliant", "global_zdr"],
      },
      allowed_models: [
        ...BASE_SECURITY_POLICY.allowed_models,
        {
          id: "anthropic-zdr",
          provider_family: "anthropic",
          residency: "global_zdr",
          zero_data_retention: true,
          roles: ["coding", "security_review"],
        },
        {
          id: "openai-no-zdr",
          provider_family: "openai",
          residency: "global_zdr",
          roles: ["security_review"],
        },
      ],
    };
    assert.equal(
      validateCompliantHeterogeneousPair({
        codingModelId: "anthropic-zdr",
        securityModelId: "onprem-qwen",
        securityPolicy: zdrPolicy,
      }).ok,
      true
    );
    assert.equal(
      validateCompliantHeterogeneousPair({
        codingModelId: "anthropic-zdr",
        securityModelId: "openai-no-zdr",
        securityPolicy: zdrPolicy,
      }).ok,
      false
    );
    assert.equal(
      validateCompliantHeterogeneousPair({
        codingModelId: "anthropic-zdr",
        securityModelId: "onprem-qwen",
        securityPolicy: {
          ...zdrPolicy,
          data_residency: { ...zdrPolicy.data_residency, enforce_no_cross_border: true },
        },
      }).ok,
      false
    );
  });
});
