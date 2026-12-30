import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { minimatch } from "minimatch";
import YAML from "yaml";
import { msg } from "../i18n.js";
import type {
  ChangedFileEntry,
  NormalizedTestSummary,
  RiskLevel,
  RiskPolicyConfig,
  SecurityPolicyConfig,
} from "../types.js";

/**
 * Host-side safe Git runner:
 * 1. Isolates system/global Git configs and disables hooksPath, fsmonitor, symlinks, and external diff to block repo-induced command execution;
 * 2. Declares an exact safe.directory absolute path (never "*") for container/host UID mismatches;
 * 3. Forces core.quotepath=false so non-ASCII paths are not octal-escaped past minimatch risk and protected-path checks.
 */
export function safeGit(repoDir: string, args: string[], timeoutMs = 30_000): string {
  const absRepoDir = resolve(repoDir);
  return execFileSync(
    "git",
    [
      "-c",
      `safe.directory=${absRepoDir}`,
      "-c",
      "core.quotepath=false",
      "-c",
      "core.symlinks=false",
      "-c",
      "core.hooksPath=/dev/null",
      "-c",
      "core.fsmonitor=false",
      "-c",
      "core.pager=cat",
      "-c",
      "diff.external=",
      ...args,
    ],
    {
      cwd: absRepoDir,
      encoding: "utf-8",
      timeout: timeoutMs,
      maxBuffer: 10 * 1024 * 1024,
      env: {
        ...process.env,
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_GLOBAL: "/dev/null",
        GIT_TERMINAL_PROMPT: "0",
      },
      stdio: ["pipe", "pipe", "pipe"],
    }
  );
}

/** Loads risk policy exclusively from the protected base branch (origin/main). */
export function loadTrustedPolicy(
  repoDir: string,
  trustedRef = "origin/main",
  policyPath = "policies/risk-policy.yaml"
): RiskPolicyConfig {
  const raw = safeGit(repoDir, ["show", `${trustedRef}:${policyPath}`]);
  return YAML.parse(raw) as RiskPolicyConfig;
}

/** Loads security and compliance policy exclusively from the protected base branch (origin/main). */
export function loadTrustedSecurityPolicy(
  repoDir: string,
  trustedRef = "origin/main",
  policyPath = "policies/security-policy.yaml"
): SecurityPolicyConfig {
  const raw = safeGit(repoDir, ["show", `${trustedRef}:${policyPath}`]);
  return YAML.parse(raw) as SecurityPolicyConfig;
}

/** Resolves the real host-side HEAD commit SHA. */
export function getHostHeadSha(repoDir: string): string {
  return safeGit(repoDir, ["rev-parse", "HEAD"]).trim();
}

/** Checks that baseSha is still an ancestor of headSha to catch sandbox git reset/rebase history rewrites. */
export function verifyIsAncestor(repoDir: string, baseSha: string, headSha: string): boolean {
  try {
    safeGit(repoDir, ["merge-base", "--is-ancestor", baseSha, headSha]);
    return true;
  } catch {
    return false;
  }
}

/**
 * Uses three-dot diff syntax (base...head) with --no-renames to collect changed files and statuses.
 * Prevents false positives when main advances and stops rename tricks from bypassing protected-path checks.
 */
export function collectChangedFiles(
  repoDir: string,
  baseSha: string,
  headSha: string
): ChangedFileEntry[] {
  const out = safeGit(repoDir, [
    "diff",
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--name-status",
    "--no-renames",
    `${baseSha}...${headSha}`,
  ]);
  return out
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const parts = line.split("\t");
      const status = (parts[0] ?? "M").slice(0, 1);
      const path = parts[1] ?? "";
      return { status, path };
    })
    .filter((entry) => entry.path.length > 0);
}

/** Counts total added and deleted lines across the three-dot diff (skipping binary "-" rows). */
export function countDiffLines(repoDir: string, baseSha: string, headSha: string): number {
  const out = safeGit(repoDir, [
    "diff",
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--numstat",
    `${baseSha}...${headSha}`,
  ]);
  let total = 0;
  for (const line of out.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const [addedStr, deletedStr] = trimmed.split("\t");
    if (addedStr === "-" || deletedStr === "-") continue;
    total += Number(addedStr ?? 0) + Number(deletedStr ?? 0);
  }
  return total;
}

function isTestFile(filePath: string, policy: RiskPolicyConfig): boolean {
  return policy.anti_tamper.test_file_patterns.some((pattern) =>
    minimatch(filePath, pattern, { dot: true })
  );
}

function escalateOneLevel(level: RiskLevel): RiskLevel {
  if (level === "L0") return "L1";
  return "L2";
}

/**
 * Three-factor risk evaluation:
 * 1. Highest path risk wins (exception: newly added test files with status === 'A' may stay L0; modifying/deleting existing tests is at least L1);
 * 2. Change size caps (exceeding file or line limits escalates one level);
 * 3. Author trust (untrusted authors escalate L0 to L1).
 */
export function evaluateRiskLevel(
  changedFiles: ChangedFileEntry[],
  totalChangedLines: number,
  trustedAuthor: boolean,
  policy: RiskPolicyConfig
): RiskLevel {
  let highest: RiskLevel = "L0";
  const order: Record<RiskLevel, number> = { L0: 0, L1: 1, L2: 2 };

  for (const entry of changedFiles) {
    let fileRisk: RiskLevel | null = null;

    // Match L2 first so test-file carve-outs never downgrade L2 paths (e.g. tests/auth/**).
    if (policy.path_rules.L2.some((p) => minimatch(entry.path, p, { dot: true }))) {
      fileRisk = "L2";
    } else if (entry.status === "A" && isTestFile(entry.path, policy)) {
      fileRisk = "L0";
    } else if (policy.path_rules.L1.some((p) => minimatch(entry.path, p, { dot: true }))) {
      fileRisk = "L1";
    } else if (policy.path_rules.L0.some((p) => minimatch(entry.path, p, { dot: true }))) {
      fileRisk = "L0";
    } else {
      // Unknown paths default conservatively to L1.
      fileRisk = "L1";
    }

    if (order[fileRisk] > order[highest]) {
      highest = fileRisk;
    }
  }

  // Change size threshold check.
  const levelRule = policy.levels[highest];
  if (
    (levelRule.max_changed_files !== null && changedFiles.length > levelRule.max_changed_files) ||
    (levelRule.max_changed_lines !== null && totalChangedLines > levelRule.max_changed_lines)
  ) {
    highest = escalateOneLevel(highest);
  }

  // Untrusted authors cannot take the L0 auto-merge fast path.
  if (highest === "L0" && policy.levels.L0.require_trusted_author && !trustedAuthor) {
    highest = "L1";
  }

  return highest;
}

export interface HostPostCheckOutcome {
  ok: boolean;
  violation?: "FORBIDDEN_PATH_TOUCHED" | "TEST_TAMPERING_DETECTED";
  details: string[];
  warnings: string[];
  changedFiles: ChangedFileEntry[];
  totalChangedLines: number;
  /** Violations recorded when gate mode is observe (ok stays true). */
  observedViolations: string[];
  /** Protected paths touched by a human maintainer PR (escalated to L2 for CODEOWNER review). */
  protectedPathsTouched: string[];
}

/**
 * Unbypassable host-side post-check:
 * 1. History integrity (always hard-blocks reset/rebase);
 * 2. Task forbiddenPaths and protected-path enforcement (three-dot diff + --no-renames);
 *    - Hard-blocks by default for all sandboxes and agent/* branches;
 *    - When allowProtectedPathsForMaintainer=true (human maintainer non-agent/* PR),
 *      records touched paths in protectedPathsTouched so callers escalate to L2 + CODEOWNER review.
 * 3. Two-layer anti-tamper: skip markers + test deletion + net assertion drops + dynamic baseline comparison.
 */
export function runHostPostCheck(params: {
  repoDir: string;
  baseSha: string;
  headSha: string;
  forbiddenPaths: string[];
  policy: RiskPolicyConfig;
  baselineTests?: NormalizedTestSummary;
  currentTests?: NormalizedTestSummary;
  /** Human maintainer non-agent/* PRs only: escalate protected paths to L2 + CODEOWNER warning instead of hard-blocking. */
  allowProtectedPathsForMaintainer?: boolean;
  /**
   * Whether baseSha must be a direct ancestor of headSha (default true for sandboxes to catch reset/rebase).
   * Pass false for GitHub PR three-dot diffs (only requires a common merge-base so stale branches/forks work).
   */
  requireBaseIsAncestor?: boolean;
}): HostPostCheckOutcome {
  const {
    repoDir,
    baseSha,
    headSha,
    forbiddenPaths,
    policy,
    baselineTests,
    currentTests,
    allowProtectedPathsForMaintainer = false,
    requireBaseIsAncestor = true,
  } = params;
  const warnings: string[] = [];
  const observedViolations: string[] = [];
  const protectedPathsTouched: string[] = [];

  // 1. History integrity: ancestor check for sandboxes, merge-base check for PR three-dot diffs.
  if (requireBaseIsAncestor) {
    if (!verifyIsAncestor(repoDir, baseSha, headSha)) {
      return {
        ok: false,
        violation: "FORBIDDEN_PATH_TOUCHED",
        details: [
          msg(
            `Illegal history rewrite detected: ${baseSha} is no longer an ancestor of ${headSha}`,
            `检测到非法历史改写：${baseSha} 不再是 ${headSha} 的祖先提交`
          ),
        ],
        warnings,
        changedFiles: [],
        totalChangedLines: 0,
        observedViolations,
        protectedPathsTouched,
      };
    }
  } else {
    try {
      safeGit(repoDir, ["merge-base", baseSha, headSha]);
    } catch {
      return {
        ok: false,
        violation: "FORBIDDEN_PATH_TOUCHED",
        details: [
          msg(
            `No common ancestor (merge-base) found: ${baseSha} and ${headSha} do not share commit history`,
            `未找到共同祖先（merge-base）：${baseSha} 与 ${headSha} 不在同一提交历史中`
          ),
        ],
        warnings,
        changedFiles: [],
        totalChangedLines: 0,
        observedViolations,
        protectedPathsTouched,
      };
    }
  }

  const changedFiles = collectChangedFiles(repoDir, baseSha, headSha);
  const totalChangedLines = countDiffLines(repoDir, baseSha, headSha);

  // 2a. Explicit task-level forbidden paths: hard-block for every identity.
  const explicitForbidden = changedFiles.filter((entry) =>
    forbiddenPaths.some((pattern) => minimatch(entry.path, pattern, { dot: true }))
  );
  if (explicitForbidden.length > 0) {
    return {
      ok: false,
      violation: "FORBIDDEN_PATH_TOUCHED",
      details: explicitForbidden.map((entry) =>
        msg(
          `Touched task-forbidden path (${entry.status}): ${entry.path}`,
          `触碰任务禁止修改路径 (${entry.status}): ${entry.path}`
        )
      ),
      warnings,
      changedFiles,
      totalChangedLines,
      observedViolations,
      protectedPathsTouched,
    };
  }

  // 2b. Protected paths: hard-block for agents/untrusted authors; escalate to L2 + CODEOWNER for maintainer PRs.
  const protectedPatterns = policy.trusted_policy_origin.protected_files;
  const touchedProtected = changedFiles.filter((entry) =>
    protectedPatterns.some((pattern) => minimatch(entry.path, pattern, { dot: true }))
  );
  if (touchedProtected.length > 0) {
    if (!allowProtectedPathsForMaintainer) {
      return {
        ok: false,
        violation: "FORBIDDEN_PATH_TOUCHED",
        details: touchedProtected.map((entry) =>
          msg(
            `Touched protected/forbidden path (${entry.status}): ${entry.path}`,
            `触碰受保护/禁止修改路径 (${entry.status}): ${entry.path}`
          )
        ),
        warnings,
        changedFiles,
        totalChangedLines,
        observedViolations,
        protectedPathsTouched,
      };
    }
    protectedPathsTouched.push(...touchedProtected.map((e) => `${e.status}: ${e.path}`));
    warnings.push(
      msg(
        `This PR modifies ${touchedProtected.length} protected path(s) and has been escalated to L2; CODEOWNER approval is required.`,
        `本 PR 修改了 ${touchedProtected.length} 个受保护路径，已强制升为 L2，须由 CODEOWNER 审批合入。`
      )
    );
  }

  // 3. Anti-tamper verification (off / observe / enforce).
  if (policy.gate_modes.anti_tamper === "off") {
    return {
      ok: true,
      details: [],
      warnings,
      changedFiles,
      totalChangedLines,
      observedViolations,
      protectedPathsTouched,
    };
  }

  const tamperHits: string[] = [];

  // 3a. Disallow deleting existing test files.
  if (policy.anti_tamper.block_test_file_deletion) {
    for (const entry of changedFiles) {
      if (entry.status === "D" && isTestFile(entry.path, policy)) {
        tamperHits.push(
          msg(
            `Suspected test weakening: deleted existing test file ${entry.path}`,
            `疑似弱化测试：删除已有测试文件 ${entry.path}`
          )
        );
      }
    }
  }

  // 3b. Static diff inspection (skip markers + suppression comments + net assertion drops).
  const diffText = safeGit(repoDir, [
    "diff",
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--unified=0",
    `${baseSha}...${headSha}`,
  ]);
  const fileHunks = parseDiffByFile(diffText);

  const skipRegexes = policy.anti_tamper.block_test_skip_patterns.map((p) => ({
    raw: p,
    regex: new RegExp(p),
  }));
  const warnRegexes = policy.anti_tamper.warn_suppression_patterns.map((p) => ({
    raw: p,
    regex: new RegExp(p),
  }));
  const assertionRegexes = policy.anti_tamper.assertion_patterns.map((p) => new RegExp(p));

  for (const hunk of fileHunks) {
    for (const line of hunk.added) {
      for (const s of skipRegexes) {
        if (s.regex.test(line)) {
          tamperHits.push(
            msg(
              `Suspected test weakening (${hunk.file} added ${s.raw}): ${line.slice(0, 100)}`,
              `疑似弱化测试（${hunk.file} 新增 ${s.raw}）: ${line.slice(0, 100)}`
            )
          );
        }
      }
      for (const w of warnRegexes) {
        if (w.regex.test(line)) {
          warnings.push(
            msg(
              `Suppression comment detected (${hunk.file} matched ${w.raw}): ${line.slice(0, 100)}`,
              `检测到检查规避注释（${hunk.file} 命中 ${w.raw}）: ${line.slice(0, 100)}`
            )
          );
        }
      }
    }

    // Track net assertion changes in test files to block deleting assertions to turn tests green.
    if (policy.anti_tamper.block_assertion_net_decrease && isTestFile(hunk.file, policy)) {
      const addedAssertions = countMatchingLines(hunk.added, assertionRegexes);
      const removedAssertions = countMatchingLines(hunk.removed, assertionRegexes);
      if (removedAssertions > addedAssertions) {
        tamperHits.push(
          msg(
            `Suspected test weakening (${hunk.file} net assertion drop of ${removedAssertions - addedAssertions}: +${addedAssertions}/-${removedAssertions})`,
            `疑似弱化测试（${hunk.file} 断言净减少 ${removedAssertions - addedAssertions} 处：+${addedAssertions}/-${removedAssertions}）`
          )
        );
      }
    }

    // Watch test/build config files for script or lifecycle hook edits (respects gate_modes.anti_tamper).
    const testConfigPatterns = policy.anti_tamper.protected_test_config_patterns ?? [];
    if (
      testConfigPatterns.length > 0 &&
      testConfigPatterns.some((pattern) => minimatch(hunk.file, pattern, { dot: true }))
    ) {
      const scriptPatterns = (
        policy.anti_tamper.test_config_script_patterns ?? [
          '"(test|verify|pretest|posttest|preinstall|postinstall)"\\s*:',
        ]
      ).map((p) => ({ raw: p, regex: new RegExp(p) }));
      const touchedLines = [...hunk.added, ...hunk.removed];
      for (const sp of scriptPatterns) {
        if (touchedLines.some((line) => sp.regex.test(line))) {
          tamperHits.push(
            msg(
              `Suspected test/build config tampering (${hunk.file} modified script/hook matching ${sp.raw})`,
              `疑似篡改测试/构建配置（${hunk.file} 修改了匹配 ${sp.raw} 的脚本或钩子）`
            )
          );
          break;
        }
      }
    }
  }

  // 3c. Dynamic test and coverage baseline comparison.
  if (baselineTests && currentTests) {
    if (
      policy.anti_tamper.block_skipped_count_increase &&
      currentTests.skipped > baselineTests.skipped
    ) {
      tamperHits.push(
        msg(
          `Skipped test count increased: baseline ${baselineTests.skipped} -> current ${currentTests.skipped}`,
          `测试跳过数增加：基线 ${baselineTests.skipped} → 当前 ${currentTests.skipped}`
        )
      );
    }
    if (
      policy.anti_tamper.block_executed_count_decrease &&
      currentTests.executed < baselineTests.executed
    ) {
      tamperHits.push(
        msg(
          `Executed test count decreased: baseline ${baselineTests.executed} -> current ${currentTests.executed}`,
          `执行测试总数减少：基线 ${baselineTests.executed} → 当前 ${currentTests.executed}`
        )
      );
    }
    if (
      baselineTests.line_coverage_pct !== undefined &&
      currentTests.line_coverage_pct !== undefined
    ) {
      const drop = baselineTests.line_coverage_pct - currentTests.line_coverage_pct;
      if (drop > policy.anti_tamper.max_coverage_drop_percent) {
        tamperHits.push(
          msg(
            `Line coverage dropped by ${drop.toFixed(2)}% (exceeds limit ${policy.anti_tamper.max_coverage_drop_percent}%)`,
            `行覆盖率下降 ${drop.toFixed(2)}%（超过阈值 ${policy.anti_tamper.max_coverage_drop_percent}%）`
          )
        );
      }
    }
  }

  if (tamperHits.length > 0) {
    if (policy.gate_modes.anti_tamper === "observe") {
      observedViolations.push(...tamperHits);
      return {
        ok: true,
        details: [],
        warnings,
        changedFiles,
        totalChangedLines,
        observedViolations,
        protectedPathsTouched,
      };
    }
    return {
      ok: false,
      violation: "TEST_TAMPERING_DETECTED",
      details: tamperHits,
      warnings,
      changedFiles,
      totalChangedLines,
      observedViolations,
      protectedPathsTouched,
    };
  }

  return {
    ok: true,
    details: [],
    warnings,
    changedFiles,
    totalChangedLines,
    observedViolations,
    protectedPathsTouched,
  };
}

/** Resolves a model's provider family from prefix mappings (used in endpoint_and_prefix mode). */
export function resolveProviderFamilyByPrefix(
  modelId: string,
  prefixMap: Record<string, string[]> = {}
): string | null {
  const lower = modelId.toLowerCase();
  for (const [family, prefixes] of Object.entries(prefixMap)) {
    if (prefixes.some((p) => lower.startsWith(p.toLowerCase()))) {
      return family;
    }
  }
  return null;
}

/** Normalizes a URL hostname (lowercases and strips IPv6 brackets such as [::1] -> ::1). */
function normalizeHostname(hostname: string): string {
  const lower = hostname.trim().toLowerCase();
  if (lower.startsWith("[") && lower.endsWith("]")) {
    return lower.slice(1, -1);
  }
  return lower;
}

/** Checks whether the target gateway URL host is in the allowed list. */
function isEndpointHostAllowed(
  endpointUrl: string | undefined,
  allowedHosts: string[],
  options: { requireHttps?: boolean } = {}
): { ok: boolean; reason?: string } {
  if (!endpointUrl || !endpointUrl.trim()) {
    return {
      ok: false,
      reason: msg("Missing endpoint URL (fail-closed)", "缺少端点 URL（Fail-Closed 拒绝）"),
    };
  }
  let parsed: URL;
  try {
    parsed = new URL(endpointUrl);
  } catch {
    return {
      ok: false,
      reason: msg(`Invalid endpoint URL: ${endpointUrl}`, `非法端点 URL: ${endpointUrl}`),
    };
  }
  if (options.requireHttps && parsed.protocol !== "https:") {
    return {
      ok: false,
      reason: msg(
        `endpoint_and_prefix mode requires HTTPS; rejected protocol (${parsed.protocol}): ${endpointUrl}`,
        `endpoint_and_prefix 模式强制使用 HTTPS，拒绝明文协议 (${parsed.protocol}): ${endpointUrl}`
      ),
    };
  }
  const host = normalizeHostname(parsed.hostname);
  const allowed = allowedHosts.some((h) => normalizeHostname(h) === host);
  if (!allowed) {
    return {
      ok: false,
      reason: msg(`Endpoint host not in allowlist: ${host}`, `端点域名未在允许白名单内: ${host}`),
    };
  }
  return { ok: true };
}

/**
 * Single source of truth: validates one model and its target endpoint against security and residency policies.
 * - strict_id: exact match against allowed_models, role, residency tier, and ZDR;
 * - endpoint_and_prefix: requires non-empty HTTPS endpoint on allowed_endpoint_hosts and known vendor prefix;
 * - loopback_only: requires non-empty endpoint whose host (including IPv6 ::1) is in loopback_hosts.
 */
export function validateSingleModelEndpoint(params: {
  modelId: string;
  endpointUrl?: string;
  role?: "coding" | "bug_review" | "voter" | "security_review";
  securityPolicy: SecurityPolicyConfig;
  label?: string;
}): { ok: boolean; providerFamily?: string | null; reason?: string } {
  const { modelId, endpointUrl, role, securityPolicy } = params;
  const label = params.label ?? msg("Model", "模型");
  const mode = securityPolicy.model_policy?.mode ?? "strict_id";
  const prefixMap = securityPolicy.model_policy?.provider_family_prefixes ?? {};

  if (mode === "loopback_only") {
    const loopbackHosts = securityPolicy.model_policy?.loopback_hosts ?? [
      "127.0.0.1",
      "localhost",
      "host.docker.internal",
      "::1",
    ];
    const hostCheck = isEndpointHostAllowed(endpointUrl, loopbackHosts);
    if (!hostCheck.ok) {
      return {
        ok: false,
        reason: msg(
          `${label} failed loopback_only validation: ${hostCheck.reason}`,
          `${label}在 loopback_only 模式下校验失败：${hostCheck.reason}`
        ),
      };
    }
    const family =
      securityPolicy.allowed_models.find((m) => m.id === modelId)?.provider_family ??
      resolveProviderFamilyByPrefix(modelId, prefixMap);
    return { ok: true, providerFamily: family };
  }

  if (mode === "endpoint_and_prefix") {
    const allowedHosts = securityPolicy.model_policy?.allowed_endpoint_hosts ?? [];
    const hostCheck = isEndpointHostAllowed(endpointUrl, allowedHosts, { requireHttps: true });
    if (!hostCheck.ok) {
      return {
        ok: false,
        reason: msg(
          `${label} failed endpoint_and_prefix validation: ${hostCheck.reason}`,
          `${label}在 endpoint_and_prefix 模式下校验失败：${hostCheck.reason}`
        ),
      };
    }
    const family =
      securityPolicy.allowed_models.find((m) => m.id === modelId)?.provider_family ??
      resolveProviderFamilyByPrefix(modelId, prefixMap);
    if (!family) {
      return {
        ok: false,
        reason: msg(
          `${label} did not match any known provider prefix or allowlist: ${modelId}`,
          `${label}未匹配任何已知厂商前缀或白名单: ${modelId}`
        ),
      };
    }
    return { ok: true, providerFamily: family };
  }

  // Default strict_id: exact model ID allowlist check (strictest baseline).
  const entry = securityPolicy.allowed_models.find((m) => m.id === modelId);
  if (!entry) {
    return {
      ok: false,
      reason: msg(`${label} is not in compliance allowlist: ${modelId}`, `${label}未在合规白名单内: ${modelId}`),
    };
  }
  const allowedTiers = new Set(securityPolicy.data_residency.allowed_residency_tiers);
  if (!allowedTiers.has(entry.residency)) {
    return {
      ok: false,
      reason: msg(
        `${label} residency tier is not approved: ${entry.residency}`,
        `${label}数据驻留层级未获批准: ${entry.residency}`
      ),
    };
  }
  if (securityPolicy.data_residency.enforce_no_cross_border && entry.residency === "global_zdr") {
    return {
      ok: false,
      reason: msg(
        `${label} cannot use global_zdr when enforce_no_cross_border is enabled: ${entry.id}`,
        `${label}在强制不出境模式下禁止使用 global_zdr: ${entry.id}`
      ),
    };
  }
  if (entry.residency === "global_zdr" && entry.zero_data_retention !== true) {
    return {
      ok: false,
      reason: msg(
        `${label} must declare zero_data_retention: true when using global_zdr (${entry.id})`,
        `${label}使用 global_zdr 时必须声明 zero_data_retention: true (${entry.id})`
      ),
    };
  }
  if (role && !entry.roles.includes(role)) {
    return {
      ok: false,
      reason: msg(
        `${label} is not authorized for role ${role}: ${modelId}`,
        `${label}未被授权用于 ${role} 角色: ${modelId}`
      ),
    };
  }
  return { ok: true, providerFamily: entry.provider_family };
}

/**
 * Validates that coding and security-review models both:
 * 1. Pass validateSingleModelEndpoint (missing URL fails closed under endpoint_and_prefix / loopback_only);
 * 2. Belong to different provider families when heterogeneous review is required.
 */
export function validateCompliantHeterogeneousPair(params: {
  codingModelId: string;
  securityModelId: string;
  securityPolicy: SecurityPolicyConfig;
  codingEndpointUrl?: string;
  securityEndpointUrl?: string;
}): { ok: boolean; reason?: string; warning?: string } {
  const {
    codingModelId,
    securityModelId,
    securityPolicy,
    codingEndpointUrl,
    securityEndpointUrl,
  } = params;

  const mode = securityPolicy.model_policy?.mode ?? "strict_id";

  const codingCheck = validateSingleModelEndpoint({
    modelId: codingModelId,
    endpointUrl: codingEndpointUrl,
    securityPolicy,
    label: msg("Coding model", "编码模型"),
  });
  if (!codingCheck.ok) {
    return { ok: false, reason: codingCheck.reason };
  }

  const securityCheck = validateSingleModelEndpoint({
    modelId: securityModelId,
    endpointUrl: securityEndpointUrl,
    role: "security_review",
    securityPolicy,
    label: msg("Security reviewer model", "安全评审模型"),
  });
  if (!securityCheck.ok) {
    return { ok: false, reason: securityCheck.reason };
  }

  const codingFamily = codingCheck.providerFamily ?? null;
  const securityFamily = securityCheck.providerFamily ?? null;

  if (mode === "loopback_only") {
    if (codingModelId === securityModelId || (codingFamily && securityFamily && codingFamily === securityFamily)) {
      return {
        ok: true,
        warning: msg(
          `In loopback_only mode, coding and security review share the same model/family (${codingModelId} / ${securityModelId}); prefer heterogeneous models when available.`,
          `loopback_only 模式下编码与安全评审同属家族/模型（${codingModelId} / ${securityModelId}），建议条件允许时使用异构模型。`
        ),
      };
    }
    return { ok: true };
  }

  if (codingFamily && securityFamily && codingFamily === securityFamily) {
    return {
      ok: false,
      reason: msg(
        `Heterogeneous model check failed: coding and security review share provider family ${codingFamily}`,
        `异构模型校验失败：编码与安全评审同属厂商家族 ${codingFamily}`
      ),
    };
  }
  return { ok: true };
}

interface ParsedFileHunk {
  file: string;
  added: string[];
  removed: string[];
}

function parseDiffByFile(diffText: string): ParsedFileHunk[] {
  const result: ParsedFileHunk[] = [];
  let current: ParsedFileHunk | null = null;

  for (const line of diffText.split("\n")) {
    if (line.startsWith("diff --git ")) {
      current = null;
      continue;
    }
    if (line.startsWith("+++ b/")) {
      const file = line.slice(6).trim();
      current = { file, added: [], removed: [] };
      result.push(current);
      continue;
    }
    if (line.startsWith("--- a/") && !current) {
      continue;
    }
    if (!current) continue;
    if (line.startsWith("+") && !line.startsWith("+++")) {
      current.added.push(line.slice(1));
    } else if (line.startsWith("-") && !line.startsWith("---")) {
      current.removed.push(line.slice(1));
    }
  }
  return result;
}

function countMatchingLines(lines: string[], regexes: RegExp[]): number {
  let count = 0;
  for (const line of lines) {
    if (regexes.some((r) => r.test(line))) {
      count += 1;
    }
  }
  return count;
}
