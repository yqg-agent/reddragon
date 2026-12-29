import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { minimatch } from "minimatch";
import YAML from "yaml";
import type {
  ChangedFileEntry,
  NormalizedTestSummary,
  RiskLevel,
  RiskPolicyConfig,
  SecurityPolicyConfig,
} from "../types.js";

/**
 * 宿主机安全 Git 执行器：
 * 1. 隔离系统/全局 Git 配置，禁用 hooksPath、fsmonitor、symlinks 与 external diff，防止恶意仓库诱导命令执行；
 * 2. 精确声明 safe.directory 绝对路径（严禁使用 *），兼容容器 UID 与宿主机不一致场景；
 * 3. 强制 core.quotepath=false，避免中文路径被转义成八进制串而绕过 minimatch 风险与受保护路径判定。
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

/** 强制从受保护主干（origin/main）加载风险门禁策略 */
export function loadTrustedPolicy(
  repoDir: string,
  trustedRef = "origin/main",
  policyPath = "policies/risk-policy.yaml"
): RiskPolicyConfig {
  const raw = safeGit(repoDir, ["show", `${trustedRef}:${policyPath}`]);
  return YAML.parse(raw) as RiskPolicyConfig;
}

/** 强制从受保护主干（origin/main）加载安全与合规策略 */
export function loadTrustedSecurityPolicy(
  repoDir: string,
  trustedRef = "origin/main",
  policyPath = "policies/security-policy.yaml"
): SecurityPolicyConfig {
  const raw = safeGit(repoDir, ["show", `${trustedRef}:${policyPath}`]);
  return YAML.parse(raw) as SecurityPolicyConfig;
}

/** 解析宿主机视角下的真实 HEAD Commit SHA */
export function getHostHeadSha(repoDir: string): string {
  return safeGit(repoDir, ["rev-parse", "HEAD"]).trim();
}

/** 校验 baseSha 仍是 headSha 的祖先，防止沙箱内 Agent 执行 git reset / rebase 改写历史 */
export function verifyIsAncestor(repoDir: string, baseSha: string, headSha: string): boolean {
  try {
    safeGit(repoDir, ["merge-base", "--is-ancestor", baseSha, headSha]);
    return true;
  } catch {
    return false;
  }
}

/**
 * 使用三点语法（base...head）与 --no-renames 获取真实变更文件及状态码，
 * 避免主干前进后两点 Diff 误报无关文件，并防止重命名绕过受保护路径检查。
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

/** 统计真实增删总行数（三点比较，跳过二进制文件 "-" 行） */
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
 * 三因子风险等级判定：
 * 1. 路径风险就高原则（特判：纯新增测试文件 status === 'A' 可按 L0 评估，改删已有测试最低 L1）
 * 2. 变更规模上限（超过文件数或增删行数上限自动升一级）
 * 3. 作者信任度（非可信作者发起的 L0 强制升为 L1）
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

    // 优先命中 L2，绝不因测试文件特判降低 L2 风险（例如 tests/auth/**）
    if (policy.path_rules.L2.some((p) => minimatch(entry.path, p, { dot: true }))) {
      fileRisk = "L2";
    } else if (entry.status === "A" && isTestFile(entry.path, policy)) {
      // 纯新增测试文件允许按 L0 评估，修改或删除已有测试仍归入 L1
      fileRisk = "L0";
    } else if (policy.path_rules.L1.some((p) => minimatch(entry.path, p, { dot: true }))) {
      fileRisk = "L1";
    } else if (policy.path_rules.L0.some((p) => minimatch(entry.path, p, { dot: true }))) {
      fileRisk = "L0";
    } else {
      // 未知路径保守按 L1 处理
      fileRisk = "L1";
    }

    if (order[fileRisk] > order[highest]) {
      highest = fileRisk;
    }
  }

  // 规模上限检查
  const levelRule = policy.levels[highest];
  if (
    (levelRule.max_changed_files !== null && changedFiles.length > levelRule.max_changed_files) ||
    (levelRule.max_changed_lines !== null && totalChangedLines > levelRule.max_changed_lines)
  ) {
    highest = escalateOneLevel(highest);
  }

  // 非可信作者不得走 L0 免人工审批通道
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
  /** 若门禁处于 observe 模式，记录本应拦截的问题但 ok 保持 true */
  observedViolations: string[];
  /** 维护者人工 PR 触碰的受保护路径（需强制升为 L2 并由 CODEOWNER 审批） */
  protectedPathsTouched: string[];
}

/**
 * 宿主机侧不可绕过的后置校验：
 * 1. 历史祖先完整性（防 reset/rebase，永远硬阻断）
 * 2. 禁止修改/删除任务级 forbiddenPaths 与主干受保护路径（三点 Diff + --no-renames）
 *    - 默认（包括全部 Agent 沙箱与 agent/* 分支）触碰受保护路径一律硬阻断；
 *    - 仅当显式传入 allowProtectedPathsForMaintainer=true（人类维护者非 agent/* PR）时，
 *      将受保护路径记录至 protectedPathsTouched 交由调用方强制升为 L2 + CODEOWNER 审批。
 * 3. 双层防作弊：新增跳过标记 + 测试文件删除 + 测试断言净减少 + 动态基线对比
 */
export function runHostPostCheck(params: {
  repoDir: string;
  baseSha: string;
  headSha: string;
  forbiddenPaths: string[];
  policy: RiskPolicyConfig;
  baselineTests?: NormalizedTestSummary;
  currentTests?: NormalizedTestSummary;
  /** 仅限人类维护者非 agent/* PR 使用：受保护路径不硬阻断，改升 L2 + 显著告警交 CODEOWNER 审 */
  allowProtectedPathsForMaintainer?: boolean;
  /**
   * 是否强制要求 baseSha 为 headSha 的直接祖先（默认 true，用于沙箱防止 Agent reset/rebase 改写历史）。
   * GitHub PR 三点 Diff 场景应传 false（仅校验存在合法 merge-base，避免误拦落后于 main 的分支或外部 Fork PR）。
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

  // 1. 历史完整性校验：沙箱强制祖先关系；PR 三点 Diff 强制存在共同 merge-base
  if (requireBaseIsAncestor) {
    if (!verifyIsAncestor(repoDir, baseSha, headSha)) {
      return {
        ok: false,
        violation: "FORBIDDEN_PATH_TOUCHED",
        details: [`检测到非法历史改写：${baseSha} 不再是 ${headSha} 的祖先提交`],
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
        details: [`未找到共同祖先（merge-base）：${baseSha} 与 ${headSha} 不在同一提交历史中`],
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

  // 2a. 任务级显式禁改路径：任何身份均硬阻断
  const explicitForbidden = changedFiles.filter((entry) =>
    forbiddenPaths.some((pattern) => minimatch(entry.path, pattern, { dot: true }))
  );
  if (explicitForbidden.length > 0) {
    return {
      ok: false,
      violation: "FORBIDDEN_PATH_TOUCHED",
      details: explicitForbidden.map(
        (entry) => `触碰任务禁止修改路径 (${entry.status}): ${entry.path}`
      ),
      warnings,
      changedFiles,
      totalChangedLines,
      observedViolations,
      protectedPathsTouched,
    };
  }

  // 2b. 受保护路径校验：Agent / 非可信作者一律硬阻断；人类维护者 PR 转 L2 + CODEOWNER 守门
  const protectedPatterns = policy.trusted_policy_origin.protected_files;
  const touchedProtected = changedFiles.filter((entry) =>
    protectedPatterns.some((pattern) => minimatch(entry.path, pattern, { dot: true }))
  );
  if (touchedProtected.length > 0) {
    if (!allowProtectedPathsForMaintainer) {
      return {
        ok: false,
        violation: "FORBIDDEN_PATH_TOUCHED",
        details: touchedProtected.map(
          (entry) => `触碰受保护/禁止修改路径 (${entry.status}): ${entry.path}`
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
      `本 PR 修改了 ${touchedProtected.length} 个受保护路径，已强制升为 L2，须由 CODEOWNER 审批合入。`
    );
  }

  // 3. 防作弊校验（支持 off / observe / enforce 三态）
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

  // 3a. 禁止删除已有测试文件
  if (policy.anti_tamper.block_test_file_deletion) {
    for (const entry of changedFiles) {
      if (entry.status === "D" && isTestFile(entry.path, policy)) {
        tamperHits.push(`疑似弱化测试：删除已有测试文件 ${entry.path}`);
      }
    }
  }

  // 3b. 静态 Diff 检查（跳过标记 + 规避注释 + 测试文件断言净减少）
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
          tamperHits.push(`疑似弱化测试（${hunk.file} 新增 ${s.raw}）: ${line.slice(0, 100)}`);
        }
      }
      for (const w of warnRegexes) {
        if (w.regex.test(line)) {
          warnings.push(`检测到检查规避注释（${hunk.file} 命中 ${w.raw}）: ${line.slice(0, 100)}`);
        }
      }
    }

    // 针对测试文件统计断言语句净变化，拦截“删断言换绿灯”
    if (policy.anti_tamper.block_assertion_net_decrease && isTestFile(hunk.file, policy)) {
      const addedAssertions = countMatchingLines(hunk.added, assertionRegexes);
      const removedAssertions = countMatchingLines(hunk.removed, assertionRegexes);
      if (removedAssertions > addedAssertions) {
        tamperHits.push(
          `疑似弱化测试（${hunk.file} 断言净减少 ${removedAssertions - addedAssertions} 处：+${addedAssertions}/-${removedAssertions}）`
        );
      }
    }
  }

  // 3c. 动态测试与覆盖率基线对比
  if (baselineTests && currentTests) {
    if (
      policy.anti_tamper.block_skipped_count_increase &&
      currentTests.skipped > baselineTests.skipped
    ) {
      tamperHits.push(
        `测试跳过数增加：基线 ${baselineTests.skipped} → 当前 ${currentTests.skipped}`
      );
    }
    if (
      policy.anti_tamper.block_executed_count_decrease &&
      currentTests.executed < baselineTests.executed
    ) {
      tamperHits.push(
        `执行测试总数减少：基线 ${baselineTests.executed} → 当前 ${currentTests.executed}`
      );
    }
    if (
      baselineTests.line_coverage_pct !== undefined &&
      currentTests.line_coverage_pct !== undefined
    ) {
      const drop = baselineTests.line_coverage_pct - currentTests.line_coverage_pct;
      if (drop > policy.anti_tamper.max_coverage_drop_percent) {
        tamperHits.push(
          `行覆盖率下降 ${drop.toFixed(2)}%（超过阈值 ${policy.anti_tamper.max_coverage_drop_percent}%）`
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

/** 根据前缀映射表解析模型所属厂商家族（用于 endpoint_and_prefix 模式异构校验） */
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

/** 归一化 URL 主机名（小写并剥离 IPv6 方括号，如 [::1] -> ::1） */
function normalizeHostname(hostname: string): string {
  const lower = hostname.trim().toLowerCase();
  if (lower.startsWith("[") && lower.endsWith("]")) {
    return lower.slice(1, -1);
  }
  return lower;
}

/** 校验目标网关 URL 主机是否位于允许列表 */
function isEndpointHostAllowed(
  endpointUrl: string | undefined,
  allowedHosts: string[],
  options: { requireHttps?: boolean } = {}
): { ok: boolean; reason?: string } {
  if (!endpointUrl || !endpointUrl.trim()) {
    return { ok: false, reason: "缺少端点 URL（Fail-Closed 拒绝）" };
  }
  let parsed: URL;
  try {
    parsed = new URL(endpointUrl);
  } catch {
    return { ok: false, reason: `非法端点 URL: ${endpointUrl}` };
  }
  if (options.requireHttps && parsed.protocol !== "https:") {
    return {
      ok: false,
      reason: `endpoint_and_prefix 模式强制使用 HTTPS，拒绝明文协议 (${parsed.protocol}): ${endpointUrl}`,
    };
  }
  const host = normalizeHostname(parsed.hostname);
  const allowed = allowedHosts.some((h) => normalizeHostname(h) === host);
  if (!allowed) {
    return { ok: false, reason: `端点域名未在允许白名单内: ${host}` };
  }
  return { ok: true };
}

/**
 * 单源真相：校验单个模型与其实际调用端点是否满足安全与驻留策略。
 * - strict_id：逐模型 ID 精确匹配 allowed_models、角色、驻留层级与 ZDR；
 * - endpoint_and_prefix：强制端点 URL 非空且为 HTTPS，域名命中 allowed_endpoint_hosts，模型匹配厂商前缀；
 * - loopback_only：强制端点 URL 非空，主机名（兼容 IPv6 ::1）命中 loopback_hosts。
 */
export function validateSingleModelEndpoint(params: {
  modelId: string;
  endpointUrl?: string;
  role?: "coding" | "bug_review" | "voter" | "security_review";
  securityPolicy: SecurityPolicyConfig;
  label?: string;
}): { ok: boolean; providerFamily?: string | null; reason?: string } {
  const { modelId, endpointUrl, role, securityPolicy } = params;
  const label = params.label ?? "模型";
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
        reason: `${label}在 loopback_only 模式下校验失败：${hostCheck.reason}`,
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
        reason: `${label}在 endpoint_and_prefix 模式下校验失败：${hostCheck.reason}`,
      };
    }
    const family =
      securityPolicy.allowed_models.find((m) => m.id === modelId)?.provider_family ??
      resolveProviderFamilyByPrefix(modelId, prefixMap);
    if (!family) {
      return {
        ok: false,
        reason: `${label}未匹配任何已知厂商前缀或白名单: ${modelId}`,
      };
    }
    return { ok: true, providerFamily: family };
  }

  // 默认 strict_id：逐模型 ID 精确白名单校验（最严基线）
  const entry = securityPolicy.allowed_models.find((m) => m.id === modelId);
  if (!entry) {
    return { ok: false, reason: `${label}未在合规白名单内: ${modelId}` };
  }
  const allowedTiers = new Set(securityPolicy.data_residency.allowed_residency_tiers);
  if (!allowedTiers.has(entry.residency)) {
    return { ok: false, reason: `${label}数据驻留层级未获批准: ${entry.residency}` };
  }
  if (securityPolicy.data_residency.enforce_no_cross_border && entry.residency === "global_zdr") {
    return { ok: false, reason: `${label}在强制不出境模式下禁止使用 global_zdr: ${entry.id}` };
  }
  if (entry.residency === "global_zdr" && entry.zero_data_retention !== true) {
    return {
      ok: false,
      reason: `${label}使用 global_zdr 时必须声明 zero_data_retention: true (${entry.id})`,
    };
  }
  if (role && !entry.roles.includes(role)) {
    return { ok: false, reason: `${label}未被授权用于 ${role} 角色: ${modelId}` };
  }
  return { ok: true, providerFamily: entry.provider_family };
}

/**
 * 校验编码模型与安全语义评审模型是否同时满足：
 * 1. 各自通过 validateSingleModelEndpoint 单源合规校验（endpoint_and_prefix / loopback_only 缺失 URL 直接 Fail-Closed）；
 * 2. 异构要求下属于不同厂商家族（provider_family）。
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
    label: "编码模型",
  });
  if (!codingCheck.ok) {
    return { ok: false, reason: codingCheck.reason };
  }

  const securityCheck = validateSingleModelEndpoint({
    modelId: securityModelId,
    endpointUrl: securityEndpointUrl,
    role: "security_review",
    securityPolicy,
    label: "安全评审模型",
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
        warning: `loopback_only 模式下编码与安全评审同属家族/模型（${codingModelId} / ${securityModelId}），建议条件允许时使用异构模型。`,
      };
    }
    return { ok: true };
  }

  if (codingFamily && securityFamily && codingFamily === securityFamily) {
    return {
      ok: false,
      reason: `异构模型校验失败：编码与安全评审同属厂商家族 ${codingFamily}`,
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
