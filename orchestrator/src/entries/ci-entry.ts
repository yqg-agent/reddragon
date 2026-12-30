import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import {
  computeFilesSig,
  formatCheckRunTitle,
  GATE_EXIT_CODES,
  writeGithubStepSummary,
  type GateExitCode,
} from "../hitl/github-pr-provider.js";
import { msg } from "../i18n.js";
import {
  evaluateRiskLevel,
  loadTrustedPolicy,
  loadTrustedSecurityPolicy,
  runHostPostCheck,
} from "../policy/trusted-policy.js";
import { DualReviewEngine, type ReviewFinding } from "../reviewers/dual-review.js";
import { CompliantGatewayReviewClient } from "../reviewers/gateway-client.js";
import type { RiskLevel, SecurityPolicyConfig } from "../types.js";

/** Parses a Gitleaks JSON report and normalizes entries into SECURITY_TOOL findings. */
export function parseGitleaksReport(
  reportPath: string | undefined,
  securityPolicy: SecurityPolicyConfig
): ReviewFinding[] {
  if (!reportPath) return [];
  if (!existsSync(reportPath)) {
    throw new Error(
      msg(
        `Gitleaks report file not found (Fail-Closed): ${reportPath}`,
        `Gitleaks 报告文件不存在 (Fail-Closed): ${reportPath}`
      )
    );
  }
  const raw = readFileSync(reportPath, "utf-8").trim();
  if (!raw) {
    throw new Error(
      msg(
        `Gitleaks report file is empty (Fail-Closed): ${reportPath}`,
        `Gitleaks 报告文件为空 (Fail-Closed): ${reportPath}`
      )
    );
  }
  const entries = JSON.parse(raw) as Array<{
    RuleID?: string;
    Description?: string;
    File?: string;
    StartLine?: number;
  }>;
  if (!Array.isArray(entries)) return [];
  const severity = securityPolicy.scanner_mapping.gitleaks.default;
  return entries.map((e) => {
    const file = e.File ?? "unknown";
    const line = e.StartLine ?? 1;
    const rule = e.RuleID ?? "secret-leak";
    return {
      fingerprint: hashFingerprint("gitleaks", rule, file, String(line)),
      track: "SECURITY_TOOL",
      severity,
      file,
      line,
      title: msg(`Gitleaks detected suspected secret (${rule})`, `Gitleaks 检出疑似密钥 (${rule})`),
      evidence: e.Description ?? msg("Suspected hardcoded credential", "疑似硬编码凭证"),
      suggestion: msg(
        "Remove and rotate the leaked secret immediately; do not bypass with ignore rules.",
        "立即移除并轮换已泄露密钥，禁止通过忽略规则放行。"
      ),
    };
  });
}

/** Parses a Semgrep JSON report and maps severities according to risk level. */
export function parseSemgrepReport(
  reportPath: string | undefined,
  riskLevel: RiskLevel,
  securityPolicy: SecurityPolicyConfig
): ReviewFinding[] {
  if (!reportPath) return [];
  if (!existsSync(reportPath)) {
    throw new Error(
      msg(
        `Semgrep report file not found (Fail-Closed): ${reportPath}`,
        `Semgrep 报告文件不存在 (Fail-Closed): ${reportPath}`
      )
    );
  }
  const raw = readFileSync(reportPath, "utf-8").trim();
  if (!raw) {
    throw new Error(
      msg(
        `Semgrep report file is empty (Fail-Closed): ${reportPath}`,
        `Semgrep 报告文件为空 (Fail-Closed): ${reportPath}`
      )
    );
  }
  const parsed = JSON.parse(raw) as {
    results?: Array<{
      check_id?: string;
      path?: string;
      start?: { line?: number };
      extra?: { severity?: string; message?: string };
    }>;
  };
  const results = parsed.results ?? [];
  return results.map((item) => {
    const file = item.path ?? "unknown";
    const line = item.start?.line ?? 1;
    const rule = item.check_id ?? "semgrep-rule";
    const rawSev = (item.extra?.severity ?? "WARNING").toUpperCase();
    const mapping = securityPolicy.scanner_mapping.semgrep;
    const severity =
      rawSev === "ERROR" || rawSev === "CRITICAL"
        ? mapping.CRITICAL
        : rawSev === "HIGH"
          ? mapping.HIGH
          : rawSev === "WARNING" || rawSev === "MEDIUM"
            ? mapping.MEDIUM[riskLevel]
            : mapping.LOW;

    return {
      fingerprint: hashFingerprint("semgrep", rule, file, String(line)),
      track: "SECURITY_TOOL",
      severity,
      file,
      line,
      title: msg(`Semgrep security alert (${rule})`, `Semgrep 安全告警 (${rule})`),
      evidence: item.extra?.message ?? "",
      suggestion: msg(
        "Fix the security defect; if it is a false positive, a human must close it with a waiver reason.",
        "修复安全缺陷；若确属误报，须由人类填写豁免理由关闭。"
      ),
    };
  });
}

/** Parses an optional OSV-Scanner JSON report against securityPolicy.scanner_mapping.osv_scanner. */
export function parseOsvReport(
  reportPath: string | undefined,
  securityPolicy: SecurityPolicyConfig
): ReviewFinding[] {
  if (!reportPath || !existsSync(reportPath)) return [];
  const raw = readFileSync(reportPath, "utf-8").trim();
  if (!raw) return [];
  const parsed = JSON.parse(raw) as {
    results?: Array<{
      source?: { path?: string };
      packages?: Array<{
        package?: { name?: string; version?: string };
        vulnerabilities?: Array<{
          id?: string;
          summary?: string;
          database_specific?: { severity?: string };
          severity?: Array<{ score?: string }>;
        }>;
      }>;
    }>;
  };
  const minCvss = securityPolicy.scanner_mapping.osv_scanner.min_blocking_cvss;
  const out: ReviewFinding[] = [];
  for (const res of parsed.results ?? []) {
    const file = res.source?.path ?? "unknown";
    for (const pkg of res.packages ?? []) {
      const pkgName = pkg.package?.name ?? "unknown";
      const pkgVer = pkg.package?.version ?? "";
      for (const vuln of pkg.vulnerabilities ?? []) {
        const id = vuln.id ?? "OSV-UNKNOWN";
        const dbSev = (vuln.database_specific?.severity ?? "").toUpperCase();
        const numericScore = (vuln.severity ?? [])
          .map((s) => Number.parseFloat(s.score ?? ""))
          .find((n) => Number.isFinite(n));
        const severity: ReviewFinding["severity"] =
          (numericScore !== undefined && numericScore >= minCvss) ||
          dbSev === "CRITICAL" ||
          dbSev === "HIGH"
            ? "Important"
            : "Nit";
        out.push({
          fingerprint: hashFingerprint("osv", id, file, pkgName),
          track: "SECURITY_TOOL",
          severity,
          file,
          line: 1,
          title: msg(
            `OSV dependency advisory (${id}) in ${pkgName}${pkgVer ? `@${pkgVer}` : ""}`,
            `OSV 依赖漏洞 (${id})：${pkgName}${pkgVer ? `@${pkgVer}` : ""}`
          ),
          evidence: vuln.summary ?? "",
          suggestion: msg(
            "Upgrade the affected dependency to a patched release.",
            "请将受影响依赖升级至已修复版本。"
          ),
        });
      }
    }
  }
  return out;
}

export interface CiGateInput {
  /** Untrusted PR workspace (read strictly as data). */
  prRepoDir: string;
  /** Trusted base-branch workspace (source of truth for policies and configs). */
  trustedRepoDir: string;
  trustedRef: string;
  baseSha: string;
  headSha: string;
  /** PR head branch name (used to keep agent/* branches strictly blocked on protected paths). */
  headRef?: string;
  trustedAuthor: boolean;
  /** PR author GitHub login (matched against trusted_authors.users on personal repos). */
  authorLogin?: string;
  /** Whether the PR originates from an external fork (never receives trusted_authors.users exemption). */
  isFork?: boolean;
  gitleaksReportPath?: string;
  semgrepReportPath?: string;
  /** Optional OSV-Scanner JSON report (reported as observe warnings unless osvMode === "enforce"). */
  osvReportPath?: string;
  osvMode?: "observe" | "enforce";
  /** Optional fingerprints already surfaced in earlier PR comments for deduplicated summaries. */
  previousFingerprints?: string[];
  /** Optional injected dual-review engine (enabled automatically when gateway credentials exist). */
  dualReview?: {
    engine: DualReviewEngine;
    codingModelId: string;
    codingEndpointUrl?: string;
  };
}

export interface CiGateResult {
  passed: boolean;
  exitCode: GateExitCode;
  filesSig: string;
  checkRunTitle: string;
  riskLevel: RiskLevel;
  postCheckOk: boolean;
  protectedPathsTouched: string[];
  blockingSecurityFindings: ReviewFinding[];
  blockingReviewFindings: ReviewFinding[];
  observedViolations: string[];
  summaryMarkdown: string;
}

/** Diffs above this effective line count skip AI review and block as L2 to protect runner and gateway budgets. */
export const MAX_AI_REVIEW_DIFF_LINES = 20_000;

/**
 * Core GitHub Actions trusted gate logic (decoupled from CLI arg parsing for unit testing):
 * 1. Loads policies strictly from the protected base branch checkout;
 * 2. Runs protected-path and two-layer anti-tamper checks via three-dot host diff;
 * 3. Merges Gitleaks / Semgrep reports (fail-closed) and invokes optional dual AI review.
 */
export async function runCiGate(input: CiGateInput): Promise<CiGateResult> {
  const policy = loadTrustedPolicy(input.trustedRepoDir, input.trustedRef);
  const securityPolicy = loadTrustedSecurityPolicy(input.trustedRepoDir, input.trustedRef);

  // Only human maintainers on non-agent/*, non-fork PRs may touch protected paths (escalated to L2 + CODEOWNER review).
  const isAgentBranch = Boolean(input.headRef && input.headRef.startsWith("agent/"));
  const normalizedLogin = input.authorLogin?.trim().toLowerCase() ?? "";
  const isBotLogin = normalizedLogin.endsWith("[bot]");
  const inTrustedUsers =
    !input.isFork &&
    !isAgentBranch &&
    normalizedLogin.length > 0 &&
    !isBotLogin &&
    (policy.trusted_authors.users ?? []).some(
      (u) => u.trim().toLowerCase() === normalizedLogin
    );
  const effectiveTrustedAuthor = input.trustedAuthor || inTrustedUsers;
  const allowProtectedForMaintainer = effectiveTrustedAuthor && !isAgentBranch && !input.isFork;

  const postCheck = runHostPostCheck({
    repoDir: input.prRepoDir,
    baseSha: input.baseSha,
    headSha: input.headSha,
    forbiddenPaths: [],
    policy,
    allowProtectedPathsForMaintainer: allowProtectedForMaintainer,
    // PR gate uses three-dot diff so branches/forks behind main pass as long as a merge-base exists.
    requireBaseIsAncestor: false,
  });

  const riskLevel = evaluateRiskLevel(
    postCheck.changedFiles,
    postCheck.totalChangedLines,
    effectiveTrustedAuthor,
    policy
  );

  const gitleaksFindings = parseGitleaksReport(input.gitleaksReportPath, securityPolicy);
  const semgrepFindings = parseSemgrepReport(input.semgrepReportPath, riskLevel, securityPolicy);
  const osvFindings = parseOsvReport(input.osvReportPath, securityPolicy);
  const osvMode = input.osvMode ?? "observe";
  const allSec =
    osvMode === "enforce"
      ? [...gitleaksFindings, ...semgrepFindings, ...osvFindings]
      : [...gitleaksFindings, ...semgrepFindings];
  const observedOsvWarnings =
    osvMode === "observe"
      ? osvFindings
          .filter((f) => f.severity === "Important")
          .map((f) => `[OSV observe] [${f.file}] ${f.title}`)
      : [];
  const blockingSecurityFindings = allSec.filter((f) => f.severity === "Important");

  const filesSig = computeFilesSig(postCheck.changedFiles.map((f) => f.path));
  const diffTooLarge = postCheck.totalChangedLines > MAX_AI_REVIEW_DIFF_LINES;

  let blockingReviewFindings: ReviewFinding[] = [];
  if (input.dualReview && postCheck.ok && !diffTooLarge) {
    const report = await input.dualReview.engine.run({
      repoDir: input.prRepoDir,
      trustedRef: input.trustedRef,
      baseSha: input.baseSha,
      headSha: input.headSha,
      riskLevel: diffTooLarge ? "L2" : riskLevel,
      codingModelId: input.dualReview.codingModelId,
      codingEndpointUrl: input.dualReview.codingEndpointUrl,
      changedFiles: postCheck.changedFiles.map((f) => f.path),
      policy,
      securityPolicy,
      deterministicSecurityFindings: allSec,
    });
    // Exclude SECURITY_TOOL findings already counted in blockingSecurityFindings.
    blockingReviewFindings = report.blockingFindings.filter(
      (f) => f.track !== "SECURITY_TOOL"
    );
  }

  const effectiveRisk: RiskLevel =
    diffTooLarge || postCheck.protectedPathsTouched.length > 0 ? "L2" : riskLevel;
  const deterministicBlocked =
    !postCheck.ok || blockingSecurityFindings.length > 0 || diffTooLarge;
  const reviewBlocked = !deterministicBlocked && blockingReviewFindings.length > 0;
  const passed = !deterministicBlocked && !reviewBlocked;

  const exitCode: GateExitCode = deterministicBlocked
    ? GATE_EXIT_CODES.BLOCKED_DETERMINISTIC
    : reviewBlocked
      ? GATE_EXIT_CODES.BLOCKED_REVIEW
      : GATE_EXIT_CODES.PASS;
  const checkRunTitle = formatCheckRunTitle(
    deterministicBlocked
      ? "[BLOCKED:DETERMINISTIC]"
      : reviewBlocked
        ? "[BLOCKED:REVIEW]"
        : "[PASS]",
    filesSig
  );

  const summaryLines = [
    msg(
      `### RedDragon Trusted Gate Result: ${checkRunTitle}`,
      `### RedDragon 可信门禁结果：${checkRunTitle}`
    ),
    msg(
      `- Risk Level: **${effectiveRisk}** (Trusted Author: ${effectiveTrustedAuthor ? "Yes" : "No"})`,
      `- 风险等级：**${effectiveRisk}**（可信作者：${effectiveTrustedAuthor ? "是" : "否"}）`
    ),
    msg(
      `- Effective Changes: ${postCheck.changedFiles.length} file(s) / ${postCheck.totalChangedLines} line(s)`,
      `- 真实变更：${postCheck.changedFiles.length} 个文件 / ${postCheck.totalChangedLines} 行`
    ),
    msg(
      `- Host Post-Check: ${postCheck.ok ? "PASS" : `BLOCKED (${postCheck.violation})`}`,
      `- 宿主机后置校验：${postCheck.ok ? "通过" : `阻断 (${postCheck.violation})`}`
    ),
    msg(
      `- Deterministic Security Scan: ${blockingSecurityFindings.length} Important / ${allSec.length - blockingSecurityFindings.length} other`,
      `- 确定性安全扫描：${blockingSecurityFindings.length} Important / ${allSec.length - blockingSecurityFindings.length} 其他`
    ),
    msg(
      `- Dual-Track AI Review: ${diffTooLarge ? "Skipped due to large diff (DIFF_TOO_LARGE_FOR_AUTO_REVIEW)" : input.dualReview ? `${blockingReviewFindings.length} Important blocking` : "Not enabled"}`,
      `- 双轨 AI 评审：${diffTooLarge ? "超大 Diff 已跳过（DIFF_TOO_LARGE_FOR_AUTO_REVIEW）" : input.dualReview ? `${blockingReviewFindings.length} Important 阻断` : "未启用"}`
    ),
  ];
  if (diffTooLarge) {
    summaryLines.push(
      "",
      msg(
        `**Large Diff Blocked**: ${postCheck.totalChangedLines} effective lines exceed the auto-review cap of ${MAX_AI_REVIEW_DIFF_LINES}. Risk escalated to L2; split the PR or review manually.`,
        `**超大 Diff 阻断**：有效变更 ${postCheck.totalChangedLines} 行超过自动评审上限 ${MAX_AI_REVIEW_DIFF_LINES} 行，风险已升为 L2，请拆小 PR 或人工评审。`
      )
    );
  }
  if (postCheck.protectedPathsTouched.length > 0) {
    summaryLines.push(
      "",
      msg(
        "> **[Protected Path Warning]** This maintainer PR modifies the protected path(s) below and was escalated to **L2**. CODEOWNER review is required before merge:",
        "> **[受保护路径变更警告]** 本 PR 由维护者发起并触碰以下受保护路径，已强制升为 **L2**，请 CODEOWNER 逐条审阅后合入："
      ),
      ...postCheck.protectedPathsTouched.map((p) => `> - \`${p}\``)
    );
  }
  if (postCheck.details.length > 0) {
    summaryLines.push(
      "",
      msg("**Blocking Details**:", "**阻断详情**："),
      ...postCheck.details.map((d) => `- ${d}`)
    );
  }
  const mergedObservedViolations = [...postCheck.observedViolations, ...observedOsvWarnings];
  if (mergedObservedViolations.length > 0) {
    summaryLines.push(
      "",
      msg("**Observe-Mode Warnings (non-blocking)**:", "**Observe 模式告警（暂不阻断）**："),
      ...mergedObservedViolations.map((d) => `- ${d}`)
    );
  }
  if (blockingSecurityFindings.length > 0) {
    summaryLines.push(
      "",
      msg("**Security Scan Blockers**:", "**安全扫描阻断项**："),
      ...blockingSecurityFindings.map((f) => `- [${f.file}:${f.line}] ${f.title}`)
    );
  }
  if (blockingReviewFindings.length > 0) {
    const priorSet = new Set(input.previousFingerprints ?? []);
    const newFindings = blockingReviewFindings.filter((f) => !priorSet.has(f.fingerprint));
    const repeatedFindings = blockingReviewFindings.filter((f) => priorSet.has(f.fingerprint));
    const allFingerprints = Array.from(new Set(blockingReviewFindings.map((f) => f.fingerprint)));
    summaryLines.push(
      "",
      `<!-- reddragon-review fingerprints=${allFingerprints.join(",")} -->`
    );
    if (newFindings.length > 0) {
      summaryLines.push(
        msg("**Dual-Track AI Review Blockers**:", "**双轨 AI 评审阻断项**："),
        ...newFindings.map((f) => `- [${f.track}][${f.file}:${f.line}] ${f.title} (\`${f.fingerprint}\`)`)
      );
    }
    if (repeatedFindings.length > 0) {
      summaryLines.push(
        "",
        `<details><summary>${msg(`Previously reported blockers still open (${repeatedFindings.length})`, `历史未修复阻断项（${repeatedFindings.length}）`)}</summary>`,
        "",
        ...repeatedFindings.map((f) => `- [${f.track}][${f.file}:${f.line}] ${f.title} (\`${f.fingerprint}\`)`),
        "</details>"
      );
    }
  }

  const summaryMarkdown = summaryLines.join("\n");
  return {
    passed,
    exitCode,
    filesSig,
    checkRunTitle,
    riskLevel: effectiveRisk,
    postCheckOk: postCheck.ok,
    protectedPathsTouched: postCheck.protectedPathsTouched,
    blockingSecurityFindings,
    blockingReviewFindings,
    observedViolations: mergedObservedViolations,
    summaryMarkdown,
  };
}

function hashFingerprint(tool: string, rule: string, file: string, line: string): string {
  return createHash("sha256")
    .update(`${tool}:${rule}:${file}:${line}`, "utf-8")
    .digest("hex")
    .slice(0, 16);
}

function parseArg(name: string): string | undefined {
  const idx = process.argv.indexOf(name);
  if (idx === -1) return undefined;
  return process.argv[idx + 1];
}

/**
 * Constructs optional dual-track AI review config from environment variables
 * (returns undefined when no API key is present so deterministic gating still works).
 */
export function buildCiDualReviewFromEnv(
  securityPolicy: SecurityPolicyConfig,
  env: NodeJS.ProcessEnv = process.env
): CiGateInput["dualReview"] {
  const hasKey = Boolean(env.LLM_API_KEY || env.ZHIPU_API_KEY || env.OMLX_API_KEY);
  if (!hasKey) return undefined;

  const codingModelId = env.REDDRAGON_CODING_MODEL ?? "glm-5.3-flash";
  const bugScannerModelId = env.REDDRAGON_BUG_MODEL ?? "glm-5.3-flash";
  const voterModelId = env.REDDRAGON_VOTER_MODEL ?? "glm-5.3-flash";
  const securityReviewerModelId = env.REDDRAGON_SECURITY_MODEL ?? "qwen4-free";

  const llm = new CompliantGatewayReviewClient({
    baseUrl: env.LLM_GATEWAY_URL ?? "http://reddragon-llm-gateway:8080",
    apiKey: env.LLM_API_KEY,
    securityPolicy,
    routes: {
      "glm-5.3-flash": {
        baseUrl: env.ZHIPU_OPENAI_BASE_URL ?? "https://open.bigmodel.cn/api/coding/paas/v4",
        apiKeyEnv: "ZHIPU_API_KEY",
      },
      "qwen4-free": {
        baseUrl: env.OMLX_BASE_URL ?? "http://127.0.0.1:8008",
        apiKeyEnv: "OMLX_API_KEY",
      },
    },
  });

  return {
    engine: new DualReviewEngine({
      llm,
      bugScannerModelId,
      voterModelId,
      securityReviewerModelId,
    }),
    codingModelId,
    codingEndpointUrl: llm.resolveEndpointUrl(codingModelId),
  };
}

// Run only when invoked directly as a CLI entrypoint (uses pathToFileURL for paths with spaces).
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const prRepoDir = parseArg("--pr-repo-dir");
  const trustedRepoDir = parseArg("--trusted-repo-dir");
  const baseSha = parseArg("--base-sha");
  const headSha = parseArg("--head-sha");
  if (!prRepoDir || !trustedRepoDir || !baseSha || !headSha) {
    console.error(
      msg(
        "Missing required flags: --pr-repo-dir / --trusted-repo-dir / --base-sha / --head-sha",
        "缺少必填参数：--pr-repo-dir / --trusted-repo-dir / --base-sha / --head-sha"
      )
    );
    process.exit(2);
  }
  const trustedRef = parseArg("--trusted-ref") ?? "HEAD";
  const securityPolicy = loadTrustedSecurityPolicy(trustedRepoDir, trustedRef);
  const dualReview =
    parseArg("--skip-ai-review") === "true"
      ? undefined
      : buildCiDualReviewFromEnv(securityPolicy);

  runCiGate({
    prRepoDir,
    trustedRepoDir,
    trustedRef,
    baseSha,
    headSha,
    headRef: parseArg("--head-ref"),
    trustedAuthor: parseArg("--trusted-author") === "true",
    authorLogin: parseArg("--author-login"),
    isFork: parseArg("--is-fork") === "true",
    gitleaksReportPath: parseArg("--gitleaks-report"),
    semgrepReportPath: parseArg("--semgrep-report"),
    dualReview,
  })
    .then((result) => {
      writeGithubStepSummary(result.summaryMarkdown);
      console.log(result.summaryMarkdown);
      if (!result.passed) {
        process.exit(result.exitCode);
      }
    })
    .catch((err) => {
      const detail = err instanceof Error ? err.message : String(err);
      writeGithubStepSummary(
        msg(
          `### RedDragon Trusted Gate Result: [INFRA_ERROR]\n\n- Error: ${detail}`,
          `### RedDragon 可信门禁结果：[INFRA_ERROR]\n\n- 异常：${detail}`
        )
      );
      console.error("[ci-entry] Gate execution failed (Fail-Closed):", detail);
      process.exit(GATE_EXIT_CODES.INFRA_ERROR);
    });
}
