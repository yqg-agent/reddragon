import { existsSync, readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import {
  computeFilesSig,
  formatCheckRunTitle,
  GATE_EXIT_CODES,
  writeGithubStepSummary,
  type GateExitCode,
} from "../hitl/github-pr-provider.js";
import {
  evaluateRiskLevel,
  loadTrustedPolicy,
  loadTrustedSecurityPolicy,
  runHostPostCheck,
} from "../policy/trusted-policy.js";
import { DualReviewEngine, type ReviewFinding } from "../reviewers/dual-review.js";
import { CompliantGatewayReviewClient } from "../reviewers/gateway-client.js";
import type { RiskLevel, SecurityPolicyConfig } from "../types.js";

/** 解析 Gitleaks JSON 报告并归一化为 SECURITY_TOOL 发现 */
export function parseGitleaksReport(
  reportPath: string | undefined,
  securityPolicy: SecurityPolicyConfig
): ReviewFinding[] {
  if (!reportPath) return [];
  if (!existsSync(reportPath)) {
    throw new Error(`Gitleaks 报告文件不存在 (Fail-Closed): ${reportPath}`);
  }
  const raw = readFileSync(reportPath, "utf-8").trim();
  if (!raw) {
    throw new Error(`Gitleaks 报告文件为空 (Fail-Closed): ${reportPath}`);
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
      title: `Gitleaks 检出疑似密钥 (${rule})`,
      evidence: e.Description ?? "疑似硬编码凭证",
      suggestion: "立即移除并轮换已泄露密钥，禁止通过忽略规则放行。",
    };
  });
}

/** 解析 Semgrep JSON 报告并按风险等级映射为阻断/建议级别 */
export function parseSemgrepReport(
  reportPath: string | undefined,
  riskLevel: RiskLevel,
  securityPolicy: SecurityPolicyConfig
): ReviewFinding[] {
  if (!reportPath) return [];
  if (!existsSync(reportPath)) {
    throw new Error(`Semgrep 报告文件不存在 (Fail-Closed): ${reportPath}`);
  }
  const raw = readFileSync(reportPath, "utf-8").trim();
  if (!raw) {
    throw new Error(`Semgrep 报告文件为空 (Fail-Closed): ${reportPath}`);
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
      title: `Semgrep 安全告警 (${rule})`,
      evidence: item.extra?.message ?? "",
      suggestion: "修复安全缺陷；若确属误报，须由人类填写豁免理由关闭。",
    };
  });
}

export interface CiGateInput {
  /** PR 待审代码工作区（不可信，仅作为数据读取） */
  prRepoDir: string;
  /** 可信主干工作区（策略文件与配置一律从此加载） */
  trustedRepoDir: string;
  trustedRef: string;
  baseSha: string;
  headSha: string;
  /** PR 源分支名（用于识别 agent/* 自动分支，严禁其绕过受保护路径硬阻断） */
  headRef?: string;
  trustedAuthor: boolean;
  /** PR 作者 GitHub 登录名（用于在个人仓按受保护主干 trusted_authors.users 精确放行维护者，严禁放宽全局 COLLABORATOR） */
  authorLogin?: string;
  /** 是否为外部 Fork PR（Fork PR 永远不享 trusted_authors.users 放行） */
  isFork?: boolean;
  gitleaksReportPath?: string;
  semgrepReportPath?: string;
  /** 可选：注入双轨评审引擎（配置网关后自动启用 AI Bug + 可靠性 + 异构安全评审） */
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

/** 有效变更行数超过此阈值时跳过 AI 评审并按 L2 阻断，防止超大 PR 拖垮容器与网关预算 */
export const MAX_AI_REVIEW_DIFF_LINES = 20_000;

/**
 * GitHub Actions 可信门禁核心逻辑（与 CLI 参数解析解耦，便于单测）：
 * 1. 从受保护主干检出目录读取策略，绝不信任 PR 分支内修改的 YAML；
 * 2. 基于宿主机三点 Diff 执行受保护路径与双层防作弊校验；
 * 3. 归并 Gitleaks / Semgrep 确定性安全报告（Fail-Closed）并按需接线双轨 AI 评审。
 */
export async function runCiGate(input: CiGateInput): Promise<CiGateResult> {
  const policy = loadTrustedPolicy(input.trustedRepoDir, input.trustedRef);
  const securityPolicy = loadTrustedSecurityPolicy(input.trustedRepoDir, input.trustedRef);

  // 仅允许人类维护者且非 agent/* 自动分支、非 Fork PR 在修改受保护路径时升为 L2 + CODEOWNER 审批；
  // 个人仓没有 MEMBER 角色时，允许命中受保护主干 trusted_authors.users（排除 [bot]）的同仓维护者精确放行。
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
    // PR 门禁使用三点 Diff，允许分支/外部 Fork 落后于上游 main（仅校验存在合法 merge-base）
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
  const allSec = [...gitleaksFindings, ...semgrepFindings];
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
    // 剔除已在 blockingSecurityFindings 统计的 SECURITY_TOOL，避免重复计数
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
    `### RedDragon 可信门禁结果：${checkRunTitle}`,
    `- 风险等级：**${effectiveRisk}**（可信作者：${effectiveTrustedAuthor ? "是" : "否"}）`,
    `- 真实变更：${postCheck.changedFiles.length} 个文件 / ${postCheck.totalChangedLines} 行`,
    `- 宿主机后置校验：${postCheck.ok ? "通过" : `阻断 (${postCheck.violation})`}`,
    `- 确定性安全扫描：${blockingSecurityFindings.length} Important / ${allSec.length - blockingSecurityFindings.length} 其他`,
    `- 双轨 AI 评审：${diffTooLarge ? "超大 Diff 已跳过（DIFF_TOO_LARGE_FOR_AUTO_REVIEW）" : input.dualReview ? `${blockingReviewFindings.length} Important 阻断` : "未启用"}`,
  ];
  if (diffTooLarge) {
    summaryLines.push(
      "",
      `**超大 Diff 阻断**：有效变更 ${postCheck.totalChangedLines} 行超过自动评审上限 ${MAX_AI_REVIEW_DIFF_LINES} 行，风险已升为 L2，请拆小 PR 或人工评审。`
    );
  }
  if (postCheck.protectedPathsTouched.length > 0) {
    summaryLines.push(
      "",
      "> **[受保护路径变更警告]** 本 PR 由维护者发起并触碰以下受保护路径，已强制升为 **L2**，请 CODEOWNER 逐条审阅后合入：",
      ...postCheck.protectedPathsTouched.map((p) => `> - \`${p}\``)
    );
  }
  if (postCheck.details.length > 0) {
    summaryLines.push("", "**阻断详情**：", ...postCheck.details.map((d) => `- ${d}`));
  }
  if (postCheck.observedViolations.length > 0) {
    summaryLines.push(
      "",
      "**Observe 模式告警（暂不阻断）**：",
      ...postCheck.observedViolations.map((d) => `- ${d}`)
    );
  }
  if (blockingSecurityFindings.length > 0) {
    summaryLines.push(
      "",
      "**安全扫描阻断项**：",
      ...blockingSecurityFindings.map((f) => `- [${f.file}:${f.line}] ${f.title}`)
    );
  }
  if (blockingReviewFindings.length > 0) {
    summaryLines.push(
      "",
      "**双轨 AI 评审阻断项**：",
      ...blockingReviewFindings.map((f) => `- [${f.track}][${f.file}:${f.line}] ${f.title}`)
    );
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
    observedViolations: postCheck.observedViolations,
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
 * 按环境变量构造可选的双轨 AI 评审配置（当未配置任何 API Key 时返回 undefined，保持纯确定性门禁可用）。
 * 严禁将密钥硬编码进代码或工作流 YAML。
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

// 仅在作为命令行入口直接执行时触发（使用 pathToFileURL 兼容含空格路径）
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const prRepoDir = parseArg("--pr-repo-dir");
  const trustedRepoDir = parseArg("--trusted-repo-dir");
  const baseSha = parseArg("--base-sha");
  const headSha = parseArg("--head-sha");
  if (!prRepoDir || !trustedRepoDir || !baseSha || !headSha) {
    console.error("缺少必填参数：--pr-repo-dir / --trusted-repo-dir / --base-sha / --head-sha");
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
      const msg = err instanceof Error ? err.message : String(err);
      writeGithubStepSummary(`### RedDragon 可信门禁结果：[INFRA_ERROR]\n\n- 异常：${msg}`);
      console.error("[ci-entry] 门禁执行失败 (Fail-Closed):", msg);
      process.exit(GATE_EXIT_CODES.INFRA_ERROR);
    });
}
