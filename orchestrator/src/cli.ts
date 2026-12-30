#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { resolveAssetPath } from "./assets.js";
import { loadEffectiveConfigBundle } from "./config/loader.js";
import { detectRepoToolchains } from "./detector/toolchain-detector.js";
import { buildCiDualReviewFromEnv, runCiGate } from "./entries/ci-entry.js";
import { executeSoloL2Confirm, GATE_EXIT_CODES, writeGithubStepSummary } from "./hitl/github-pr-provider.js";
import { msg } from "./i18n.js";
import { safeGit } from "./policy/trusted-policy.js";

/** Parses Node.js version tuple [major, minor, patch]. */
export function parseNodeVersion(versionStr = process.versions.node): [number, number, number] {
  const parts = versionStr.split(".").map((n) => Number.parseInt(n, 10) || 0);
  return [parts[0] ?? 0, parts[1] ?? 0, parts[2] ?? 0];
}

/** Minimum runtime check (init / doctor / stateless gate require Node >= 20.11.0). */
export function checkMinimumNodeVersion(versionStr = process.versions.node): { ok: boolean; message?: string } {
  const [major, minor] = parseNodeVersion(versionStr);
  if (major > 20 || (major === 20 && minor >= 11)) return { ok: true };
  return {
    ok: false,
    message: msg(
      `RedDragon requires Node.js >= 20.11.0 (detected v${versionStr}). Please upgrade to Node 22 LTS.`,
      `RedDragon 要求 Node.js >= 20.11.0，当前版本为 v${versionStr}，请升级至 Node 22 LTS。`
    ),
  };
}

/** SQLite runtime guard (dispatch / callback-server / release require Node >= 22.5.0). */
export function checkSqliteRuntime(versionStr = process.versions.node): { ok: boolean; message?: string } {
  const [major, minor] = parseNodeVersion(versionStr);
  if (major > 22 || (major === 22 && minor >= 5)) return { ok: true };
  return {
    ok: false,
    message: msg(
      `This command requires built-in node:sqlite (Node.js >= 22.5.0; detected v${versionStr}). Upgrade to Node 22 LTS or run inside the Docker image.`,
      `该命令依赖 Node.js >= 22.5.0 内置的 node:sqlite，当前版本为 v${versionStr}，请升级至 Node 22 LTS 或使用 Docker 镜像运行。`
    ),
  };
}

function parseFlag(argv: string[], name: string): string | undefined {
  const idx = argv.indexOf(name);
  if (idx === -1) return undefined;
  return argv[idx + 1];
}

function printHelp(): void {
  console.log(
    msg(
      `RedDragon v0.1.0 — Agent-Agnostic Governance & Verification Control Plane

Usage:
  reddragon <command> [options]

Commands:
  init        Detect toolchain and generate .reddragon/config.yaml, approvers.yaml, policy templates, and a ~20-line gate workflow
  doctor      Verify Git, Node, Docker, Gitleaks, Semgrep, and bundled asset integrity (--gc removes orphaned sandbox containers)
  gate        Run the trusted gate (stateless github-pr mode with exit codes 0/10/11/12/13/40)
  confirm-l2  Manually confirm L2 under mode: solo option B and record an immutable reddragon/l2-approval check run
  eval        Replay evals/tuning or evals/holdout .diff fixtures through DualReviewEngine (--dry-run for offline smoke check)
  metrics     Read-only GitHub sensor collecting revert rate and reaction-based aiReviewSignalRate
  dispatch    Launch an isolated sandbox to run a single task (requires Node.js >= 22.5.0 with built-in node:sqlite)
  merge-queue Consume MERGE_QUEUE tasks and merge PRs via GitHub API with SHA pinning (requires Node.js >= 22.5.0)

Environment:
  REDDRAGON_LANG=en|zh-CN   Runtime output language (default: en)
`,
      `RedDragon v0.1.0 — Agent 无关研发治理与验证控制面

用法：
  reddragon <command> [options]

命令：
  init        探测技术栈并生成 .reddragon/config.yaml、approvers.yaml、策略模板与 20 行接入工作流
  doctor      检查 Git、Node、Docker、Gitleaks、Semgrep 及关键资产完整性（--gc 清理孤儿沙箱容器）
  gate        执行可信门禁（支持无状态 github-pr 模式与 6 档标准退出码 0/10/11/12/13/40）
  confirm-l2  mode: solo 方案 B 下手动确认 L2 并写入不可变 reddragon/l2-approval 凭证
  eval        通过 DualReviewEngine 回放 evals/tuning 或 evals/holdout .diff 夹具（--dry-run 支持离线冒烟）
  metrics     只读采集 GitHub 近期回滚率与评审评论 Reaction 有效率（aiReviewSignalRate）
  dispatch    拉起隔离沙箱执行单个任务（需 Node.js >= 22.5.0 内置 node:sqlite）
  merge-queue 消费 MERGE_QUEUE 任务并通过 GitHub API 执行 SHA 绑定合并（需 Node.js >= 22.5.0）

环境变量：
  REDDRAGON_LANG=en|zh-CN   运行时输出语言（默认：en）
`
    )
  );
}

function cmdInit(argv: string[]): void {
  const targetDir = resolve(parseFlag(argv, "--dir") ?? process.cwd());
  const preset = parseFlag(argv, "--preset") ?? "public-cloud";
  const force = argv.includes("--force");
  const toolchains = detectRepoToolchains(targetDir, { trustedRef: "HEAD" });
  const detected = toolchains[0]?.stack ?? "custom";

  const copyTemplate = (assetRel: string, destRel: string, executable = false) => {
    const dest = resolve(targetDir, destRel);
    if (existsSync(dest) && !force) {
      console.log(
        msg(
          `[init] Skipping existing file: ${destRel} (use --force to overwrite)`,
          `[init] 跳过已存在文件: ${destRel}（使用 --force 覆盖）`
        )
      );
      return;
    }
    mkdirSync(resolve(dest, ".."), { recursive: true });
    copyFileSync(resolveAssetPath(assetRel), dest);
    if (executable) chmodSync(dest, 0o755);
    console.log(msg(`[init] Generated: ${destRel}`, `[init] 已生成: ${destRel}`));
  };

  const writeIfAbsent = (destRel: string, content: string) => {
    const dest = resolve(targetDir, destRel);
    if (existsSync(dest) && !force) {
      console.log(msg(`[init] Skipping existing file: ${destRel}`, `[init] 跳过已存在文件: ${destRel}`));
      return;
    }
    mkdirSync(resolve(dest, ".."), { recursive: true });
    writeFileSync(dest, content, "utf-8");
    console.log(msg(`[init] Generated: ${destRel}`, `[init] 已生成: ${destRel}`));
  };

  copyTemplate("policies/risk-policy.yaml", "policies/risk-policy.yaml");
  copyTemplate("policies/security-policy.yaml", "policies/security-policy.yaml");
  copyTemplate("policies/reliability-checklist.yaml", "policies/reliability-checklist.yaml");
  copyTemplate("policies/semgrep/baseline.yml", "policies/semgrep/baseline.yml");
  copyTemplate("skills/verify/run.sh", "skills/verify/run.sh", true);
  copyTemplate("AGENTS.md", "AGENTS.md");
  copyTemplate("REVIEW.md", "REVIEW.md");

  writeIfAbsent(
    ".reddragon/config.yaml",
    `schema_version: "1.0"\npreset: "${preset}"\n\nhitl:\n  provider: "github-pr"\n  approvers_file: ".reddragon/approvers.yaml"\n\n# Detected primary toolchain: ${detected}\nmodels:\n  coding: ""\n  bug_scanner: ""\n  voter: ""\n  security_reviewer: ""\n`
  );
  writeIfAbsent(
    ".reddragon/approvers.yaml",
    `schema_version: "1.0"\nmode: "team"\nroles:\n  module_owner: []\n  security_or_arch_lead: []\nsolo_policy:\n  maintainer: ""\n  allow_l2_single_human_confirm: false\n`
  );
  writeIfAbsent(
    ".github/workflows/reddragon-gate.yml",
    `name: RedDragon Gate

on:
  pull_request:
    types: [opened, synchronize, reopened]
  workflow_dispatch:
    inputs:
      action:
        type: choice
        options: [confirm-l2]
        default: confirm-l2
      pr_number:
        required: true
        type: string
      head_sha:
        required: true
        type: string
      reason:
        required: true
        type: string

permissions: {}

jobs:
  gate:
    if: github.event_name == 'pull_request'
    permissions:
      actions: read
      checks: write
      contents: read
      pull-requests: write
    uses: yqg-agent/reddragon/.github/workflows/reusable-gate.yml@main # Pin to a 40-char commit SHA in production
    with:
      preset: ${preset}
      gate_image: "ghcr.io/yqg-agent/reddragon-gate@sha256:a506e6de6c4bb7f5947a10c99b2dd0c929b3a6352951ab418d6a512af15da7e1" # v0.1.0 (linux/amd64, linux/arm64)
    secrets:
      LLM_API_KEY: \${{ secrets.REDDRAGON_LLM_API_KEY }}
      STATE_HMAC_KEY: \${{ secrets.REDDRAGON_STATE_HMAC_KEY }}

  confirm-l2:
    if: github.event_name == 'workflow_dispatch' && inputs.action == 'confirm-l2'
    permissions:
      actions: write
      checks: write
      contents: read
      pull-requests: read
    uses: yqg-agent/reddragon/.github/workflows/reusable-confirm-l2.yml@main # Pin to a 40-char commit SHA in production
    with:
      gate_image: "ghcr.io/yqg-agent/reddragon-gate@sha256:a506e6de6c4bb7f5947a10c99b2dd0c929b3a6352951ab418d6a512af15da7e1" # v0.1.0 (linux/amd64, linux/arm64)
      pr_number: \${{ inputs.pr_number }}
      head_sha: \${{ inputs.head_sha }}
      reason: \${{ inputs.reason }}
`
  );
  console.log(
    msg(
      `[init] Done (detected toolchain: ${detected}, preset: ${preset}). Edit .reddragon/config.yaml and approvers.yaml as needed.`,
      `[init] 初始化完成（主技术栈探测为 ${detected}，预设 ${preset}）。请按需编辑 .reddragon/config.yaml 与 approvers.yaml。`
    )
  );
}

function checkBin(
  cmd: string,
  args: string[] = ["--version"],
  options: { timeoutMs?: number; env?: NodeJS.ProcessEnv } = {}
): string | null {
  try {
    return (
      execFileSync(cmd, args, {
        encoding: "utf-8",
        stdio: ["ignore", "pipe", "ignore"],
        timeout: options.timeoutMs ?? 5_000,
        env: options.env ? { ...process.env, ...options.env } : process.env,
      })
        .trim()
        .split("\n")[0] ?? "ok"
    );
  } catch {
    return null;
  }
}

async function cmdDoctor(argv: string[] = []): Promise<void> {
  const checks = [
    { name: "node", val: `v${process.versions.node}`, required: true },
    {
      name: "node:sqlite (>=22.5)",
      val: checkSqliteRuntime().ok
        ? msg("available", "可用")
        : msg("unavailable (only affects dispatch/release)", "不可用（仅影响 dispatch/release）"),
      required: false,
    },
    { name: "git", val: checkBin("git"), required: true },
    { name: "docker", val: checkBin("docker"), required: false },
    { name: "gitleaks", val: checkBin("gitleaks", ["version"]), required: false },
    {
      name: "semgrep",
      val: checkBin("semgrep", ["--version"], {
        timeoutMs: 10_000,
        env: { SEMGREP_ENABLE_VERSION_CHECK: "0", SEMGREP_SEND_METRICS: "off" },
      }),
      required: false,
    },
  ];
  let failed = false;
  console.log(msg("=== RedDragon Environment Check (doctor) ===", "=== RedDragon 环境自检 (doctor) ==="));
  for (const c of checks) {
    const ok = Boolean(c.val);
    console.log(
      `  [${ok ? "OK" : c.required ? "FAIL" : "WARN"}] ${c.name}: ${c.val ?? msg("not installed", "未安装")}`
    );
    if (!ok && c.required) failed = true;
  }
  try {
    const semgrepRule = resolveAssetPath("policies/semgrep/baseline.yml");
    console.log(
      msg(
        `  [OK] Offline Semgrep baseline rules: ${semgrepRule}`,
        `  [OK] 离线 Semgrep 基线规则: ${semgrepRule}`
      )
    );
  } catch (err) {
    console.log(
      msg(
        `  [FAIL] Offline Semgrep baseline rules: ${err instanceof Error ? err.message : String(err)}`,
        `  [FAIL] 离线 Semgrep 基线规则: ${err instanceof Error ? err.message : String(err)}`
      )
    );
    failed = true;
  }
  if (argv.includes("--gc")) {
    const { gcOrphanContainers } = await import("./runner/docker-runner.js");
    const gc = gcOrphanContainers();
    console.log(
      msg(
        `  [${gc.errors.length === 0 ? "OK" : "WARN"}] Container GC: removed ${gc.removed.length} orphan(s)${gc.errors.length > 0 ? ` (${gc.errors.join("; ")})` : ""}`,
        `  [${gc.errors.length === 0 ? "OK" : "WARN"}] 容器 GC：已清理 ${gc.removed.length} 个孤儿容器${gc.errors.length > 0 ? `（${gc.errors.join("; ")}）` : ""}`
      )
    );
  }
  if (failed) process.exit(1);
}

async function cmdGate(argv: string[]): Promise<void> {
  const prRepoDir = parseFlag(argv, "--pr-repo-dir");
  const trustedRepoDir = parseFlag(argv, "--trusted-repo-dir");
  const baseSha = parseFlag(argv, "--base-sha");
  const headSha = parseFlag(argv, "--head-sha");
  if (!prRepoDir || !trustedRepoDir || !baseSha || !headSha) {
    console.error(
      msg(
        "Missing required flags: --pr-repo-dir / --trusted-repo-dir / --base-sha / --head-sha",
        "缺少必填参数：--pr-repo-dir / --trusted-repo-dir / --base-sha / --head-sha"
      )
    );
    process.exit(2);
  }
  const trustedRef = parseFlag(argv, "--trusted-ref") ?? "HEAD";
  const bundle = loadEffectiveConfigBundle({ repoDir: trustedRepoDir, trustedRef });
  const dualReview =
    parseFlag(argv, "--skip-ai-review") === "true"
      ? undefined
      : buildCiDualReviewFromEnv(bundle.securityPolicy);

  const result = await runCiGate({
    prRepoDir,
    trustedRepoDir,
    trustedRef,
    baseSha,
    headSha,
    headRef: parseFlag(argv, "--head-ref"),
    trustedAuthor: parseFlag(argv, "--trusted-author") === "true",
    authorLogin: parseFlag(argv, "--author-login"),
    isFork: parseFlag(argv, "--is-fork") === "true",
    gitleaksReportPath: parseFlag(argv, "--gitleaks-report"),
    semgrepReportPath: parseFlag(argv, "--semgrep-report"),
    osvReportPath: parseFlag(argv, "--osv-report"),
    osvMode: parseFlag(argv, "--osv-mode") === "enforce" ? "enforce" : "observe",
    dualReview,
  });

  writeGithubStepSummary(result.summaryMarkdown);
  console.log(result.summaryMarkdown);
  if (!result.passed) process.exit(result.exitCode);
}

async function cmdConfirmL2(argv: string[]): Promise<void> {
  const repo = process.env.GITHUB_REPOSITORY ?? parseFlag(argv, "--repo");
  const token = process.env.GH_TOKEN ?? process.env.GITHUB_TOKEN;
  const actor = process.env.GITHUB_ACTOR ?? parseFlag(argv, "--actor");
  const prNumber = Number(parseFlag(argv, "--pr-number"));
  const headSha = parseFlag(argv, "--head-sha") ?? "";
  const reason = parseFlag(argv, "--reason") ?? "";
  const trustedRepoDir = parseFlag(argv, "--trusted-repo-dir") ?? process.cwd();
  const trustedRef = parseFlag(argv, "--trusted-ref") ?? "HEAD";
  const failedRunIdRaw = parseFlag(argv, "--failed-gate-run-id");

  if (!repo || !token || !actor || !Number.isFinite(prNumber)) {
    console.error(
      msg(
        "Missing required env/flags: GITHUB_REPOSITORY / GH_TOKEN / GITHUB_ACTOR / --pr-number",
        "缺少必填环境或参数：GITHUB_REPOSITORY / GH_TOKEN / GITHUB_ACTOR / --pr-number"
      )
    );
    process.exit(2);
  }
  const bundle = loadEffectiveConfigBundle({ repoDir: trustedRepoDir, trustedRef });
  const res = await executeSoloL2Confirm({
    ctx: { repo, token },
    actor,
    prNumber,
    headSha,
    reason,
    approvers: bundle.approvers,
    failedGateRunId: failedRunIdRaw ? Number(failedRunIdRaw) : undefined,
  });
  console.log(res.message);
  if (!res.ok) process.exit(1);
}

async function cmdEval(argv: string[]): Promise<void> {
  const suiteArg = parseFlag(argv, "--suite") ?? "holdout";
  const dryRun = argv.includes("--dry-run");
  const repoRoot = resolve(parseFlag(argv, "--repo-dir") ?? process.cwd());
  const suiteDir =
    suiteArg === "tuning" || suiteArg === "holdout"
      ? resolve(repoRoot, "evals", suiteArg)
      : resolve(suiteArg);

  const [{ loadEvalCasesFromDir, runEvalSuiteReplay }, { DualReviewEngine }] = await Promise.all([
    import("./entries/eval-runner.js"),
    import("./reviewers/dual-review.js"),
  ]);
  const bundle = loadEffectiveConfigBundle({
    repoDir: repoRoot,
    trustedRef: parseFlag(argv, "--trusted-ref") ?? "origin/main",
  });
  const cases = loadEvalCasesFromDir(suiteDir);

  const dualReview = dryRun ? undefined : buildCiDualReviewFromEnv(bundle.securityPolicy);
  if (!dualReview) {
    // Deterministic offline smoke engine verifying fixture replay, diffing, and stage metrics wiring.
    const mockEngine = new DualReviewEngine({
      llm: {
        completeJson: async <T>(req: { systemPrompt: string; userPrompt: string }) => {
          if (req.systemPrompt.includes("skeptical review verifier")) {
            const match = req.userPrompt.match(/Candidate findings:\n([\s\S]*?)\n\n<untrusted_/);
            const parsed = match ? (JSON.parse(match[1] ?? "[]") as unknown[]) : [];
            return { verified: parsed } as T;
          }
          return { findings: [] } as T;
        },
      },
      bugScannerModelId: bundle.securityPolicy.allowed_models[0]?.id ?? "glm-5.3-flash",
      voterModelId: bundle.securityPolicy.allowed_models[0]?.id ?? "glm-5.3-flash",
      securityReviewerModelId:
        bundle.securityPolicy.allowed_models[1]?.id ??
        bundle.securityPolicy.allowed_models[0]?.id ??
        "qwen4-free",
    });
    const res = await runEvalSuiteReplay({
      suiteDir,
      cases,
      engine: mockEngine,
      policy: {
        ...bundle.riskPolicy,
        gate_modes: {
          ...bundle.riskPolicy.gate_modes,
          ai_bug_review: "enforce",
          ai_security_review: "off",
        },
      },
      securityPolicy: bundle.securityPolicy,
      codingModelId: bundle.securityPolicy.allowed_models[0]?.id ?? "glm-5.3-flash",
    });
    console.log(JSON.stringify({ mode: "dry-run", suiteDir, ...res.report }, null, 2));
    return;
  }

  const res = await runEvalSuiteReplay({
    suiteDir,
    cases,
    engine: dualReview.engine,
    policy: bundle.riskPolicy,
    securityPolicy: bundle.securityPolicy,
    codingModelId: dualReview.codingModelId,
  });
  console.log(JSON.stringify({ mode: "live", suiteDir, ...res.report }, null, 2));
}

async function cmdMetrics(argv: string[]): Promise<void> {
  const repo = parseFlag(argv, "--repo") ?? process.env.GITHUB_REPOSITORY;
  const token = process.env.GH_TOKEN ?? process.env.GITHUB_TOKEN;
  const days = Number(parseFlag(argv, "--days") ?? "30");
  if (!repo || !token || !Number.isFinite(days) || days <= 0) {
    console.error(
      msg(
        "[reddragon:metrics] Missing required flags/env: --repo owner/repo and GH_TOKEN/GITHUB_TOKEN.",
        "[reddragon:metrics] 缺少必需参数或环境变量：--repo owner/repo 与 GH_TOKEN/GITHUB_TOKEN。"
      )
    );
    process.exit(2);
  }
  const { collectGithubRepoMetrics } = await import("./release/metrics-collector.js");
  const snapshot = await collectGithubRepoMetrics({
    ctx: { repo, token },
    windowDays: days,
  });
  console.log(JSON.stringify(snapshot, null, 2));
}

async function cmdDispatch(argv: string[]): Promise<void> {
  const guard = checkSqliteRuntime();
  if (!guard.ok) {
    console.error(`[reddragon:dispatch] ${guard.message}`);
    process.exit(2);
  }
  // Lazily import modules using node:sqlite so init/doctor/gate work on Node 20.11–22.4.
  const { runDispatch, prepareIsolatedSandboxClone } = await import("./entries/dispatch.js");
  const sourceRepoDir = parseFlag(argv, "--repo-dir") ?? process.cwd();
  const taskId = parseFlag(argv, "--task-id") ?? `RD-LOCAL-${Date.now()}`;
  const objective = parseFlag(argv, "--objective") ?? msg("Local verification task", "本地验证任务");
  const baseBranch = parseFlag(argv, "--base-branch") ?? "main";
  const dryRun = argv.includes("--dry-run");
  const alreadyIsolated = argv.includes("--isolated");
  const workBranch = `agent/${taskId.toLowerCase()}`;

  const repoDir =
    dryRun || alreadyIsolated
      ? sourceRepoDir
      : prepareIsolatedSandboxClone({
          sourceRepoDir,
          cloneDir: resolve(sourceRepoDir, ".reddragon-local", "sandboxes", taskId),
          baseBranch,
          workBranch,
        });
  const trustedRef = parseFlag(argv, "--trusted-ref") ?? (dryRun || alreadyIsolated ? "origin/main" : baseBranch);
  const baseSha = safeGit(repoDir, ["rev-parse", "HEAD"]).trim();
  const bundle = loadEffectiveConfigBundle({ repoDir, trustedRef });

  const codingModel = process.env.REDDRAGON_CODING_MODEL ?? bundle.config.models?.coding ?? "";
  const securityModel = process.env.REDDRAGON_SECURITY_MODEL ?? bundle.config.models?.security_reviewer ?? "";
  const outcome = await runDispatch({
    repoDir,
    trustedRef,
    dbPath: parseFlag(argv, "--db-path") ?? resolve(sourceRepoDir, ".reddragon-local", "state.db"),
    archiveRootDir: parseFlag(argv, "--archive-dir") ?? resolve(sourceRepoDir, ".reddragon-local", "artifacts"),
    adapterName: parseFlag(argv, "--adapter") ?? "claude-code",
    dockerNetwork: parseFlag(argv, "--network") ?? bundle.config.sandbox?.network,
    dryRun,
    models: {
      defaultCodingModelId: codingModel,
      bugScannerModelId: process.env.REDDRAGON_BUG_MODEL ?? bundle.config.models?.bug_scanner ?? codingModel,
      voterModelId: process.env.REDDRAGON_VOTER_MODEL ?? bundle.config.models?.voter ?? codingModel,
      securityReviewerModelId: securityModel,
    },
    task: {
      schema_version: "2.0",
      task_id: taskId,
      run_attempt: 1,
      mode: "IMPLEMENT",
      initiator: { user_id: process.env.USER ?? "cli-user", trusted_author: true, source: "cli", source_ref: "reddragon-cli" },
      repo: { name: parseFlag(argv, "--repo-name") ?? process.env.REDDRAGON_REPO_NAME ?? sourceRepoDir, base_branch: baseBranch, base_sha: baseSha, work_branch: workBranch },
      estimated_risk_level: "L1",
      objective,
      acceptance_criteria: [],
      feedback_context: { stage: null, previous_diff_base_sha: null, items: [], log_excerpt_path: null },
      constraints: { allowed_paths: ["src", "doc"], forbidden_paths: [], verify_command: "/workspace/policy/skills/verify/run.sh" },
      budgets: { max_wall_time_sec: 1800, max_turns: 40, max_cost_usd: 5.0 },
    },
  });
  console.log(JSON.stringify(outcome, null, 2));
}

async function cmdMergeQueue(argv: string[]): Promise<void> {
  const guard = checkSqliteRuntime();
  if (!guard.ok) {
    console.error(`[reddragon:merge-queue] ${guard.message}`);
    process.exit(2);
  }
  const token = process.env.GH_TOKEN ?? process.env.GITHUB_TOKEN;
  if (!token) {
    console.error(
      msg(
        "[reddragon:merge-queue] Missing required token: set GH_TOKEN or GITHUB_TOKEN.",
        "[reddragon:merge-queue] 缺少必需令牌：请设置 GH_TOKEN 或 GITHUB_TOKEN。"
      )
    );
    process.exit(2);
  }
  const methodRaw = parseFlag(argv, "--method") ?? "squash";
  if (methodRaw !== "squash" && methodRaw !== "merge" && methodRaw !== "rebase") {
    console.error(
      msg(
        `[reddragon:merge-queue] Invalid --method "${methodRaw}". Expected squash, merge, or rebase.`,
        `[reddragon:merge-queue] 非法 --method "${methodRaw}"，仅支持 squash、merge 或 rebase。`
      )
    );
    process.exit(2);
  }

  const trustedRepoDir = resolve(parseFlag(argv, "--trusted-repo-dir") ?? process.cwd());
  const trustedRef = parseFlag(argv, "--trusted-ref") ?? "origin/main";
  const dbPath = resolve(parseFlag(argv, "--db-path") ?? ".reddragon-local/state.db");
  const repoOverride = parseFlag(argv, "--repo") ?? process.env.GITHUB_REPOSITORY;
  const taskId = parseFlag(argv, "--task-id");

  // Lazily import node:sqlite-backed modules to keep init/doctor/gate compatible with Node 20.
  const [{ SqliteStateStore }, { MergeQueueProcessor }, { GithubPrHitlProvider }] = await Promise.all([
    import("./store/sqlite-store.js"),
    import("./release/merge-queue.js"),
    import("./hitl/github-pr-provider.js"),
  ]);

  const bundle = loadEffectiveConfigBundle({ repoDir: trustedRepoDir, trustedRef });
  const store = new SqliteStateStore(dbPath);
  try {
    const processor = new MergeQueueProcessor({
      githubCtx: (taskRepo) => ({
        repo: repoOverride ?? taskRepo,
        token,
      }),
      policy: bundle.riskPolicy,
      store,
      notifier: new GithubPrHitlProvider(),
      mergeMethod: methodRaw,
    });
    const outcomes = taskId
      ? [await processor.processTask(taskId)]
      : await processor.drainQueue(repoOverride);
    console.log(JSON.stringify(outcomes, null, 2));
    if (outcomes.some((o) => o.status === "ESCALATED")) {
      process.exit(1);
    }
  } finally {
    store.close();
  }
}

export async function runCli(argv: string[]): Promise<void> {
  const minCheck = checkMinimumNodeVersion();
  if (!minCheck.ok) {
    console.error(`[reddragon] ${minCheck.message}`);
    process.exit(2);
  }
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    printHelp();
    return;
  }
  if (cmd === "init") {
    cmdInit(rest);
    return;
  }
  if (cmd === "doctor") {
    await cmdDoctor(rest);
    return;
  }
  if (cmd === "gate") {
    await cmdGate(rest);
    return;
  }
  if (cmd === "confirm-l2") {
    await cmdConfirmL2(rest);
    return;
  }
  if (cmd === "eval") {
    await cmdEval(rest);
    return;
  }
  if (cmd === "metrics") {
    await cmdMetrics(rest);
    return;
  }
  if (cmd === "dispatch") {
    await cmdDispatch(rest);
    return;
  }
  if (cmd === "merge-queue") {
    await cmdMergeQueue(rest);
    return;
  }
  console.error(
    msg(
      `Unknown command: ${cmd}. Run \`reddragon --help\` to list available commands.`,
      `未知命令: ${cmd}。请运行 reddragon --help 查看可用命令。`
    )
  );
  process.exit(2);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  runCli(process.argv.slice(2)).catch((err) => {
    const detail = err instanceof Error ? err.message : String(err);
    writeGithubStepSummary(
      msg(
        `### RedDragon Execution Error: [INFRA_ERROR]\n\n- ${detail}`,
        `### RedDragon 执行异常：[INFRA_ERROR]\n\n- ${detail}`
      )
    );
    console.error(msg("[reddragon] Execution failed:", "[reddragon] 执行失败:"), detail);
    process.exit(GATE_EXIT_CODES.INFRA_ERROR);
  });
}
