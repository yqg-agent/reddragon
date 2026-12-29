import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import YAML from "yaml";
import {
  collectChangedFiles,
  loadTrustedPolicy,
  loadTrustedSecurityPolicy,
  safeGit,
} from "../policy/trusted-policy.js";
import type { RedDragonConfig } from "../types.js";
import {
  DualReviewEngine,
  type LlmReviewClient,
  type ReviewFinding,
} from "../reviewers/dual-review.js";
import {
  CompliantGatewayReviewClient,
  type ModelEndpointRoute,
} from "../reviewers/gateway-client.js";
import {
  DockerSandboxRunner,
  type DockerRunnerOptions,
} from "../runner/docker-runner.js";
import { RedDragonOrchestrator, type RunOutcome } from "../state-machine.js";
import { SqliteStateStore } from "../store/sqlite-store.js";
import type { AgentSandboxRunner, HumanNotifier, TaskInput } from "../types.js";

export interface DispatchConfig {
  repoDir: string;
  trustedRef: string;
  dbPath: string;
  archiveRootDir: string;
  adapterName: string;
  task: TaskInput;
  /** 可选注入，用于本地 dry-run 或集成测试 */
  runner?: AgentSandboxRunner;
  notifier?: HumanNotifier;
  llmClient?: LlmReviewClient;
  /** 模型配置（必须全部位于私有化/境内合规白名单） */
  models: {
    defaultCodingModelId: string;
    bugScannerModelId: string;
    voterModelId: string;
    securityReviewerModelId: string;
  };
  gateway?: {
    baseUrl: string;
    apiKey?: string;
    routes?: Record<string, ModelEndpointRoute>;
    egressProxyUrl?: string;
    ephemeralTaskToken?: string;
  };
  dockerNetwork?: string;
  /** 仅本地干跑，不调用外部 LLM / 飞书 / Docker */
  dryRun?: boolean;
  /** 可选：向内部 LLM 网关查询真实模型与计费账本的钩子 */
  resolveAuthoritativeFacts?: DockerRunnerOptions["resolveAuthoritativeFacts"];
}

/**
 * 为指定任务创建隔离 Git 独立克隆（零主仓引用、移除 origin 远端）：
 * 避免 git worktree 的宿主机路径在容器内失效，同时彻底隔离主仓 .git 目录。
 */
export function prepareIsolatedSandboxClone(params: {
  sourceRepoDir: string;
  cloneDir: string;
  baseBranch: string;
  workBranch: string;
}): string {
  mkdirSync(dirname(params.cloneDir), { recursive: true });
  if (existsSync(params.cloneDir)) {
    rmSync(params.cloneDir, { recursive: true, force: true });
  }
  safeGit(params.sourceRepoDir, [
    "clone",
    "--no-hardlinks",
    "--branch",
    params.baseBranch,
    params.sourceRepoDir,
    params.cloneDir,
  ]);
  try {
    safeGit(params.cloneDir, ["remote", "remove", "origin"]);
  } catch {
    // 若源仓本就无 origin 则忽略
  }
  safeGit(params.cloneDir, ["checkout", "-B", params.workBranch]);
  return safeGit(params.cloneDir, ["rev-parse", "HEAD"]).trim();
}

/**
 * 为指定任务创建隔离 Git Worktree（确保并行任务不污染主工作区）。
 */
export function prepareTaskWorktree(params: {
  repoDir: string;
  worktreeDir: string;
  baseRef: string;
  workBranch: string;
}): string {
  mkdirSync(dirname(params.worktreeDir), { recursive: true });
  safeGit(params.repoDir, ["worktree", "add", "-B", params.workBranch, params.worktreeDir, params.baseRef]);
  return safeGit(params.worktreeDir, ["rev-parse", "HEAD"]).trim();
}

/**
 * 端到端任务派发总入口（将所有核心模块串成完整闭环）：
 * 1. 从受保护主干加载 risk-policy.yaml 与 security-policy.yaml；
 * 2. 初始化 SQLite 持久化状态机（WAL 模式）；
 * 3. 接线 Docker 沙箱（或注入 runner）、合规私有化 LLM 双轨评审与飞书通知；
 * 4. 返回完整执行结果（始终关闭数据库连接）。
 */
export async function runDispatch(cfg: DispatchConfig): Promise<RunOutcome> {
  const policy = loadTrustedPolicy(cfg.repoDir, cfg.trustedRef);
  const securityPolicy = loadTrustedSecurityPolicy(cfg.repoDir, cfg.trustedRef);

  mkdirSync(dirname(cfg.dbPath), { recursive: true });
  const store = new SqliteStateStore(cfg.dbPath);

  try {
    const notifier: HumanNotifier =
      cfg.notifier ?? {
        sendEscalationCard: async (payload) => {
          console.log(`[dispatch:notifier] ${payload.trigger} | ${payload.taskId} | ${payload.summary}`);
        },
      };

    // P1-1：启动沙箱前检查仓库级持久化熔断状态（只收紧、不放宽）
    const breakerState = store.getCircuitBreakerState(cfg.task.repo.name);
    if (breakerState && !breakerState.allow_new_auto_dispatch) {
      store.appendAuditEvent(cfg.task.task_id, "DISPATCH_BLOCKED_BY_CIRCUIT_BREAKER", {
        repo: cfg.task.repo.name,
        actions: breakerState.actions,
        reasons: breakerState.reasons,
      });
      await notifier.sendEscalationCard({
        taskId: cfg.task.task_id,
        riskLevel: cfg.task.estimated_risk_level,
        trigger: "CIRCUIT_BREAKER_TRIPPED",
        summary: `仓库 ${cfg.task.repo.name} 处于熔断拦截状态，已拒绝派发新任务 ${cfg.task.task_id}。`,
        details: breakerState.reasons,
      });
      return {
        finalState: "REJECTED",
        headSha: cfg.task.repo.base_sha,
        riskLevel: cfg.task.estimated_risk_level,
        infraRetriesUsed: 0,
        localFixRoundsUsed: 0,
        reviewFixRoundsUsed: 0,
        escalationTrigger: "CIRCUIT_BREAKER_TRIPPED",
        observedViolations: [],
      };
    }

    const modeRank: Record<"off" | "observe" | "enforce", number> = {
      off: 0,
      observe: 1,
      enforce: 2,
    };
    const effectivePolicy =
      breakerState &&
      modeRank[breakerState.l0_auto_merge_mode] < modeRank[policy.gate_modes.l0_auto_merge]
        ? {
            ...policy,
            gate_modes: {
              ...policy.gate_modes,
              l0_auto_merge: breakerState.l0_auto_merge_mode,
            },
          }
        : policy;

    const runner: AgentSandboxRunner = cfg.runner ?? buildDefaultRunner(cfg);

    const llmClient: LlmReviewClient | null =
      cfg.llmClient ??
      (cfg.dryRun || !cfg.gateway
        ? null
        : new CompliantGatewayReviewClient({
            baseUrl: cfg.gateway.baseUrl,
            apiKey: cfg.gateway.apiKey,
            routes: cfg.gateway.routes,
            securityPolicy,
          }));

    const reviewEngine = llmClient
      ? new DualReviewEngine({
          llm: llmClient,
          bugScannerModelId: cfg.models.bugScannerModelId,
          voterModelId: cfg.models.voterModelId,
          securityReviewerModelId: cfg.models.securityReviewerModelId,
        })
      : null;

    const orchestrator = new RedDragonOrchestrator({
      repoDir: cfg.repoDir,
      adapterName: cfg.adapterName,
      trustedRef: cfg.trustedRef,
      policy: effectivePolicy,
      store,
      runner,
      notifier,
      runDualReview: reviewEngine
        ? async ({
            baseSha,
            headSha,
            previousDiffBaseSha,
            previousBlockingFindings,
            riskLevel,
            codingModel,
          }) => {
            const changed = collectChangedFiles(cfg.repoDir, baseSha, headSha).map((e) => e.path);
            const codingModelId = codingModel ?? cfg.models.defaultCodingModelId;
            const codingEndpointUrl = llmClient?.resolveEndpointUrl?.(codingModelId);
            const report = await reviewEngine.run({
              repoDir: cfg.repoDir,
              trustedRef: cfg.trustedRef,
              baseSha,
              headSha,
              previousReviewedSha: previousDiffBaseSha,
              previousBlockingFindings: previousBlockingFindings as ReviewFinding[] | undefined,
              riskLevel,
              codingModelId,
              codingEndpointUrl,
              changedFiles: changed,
              policy,
              securityPolicy,
            });
            store.appendAuditEvent(cfg.task.task_id, "DUAL_REVIEW_RESULT", {
              headSha: report.headSha,
              diffRange: report.diffRange,
              incremental: report.incremental,
              passed: report.passed,
              summary: report.summary,
              matchedReliabilityRules: report.matchedReliabilityRules,
              modelsUsed: report.modelsUsed,
              blockingCount: report.blockingFindings.length,
              observedCount: report.observedFindings.length,
            });
            return {
              passed: report.passed,
              blockingMessages: report.blockingFindings.map(
                (f) => `[${f.track}][${f.severity}] ${f.file}:${f.line} ${f.title} — ${f.suggestion}`
              ),
              blockingFindings: report.blockingFindings,
            };
          }
        : undefined,
    });

    return await orchestrator.execute(cfg.task);
  } finally {
    store.close();
  }
}

function buildDefaultRunner(cfg: DispatchConfig): AgentSandboxRunner {
  if (cfg.dryRun) {
    return {
      run: async () => ({
        exitCode: 0,
        untrustedResult: null,
        stderr: "[dry-run] 跳过真实 Docker 容器执行",
      }),
    };
  }
  return new DockerSandboxRunner({
    network: cfg.dockerNetwork ?? "sandbox-isolated",
    repoWorktreeDir: cfg.repoDir,
    archiveRootDir: cfg.archiveRootDir,
    trustedRef: cfg.trustedRef,
    egressProxyUrl: cfg.gateway?.egressProxyUrl,
    llmGatewayUrl: cfg.gateway?.baseUrl,
    ephemeralTaskToken: cfg.gateway?.ephemeralTaskToken,
    resolveAuthoritativeFacts: cfg.resolveAuthoritativeFacts,
  });
}

function parseArg(name: string): string | undefined {
  const idx = process.argv.indexOf(name);
  if (idx === -1) return undefined;
  return process.argv[idx + 1];
}

function loadOptionalRepoConfig(repoDir: string, trustedRef: string): RedDragonConfig | null {
  try {
    const raw = safeGit(repoDir, ["show", `${trustedRef}:.reddragon/config.yaml`]);
    return YAML.parse(raw) as RedDragonConfig;
  } catch {
    const localFile = join(repoDir, ".reddragon", "config.yaml");
    if (existsSync(localFile)) {
      return YAML.parse(readFileSync(localFile, "utf-8")) as RedDragonConfig;
    }
    return null;
  }
}

function inferRepoName(sourceRepoDir: string): string {
  try {
    const url = safeGit(sourceRepoDir, ["remote", "get-url", "origin"]).trim();
    const match = url.match(/[:/]([^/]+\/[^/]+?)(?:\.git)?$/);
    if (match?.[1]) return match[1];
  } catch {
    // 无远端时回退至目录名，避免硬编码特定仓库
  }
  return basename(resolve(sourceRepoDir));
}

// 命令行直接执行入口（使用 pathToFileURL 兼容含空格路径）
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const sourceRepoDir = parseArg("--repo-dir") ?? process.cwd();
  const taskId = parseArg("--task-id") ?? `RD-LOCAL-${Date.now()}`;
  const objective = parseArg("--objective") ?? "本地 dry-run 验证任务";
  const baseBranch = parseArg("--base-branch") ?? "main";
  const dryRun = process.argv.includes("--dry-run");
  const alreadyIsolated = process.argv.includes("--isolated");
  const workBranch = `agent/${taskId.toLowerCase()}`;

  // 默认自动创建独立克隆隔离工作区，防止 CLI 直接将主仓库 .git 挂载进容器
  const repoDir =
    dryRun || alreadyIsolated
      ? sourceRepoDir
      : prepareIsolatedSandboxClone({
          sourceRepoDir,
          cloneDir: join(sourceRepoDir, ".reddragon-local", "sandboxes", taskId),
          baseBranch,
          workBranch,
        });
  const trustedRef = parseArg("--trusted-ref") ?? (dryRun || alreadyIsolated ? "origin/main" : baseBranch);
  const baseSha = safeGit(repoDir, ["rev-parse", "HEAD"]).trim();
  const repoConfig = loadOptionalRepoConfig(repoDir, trustedRef);

  const task: TaskInput = {
    schema_version: "2.0",
    task_id: taskId,
    run_attempt: 1,
    mode: "IMPLEMENT",
    initiator: {
      user_id: process.env.USER ?? "cli-user",
      trusted_author: true,
      source: "cli",
      source_ref: "dispatch-cli",
    },
    repo: {
      name: parseArg("--repo-name") ?? process.env.REDDRAGON_REPO_NAME ?? inferRepoName(sourceRepoDir),
      base_branch: baseBranch,
      base_sha: baseSha,
      work_branch: workBranch,
    },
    estimated_risk_level: "L1",
    objective,
    acceptance_criteria: [],
    feedback_context: {
      stage: null,
      previous_diff_base_sha: null,
      items: [],
      log_excerpt_path: null,
    },
    constraints: {
      allowed_paths: ["src", "doc"],
      forbidden_paths: [],
      verify_command: "/workspace/policy/skills/verify/run.sh",
    },
    budgets: { max_wall_time_sec: 1800, max_turns: 40, max_cost_usd: 5.0 },
  };

  // 优先读取受保护主干 .reddragon/config.yaml 与通用环境变量，消除源码中个人/私网硬编码
  const codingModel =
    process.env.REDDRAGON_CODING_MODEL ?? repoConfig?.models?.coding ?? "";
  const bugModel =
    process.env.REDDRAGON_BUG_MODEL ?? repoConfig?.models?.bug_scanner ?? codingModel;
  const voterModel =
    process.env.REDDRAGON_VOTER_MODEL ?? repoConfig?.models?.voter ?? codingModel;
  const securityModel =
    process.env.REDDRAGON_SECURITY_MODEL ?? repoConfig?.models?.security_reviewer ?? "";

  const configRoutes: Record<string, ModelEndpointRoute> = {};
  for (const [modelId, route] of Object.entries(repoConfig?.gateway?.routes ?? {})) {
    configRoutes[modelId] = {
      baseUrl: route.base_url,
      apiKeyEnv: route.api_key_env,
    };
  }
  // 支持通过通用环境变量注入模型路由 JSON（仅含端点地址与密钥环境变量名，不含明文密钥）
  if (process.env.REDDRAGON_MODEL_ROUTES_JSON) {
    const envRoutes = JSON.parse(process.env.REDDRAGON_MODEL_ROUTES_JSON) as Record<
      string,
      ModelEndpointRoute
    >;
    Object.assign(configRoutes, envRoutes);
  }
  const gatewayBaseUrl =
    process.env.LLM_GATEWAY_URL ?? repoConfig?.gateway?.default_base_url;
  const hasRealGateway =
    !dryRun && Boolean(gatewayBaseUrl || process.env.LLM_API_KEY || Object.keys(configRoutes).length > 0);

  runDispatch({
    repoDir,
    trustedRef,
    dbPath: parseArg("--db-path") ?? join(sourceRepoDir, ".reddragon-local", "state.db"),
    archiveRootDir:
      parseArg("--archive-dir") ?? join(sourceRepoDir, ".reddragon-local", "artifacts"),
    adapterName: parseArg("--adapter") ?? "claude-code",
    dockerNetwork: parseArg("--network") ?? process.env.REDDRAGON_DOCKER_NETWORK ?? repoConfig?.sandbox?.network,
    task,
    dryRun,
    gateway: hasRealGateway
      ? {
          baseUrl: gatewayBaseUrl ?? "",
          apiKey: process.env.LLM_API_KEY,
          ephemeralTaskToken: process.env.LLM_TASK_TOKEN,
          routes: Object.keys(configRoutes).length > 0 ? configRoutes : undefined,
        }
      : undefined,
    models: {
      defaultCodingModelId: codingModel,
      bugScannerModelId: bugModel,
      voterModelId: voterModel,
      securityReviewerModelId: securityModel,
    },
  })
    .then((outcome) => {
      console.log(JSON.stringify(outcome, null, 2));
    })
    .catch((err) => {
      console.error("[dispatch] 执行失败:", err instanceof Error ? err.message : err);
      process.exit(1);
    });
}
