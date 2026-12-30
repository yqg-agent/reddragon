import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import YAML from "yaml";
import { msg } from "../i18n.js";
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
import type { GithubMergeMethod } from "../hitl/github-pr-provider.js";
import {
  MergeQueueProcessor,
  type MergeQueueProcessorOptions,
} from "../release/merge-queue.js";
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
  /** Associated GitHub PR number persisted on the task for downstream MergeQueueProcessor execution. */
  prNumber?: number | null;
  /** Optional GitHub merge configuration; when set, MERGE_QUEUE entries immediately trigger MergeQueueProcessor. */
  githubMerge?: {
    token: string;
    repo?: string;
    mergeMethod?: GithubMergeMethod;
    fetchFn?: typeof fetch;
    onMerged?: MergeQueueProcessorOptions["onMerged"];
  };
  /** Optional injection for local dry-runs or integration tests. */
  runner?: AgentSandboxRunner;
  notifier?: HumanNotifier;
  llmClient?: LlmReviewClient;
  /** Model configuration (must comply with the configured allowlist / residency policy). */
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
  /** Local dry-run only: skips external LLM, Feishu, and Docker calls. */
  dryRun?: boolean;
  /** Optional hook to fetch authoritative model and billing facts from the internal LLM gateway. */
  resolveAuthoritativeFacts?: DockerRunnerOptions["resolveAuthoritativeFacts"];
}

/**
 * Creates an isolated standalone Git clone for a task (no host repo reference, origin removed).
 * Prevents git worktree host-path breakage inside containers and fully isolates the host .git directory.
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
    // Ignore when source repository has no origin remote.
  }
  safeGit(params.cloneDir, ["checkout", "-B", params.workBranch]);
  return safeGit(params.cloneDir, ["rev-parse", "HEAD"]).trim();
}

/**
 * Creates an isolated Git worktree for a task so parallel runs never pollute the primary working tree.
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
 * End-to-end task dispatch entrypoint wiring all core modules together:
 * 1. Loads risk-policy.yaml and security-policy.yaml from the protected base branch;
 * 2. Initializes the persistent SQLite state machine (WAL mode);
 * 3. Connects Docker sandbox (or injected runner), compliant dual review, and human notifier;
 * 4. Returns execution outcome and always closes the DB connection.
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

    // P1-1: Check repo-level persisted circuit-breaker state before launching the sandbox (tighten-only).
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
        summary: msg(
          `Repository ${cfg.task.repo.name} is circuit-broken; rejected dispatch of task ${cfg.task.task_id}.`,
          `仓库 ${cfg.task.repo.name} 处于熔断拦截状态，已拒绝派发新任务 ${cfg.task.task_id}。`
        ),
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

    const mergeProcessor = cfg.githubMerge
      ? new MergeQueueProcessor({
          githubCtx: (taskRepo) => ({
            repo: cfg.githubMerge!.repo ?? taskRepo,
            token: cfg.githubMerge!.token,
            fetchFn: cfg.githubMerge!.fetchFn,
          }),
          policy: effectivePolicy,
          store,
          notifier,
          mergeMethod: cfg.githubMerge.mergeMethod,
          onMerged: cfg.githubMerge.onMerged,
        })
      : null;

    const orchestrator = new RedDragonOrchestrator({
      repoDir: cfg.repoDir,
      adapterName: cfg.adapterName,
      trustedRef: cfg.trustedRef,
      prNumber: cfg.prNumber ?? null,
      policy: effectivePolicy,
      store,
      runner,
      notifier,
      onMergeQueueEntered: mergeProcessor
        ? async (taskId) => {
            await mergeProcessor.processTask(taskId);
          }
        : undefined,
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
        stderr: "[dry-run] Skipped real Docker container execution",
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
    // Fall back to directory name when origin remote is absent.
  }
  return basename(resolve(sourceRepoDir));
}

// Direct CLI invocation entrypoint (uses pathToFileURL for paths with spaces).
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const sourceRepoDir = parseArg("--repo-dir") ?? process.cwd();
  const taskId = parseArg("--task-id") ?? `RD-LOCAL-${Date.now()}`;
  const objective = parseArg("--objective") ?? msg("Local dry-run verification task", "本地 dry-run 验证任务");
  const baseBranch = parseArg("--base-branch") ?? "main";
  const dryRun = process.argv.includes("--dry-run");
  const alreadyIsolated = process.argv.includes("--isolated");
  const workBranch = `agent/${taskId.toLowerCase()}`;

  // Default to an isolated clone so the CLI never mounts the primary repo's .git into a container.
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

  // Prefer protected-branch .reddragon/config.yaml and generic env vars; avoid personal/private-network hardcoding.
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
  // Allow injecting model routes via JSON env var (endpoints and key env var names only, never raw secrets).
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

  const prNumberRaw = parseArg("--pr-number");
  const prNumber = prNumberRaw ? Number(prNumberRaw) : undefined;
  const mergeToken = process.env.GH_TOKEN ?? process.env.GITHUB_TOKEN;
  const enableAutoMerge = process.argv.includes("--auto-merge");

  runDispatch({
    repoDir,
    trustedRef,
    dbPath: parseArg("--db-path") ?? join(sourceRepoDir, ".reddragon-local", "state.db"),
    archiveRootDir:
      parseArg("--archive-dir") ?? join(sourceRepoDir, ".reddragon-local", "artifacts"),
    adapterName: parseArg("--adapter") ?? "claude-code",
    dockerNetwork: parseArg("--network") ?? process.env.REDDRAGON_DOCKER_NETWORK ?? repoConfig?.sandbox?.network,
    prNumber: Number.isFinite(prNumber) ? prNumber : null,
    githubMerge:
      enableAutoMerge && mergeToken
        ? {
            token: mergeToken,
            repo: parseArg("--repo-name") ?? process.env.REDDRAGON_REPO_NAME ?? inferRepoName(sourceRepoDir),
          }
        : undefined,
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
      console.error("[dispatch] Execution failed:", err instanceof Error ? err.message : err);
      process.exit(1);
    });
}
