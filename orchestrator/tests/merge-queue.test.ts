import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { mergeGithubPullRequest } from "../src/hitl/github-pr-provider.js";
import { MergeQueueProcessor } from "../src/release/merge-queue.js";
import { RedDragonOrchestrator } from "../src/state-machine.js";
import { SqliteStateStore } from "../src/store/sqlite-store.js";
import type {
  AgentSandboxRunner,
  EscalationCardPayload,
  HumanNotifier,
  RiskPolicyConfig,
  TaskInput,
  TaskRecord,
} from "../src/types.js";

const HEAD_SHA = "a".repeat(40);
const OTHER_SHA = "b".repeat(40);
const MERGE_SHA = "c".repeat(40);

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function makePolicy(l0AutoMerge: "off" | "observe" | "enforce" = "enforce"): RiskPolicyConfig {
  return {
    schema_version: "2.1",
    trusted_policy_origin: {
      branch: "origin/main",
      protected_files: ["policies/**", ".github/workflows/**"],
    },
    trusted_authors: { teams: [], users: ["alice"], allow_bots: [] },
    defaults: {
      infra_retry_limit: 2,
      infra_backoff_seconds: [1, 2],
      local_verify_max_rounds: 3,
      review_remediate_max_rounds: 2,
      max_wall_time_sec: 1800,
      invalidate_approvals_on_new_commit: true,
    },
    gate_modes: {
      anti_tamper: "enforce",
      reliability_checklist: "observe",
      ai_bug_review: "enforce",
      ai_security_review: "enforce",
      l0_auto_merge: l0AutoMerge,
    },
    levels: {
      L0: {
        max_changed_files: 10,
        max_changed_lines: 300,
        max_cost_usd: 2,
        required_human_approvals: 0,
        approver_roles: [],
        require_trusted_author: true,
        auto_merge: true,
        require_e2e_verify: false,
        require_heterogeneous_security_review: false,
        release_strategy: "staging_auto_prod_manual",
      },
      L1: {
        max_changed_files: 40,
        max_changed_lines: 1200,
        max_cost_usd: 5,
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
        max_cost_usd: 10,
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
      L2: ["policies/**", "**/auth/**"],
      L1: ["src/**", "orchestrator/**"],
      L0: ["doc/**", "**/*.md"],
    },
    anti_tamper: {
      block_test_skip_patterns: ["\\.skip\\("],
      warn_suppression_patterns: [],
      assertion_patterns: ["assert"],
      test_file_patterns: ["tests/**"],
      block_assertion_net_decrease: true,
      block_test_file_deletion: true,
      block_skipped_count_increase: true,
      block_executed_count_decrease: true,
      max_coverage_drop_percent: 1.0,
      block_agent_dismiss_alerts: true,
    },
  };
}

function seedTask(
  store: SqliteStateStore,
  overrides: Partial<Omit<TaskRecord, "updated_at">> = {}
): TaskRecord {
  const task = store.upsertTask({
    task_id: "RD-MQ-1",
    repo: "org/repo",
    pr_number: 42,
    state: "MERGE_QUEUE",
    risk_level: "L0",
    trusted_author: true,
    base_sha: "0".repeat(40),
    head_sha: HEAD_SHA,
    infra_retries: 0,
    local_fix_rounds: 0,
    review_fix_rounds: 0,
    actual_cost_usd: 0.2,
    locked_paths: ["doc"],
    ...overrides,
  });
  store.acquirePathLocks(task.repo, task.task_id, task.locked_paths);
  return task;
}

describe("mergeGithubPullRequest & MergeQueueProcessor", () => {
  let tempDir: string;
  let store: SqliteStateStore;
  let cards: EscalationCardPayload[];
  let notifier: HumanNotifier;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "rd-mq-"));
    store = new SqliteStateStore(join(tempDir, "state.db"));
    cards = [];
    notifier = {
      sendEscalationCard: async (p) => {
        cards.push(p);
      },
    };
  });

  afterEach(() => {
    store.close();
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("rejects non-40-hex expectedHeadSha without calling network", async () => {
    let called = false;
    const res = await mergeGithubPullRequest({
      ctx: {
        repo: "org/repo",
        token: "tok",
        fetchFn: async () => {
          called = true;
          return jsonResp({});
        },
      },
      prNumber: 1,
      expectedHeadSha: "short-sha",
    });
    assert.equal(called, false);
    assert.equal(res.status, "blocked");
  });

  it("merges authorized L0 PR with pinned SHA, releases locks, advances to STAGING_DEPLOY, and calls onMerged", async () => {
    seedTask(store);
    let mergeBody: Record<string, unknown> | null = null;
    let mergedHookSha: string | null = null;

    const fetchFn: typeof fetch = async (url, init) => {
      const u = String(url);
      if (init?.method === "PUT" && u.endsWith("/pulls/42/merge")) {
        mergeBody = JSON.parse(String(init.body)) as Record<string, unknown>;
        return jsonResp({ merged: true, sha: MERGE_SHA, message: "merged" });
      }
      if (u.endsWith("/pulls/42")) {
        return jsonResp({
          number: 42,
          state: "open",
          merged: false,
          draft: false,
          mergeable: true,
          head: { sha: HEAD_SHA },
        });
      }
      return jsonResp({ message: "unexpected" }, 500);
    };

    const proc = new MergeQueueProcessor({
      githubCtx: { repo: "org/repo", token: "tok", fetchFn },
      policy: makePolicy("enforce"),
      store,
      notifier,
      mergeMethod: "squash",
      onMerged: async ({ mergeCommitSha }) => {
        mergedHookSha = mergeCommitSha;
      },
    });

    const outcome = await proc.processTask("RD-MQ-1");
    assert.equal(outcome.status, "MERGED");
    assert.equal(outcome.finalState, "STAGING_DEPLOY");
    assert.equal(outcome.mode, "auto_l0");
    assert.equal(outcome.mergeCommitSha, MERGE_SHA);
    assert.equal(mergedHookSha, MERGE_SHA);
    assert.equal(mergeBody?.["sha"], HEAD_SHA);
    assert.equal(mergeBody?.["merge_method"], "squash");
    assert.equal(store.getTask("RD-MQ-1")?.state, "STAGING_DEPLOY");

    // Locks must be released after merging.
    store.upsertTask({ ...store.getTask("RD-MQ-1")!, task_id: "RD-OTHER", state: "INTAKE" });
    const lockRes = store.acquirePathLocks("org/repo", "RD-OTHER", ["doc"]);
    assert.equal(lockRes.acquired, true);
  });

  it("blocks L0 auto-merge when l0_auto_merge is off or circuit breaker downgraded it", async () => {
    seedTask(store, { task_id: "RD-OFF" });
    let fetchCalled = false;
    const fetchFn: typeof fetch = async () => {
      fetchCalled = true;
      return jsonResp({});
    };

    const offProc = new MergeQueueProcessor({
      githubCtx: { repo: "org/repo", token: "tok", fetchFn },
      policy: makePolicy("off"),
      store,
      notifier,
    });
    const offRes = await offProc.processTask("RD-OFF");
    assert.equal(offRes.status, "ESCALATED");
    assert.equal(cards[0]?.trigger, "APPROVAL_REQUIRED");
    assert.equal(fetchCalled, false);

    // Circuit breaker downgrades enforce -> observe.
    seedTask(store, { task_id: "RD-CB" });
    store.upsertCircuitBreakerState({
      repo: "org/repo",
      allow_new_auto_dispatch: true,
      l0_auto_merge_mode: "observe",
      actions: ["DOWNGRADE_L0_TO_OBSERVE"],
      reasons: ["14d rollback > 2%"],
    });
    const cbProc = new MergeQueueProcessor({
      githubCtx: { repo: "org/repo", token: "tok", fetchFn },
      policy: makePolicy("enforce"),
      store,
      notifier,
    });
    const cbRes = await cbProc.processTask("RD-CB");
    assert.equal(cbRes.status, "ESCALATED");
    assert.equal(cards[1]?.trigger, "CIRCUIT_BREAKER_TRIPPED");
    assert.equal(fetchCalled, false);
  });

  it("verifies distinct human approvals and required roles for L2 tasks", async () => {
    seedTask(store, { task_id: "RD-L2", risk_level: "L2", locked_paths: ["policies"] });
    store.recordApproval({
      task_id: "RD-L2",
      head_sha: HEAD_SHA,
      stage: "MERGE",
      approver_id: "alice",
      feishu_open_id: "ou_1",
      role: "module_owner",
      decision: "APPROVE",
      comment: "ok",
    });

    const fetchFn: typeof fetch = async (_url, init) => {
      if (init?.method === "PUT") return jsonResp({ merged: true, sha: MERGE_SHA });
      return jsonResp({
        number: 42,
        state: "open",
        merged: false,
        draft: false,
        mergeable: true,
        head: { sha: HEAD_SHA },
      });
    };

    const proc = new MergeQueueProcessor({
      githubCtx: { repo: "org/repo", token: "tok", fetchFn },
      policy: makePolicy("enforce"),
      store,
      notifier,
    });

    // Only 1 approval for L2 -> escalate.
    const res1 = await proc.processTask("RD-L2");
    assert.equal(res1.status, "ESCALATED");

    // Re-queue with 2nd approval covering missing role -> merge succeeds.
    store.upsertTask({ ...store.getTask("RD-L2")!, state: "MERGE_QUEUE" });
    store.recordApproval({
      task_id: "RD-L2",
      head_sha: HEAD_SHA,
      stage: "MERGE",
      approver_id: "bob",
      feishu_open_id: "ou_2",
      role: "security_or_arch_lead",
      decision: "APPROVE",
      comment: "approved",
    });
    const res2 = await proc.processTask("RD-L2");
    assert.equal(res2.status, "MERGED");
    assert.equal(res2.mode, "human_approved");
  });

  it("enforces required approver role even when required_human_approvals is 1 (L1)", async () => {
    seedTask(store, { task_id: "RD-L1-ROLE", risk_level: "L1", locked_paths: ["src"] });
    store.recordApproval({
      task_id: "RD-L1-ROLE",
      head_sha: HEAD_SHA,
      stage: "MERGE",
      approver_id: "viewer-user",
      feishu_open_id: "ou_v",
      role: "viewer",
      decision: "APPROVE",
      comment: "lgtm",
    });

    let fetchCalled = false;
    const fetchFn: typeof fetch = async (_url, init) => {
      fetchCalled = true;
      if (init?.method === "PUT") return jsonResp({ merged: true, sha: MERGE_SHA });
      return jsonResp({
        number: 42,
        state: "open",
        merged: false,
        draft: false,
        mergeable: true,
        head: { sha: HEAD_SHA },
      });
    };

    const proc = new MergeQueueProcessor({
      githubCtx: { repo: "org/repo", token: "tok", fetchFn },
      policy: makePolicy("enforce"),
      store,
      notifier,
    });

    const denied = await proc.processTask("RD-L1-ROLE");
    assert.equal(denied.status, "ESCALATED");
    assert.equal(fetchCalled, false);

    // Re-queue with valid module_owner approval -> succeeds.
    store.upsertTask({ ...store.getTask("RD-L1-ROLE")!, state: "MERGE_QUEUE" });
    store.recordApproval({
      task_id: "RD-L1-ROLE",
      head_sha: HEAD_SHA,
      stage: "MERGE",
      approver_id: "owner-user",
      feishu_open_id: "ou_o",
      role: "module_owner",
      decision: "APPROVE",
      comment: "approved",
    });
    const allowed = await proc.processTask("RD-L1-ROLE");
    assert.equal(allowed.status, "MERGED");
    assert.equal(allowed.mode, "human_approved");
  });

  it("rejects invalid GitHub repo identifiers (e.g. local path) without calling network and releases locks", async () => {
    seedTask(store, {
      task_id: "RD-BAD-REPO",
      repo: "/Users/dev/local-repo",
      locked_paths: ["doc/bad"],
    });
    let fetchCalled = false;
    const proc = new MergeQueueProcessor({
      githubCtx: (repo) => ({
        repo,
        token: "tok",
        fetchFn: async () => {
          fetchCalled = true;
          return jsonResp({});
        },
      }),
      policy: makePolicy("enforce"),
      store,
      notifier,
    });

    const res = await proc.processTask("RD-BAD-REPO");
    assert.equal(res.status, "ESCALATED");
    assert.equal(fetchCalled, false);
    assert.equal(cards.at(-1)?.trigger, "INFRA_FAILURE");
    assert.match(res.reason, /owner\/repo/);
    store.upsertTask({ ...store.getTask("RD-BAD-REPO")!, task_id: "RD-FREE-BAD", state: "INTAKE" });
    assert.equal(
      store.acquirePathLocks("/Users/dev/local-repo", "RD-FREE-BAD", ["doc/bad"]).acquired,
      true
    );
  });

  it("refuses merging tasks outside MERGE_QUEUE (e.g. ESCALATED)", async () => {
    seedTask(store, { task_id: "RD-ESC", state: "ESCALATED" });
    const proc = new MergeQueueProcessor({
      githubCtx: { repo: "org/repo", token: "tok", fetchFn: async () => jsonResp({}) },
      policy: makePolicy("enforce"),
      store,
      notifier,
    });
    const res = await proc.processTask("RD-ESC");
    assert.equal(res.status, "SKIPPED");
    assert.equal(res.finalState, "ESCALATED");
  });

  it("handles already-merged and externally-closed PRs idempotently and releases locks", async () => {
    seedTask(store, { task_id: "RD-ALREADY", locked_paths: ["doc/a"] });
    seedTask(store, { task_id: "RD-CLOSED", pr_number: 43, locked_paths: ["doc/b"] });

    const fetchFn: typeof fetch = async (url) => {
      if (String(url).endsWith("/pulls/42")) {
        return jsonResp({ number: 42, state: "closed", merged: true, draft: false, merge_commit_sha: MERGE_SHA, head: { sha: HEAD_SHA } });
      }
      return jsonResp({ number: 43, state: "closed", merged: false, draft: false, head: { sha: HEAD_SHA } });
    };

    const proc = new MergeQueueProcessor({
      githubCtx: { repo: "org/repo", token: "tok", fetchFn },
      policy: makePolicy("enforce"),
      store,
      notifier,
    });

    const outcomes = await proc.drainQueue("org/repo");
    const byId = new Map(outcomes.map((o) => [o.taskId, o]));
    assert.equal(byId.get("RD-ALREADY")?.status, "ALREADY_MERGED");
    assert.equal(byId.get("RD-ALREADY")?.finalState, "STAGING_DEPLOY");
    assert.equal(byId.get("RD-CLOSED")?.status, "CLOSED");
    assert.equal(byId.get("RD-CLOSED")?.finalState, "CLOSED");
    store.upsertTask({ ...store.getTask("RD-ALREADY")!, task_id: "RD-FREE", state: "INTAKE" });
    assert.equal(store.acquirePathLocks("org/repo", "RD-FREE", ["doc/a", "doc/b"]).acquired, true);
  });

  it("sends draft PRs back to HUMAN_GATE without burning review_fix_rounds", async () => {
    seedTask(store, { task_id: "RD-DRAFT" });
    const fetchFn: typeof fetch = async () =>
      jsonResp({ number: 42, state: "open", merged: false, draft: true, mergeable: true, head: { sha: HEAD_SHA } });

    const proc = new MergeQueueProcessor({
      githubCtx: { repo: "org/repo", token: "tok", fetchFn },
      policy: makePolicy("enforce"),
      store,
      notifier,
    });
    const res = await proc.processTask("RD-DRAFT");
    assert.equal(res.status, "AWAITING_HUMAN");
    assert.equal(res.finalState, "HUMAN_GATE");
    assert.equal(store.getTask("RD-DRAFT")?.review_fix_rounds, 0);
  });

  it("returns conflicts and SHA mismatches to REVIEW_FIX and escalates once review_remediate_max_rounds is exhausted", async () => {
    seedTask(store, { task_id: "RD-DRIFT", review_fix_rounds: 1 });
    const driftFetch: typeof fetch = async () =>
      jsonResp({ number: 42, state: "open", merged: false, draft: false, mergeable: true, head: { sha: OTHER_SHA } });

    const proc = new MergeQueueProcessor({
      githubCtx: { repo: "org/repo", token: "tok", fetchFn: driftFetch },
      policy: makePolicy("enforce"),
      store,
      notifier,
    });

    const r1 = await proc.processTask("RD-DRIFT");
    assert.equal(r1.status, "REWORK_REQUIRED");
    assert.equal(r1.finalState, "REVIEW_FIX");
    assert.equal(store.getTask("RD-DRIFT")?.review_fix_rounds, 2);

    // Re-queue with rounds exhausted (2 >= max 2) and simulate conflict from PUT /merge.
    store.upsertTask({ ...store.getTask("RD-DRIFT")!, state: "MERGE_QUEUE" });
    const conflictProc = new MergeQueueProcessor({
      githubCtx: {
        repo: "org/repo",
        token: "tok",
        fetchFn: async (_u, init) => {
          if (init?.method === "PUT") return jsonResp({ message: "Merge conflict" }, 405);
          return jsonResp({ number: 42, state: "open", merged: false, draft: false, mergeable: true, head: { sha: HEAD_SHA } });
        },
      },
      policy: makePolicy("enforce"),
      store,
      notifier,
    });
    const r2 = await conflictProc.processTask("RD-DRIFT");
    assert.equal(r2.status, "ESCALATED");
    assert.equal(cards.at(-1)?.trigger, "AUTO_REMEDIATE_EXHAUSTED");
    store.upsertTask({ ...store.getTask("RD-DRIFT")!, task_id: "RD-FREE", state: "INTAKE" });
    assert.equal(store.acquirePathLocks("org/repo", "RD-FREE", ["doc"]).acquired, true);
  });

  it("retries transient 5xx errors up to infra_retry_limit and escalates permanent 403 errors immediately", async () => {
    seedTask(store, { task_id: "RD-5XX", infra_retries: 0 });
    const err503Fetch: typeof fetch = async (_u, init) => {
      if (init?.method === "PUT") return jsonResp({ message: "Service unavailable" }, 503);
      return jsonResp({ number: 42, state: "open", merged: false, draft: false, mergeable: true, head: { sha: HEAD_SHA } });
    };
    const proc5xx = new MergeQueueProcessor({
      githubCtx: { repo: "org/repo", token: "tok", fetchFn: err503Fetch },
      policy: makePolicy("enforce"),
      store,
      notifier,
    });

    assert.equal((await proc5xx.processTask("RD-5XX")).status, "RETRYABLE_ERROR");
    assert.equal((await proc5xx.processTask("RD-5XX")).status, "RETRYABLE_ERROR");
    const escalated = await proc5xx.processTask("RD-5XX");
    assert.equal(escalated.status, "ESCALATED");
    assert.equal(cards.at(-1)?.trigger, "INFRA_FAILURE");

    // Permanent 403 escalates immediately without burning infra retries.
    seedTask(store, { task_id: "RD-403", locked_paths: ["doc/perm"] });
    const proc403 = new MergeQueueProcessor({
      githubCtx: {
        repo: "org/repo",
        token: "tok",
        fetchFn: async (_u, init) => {
          if (init?.method === "PUT") return jsonResp({ message: "Resource not accessible by token sk-secretvalue123456" }, 403);
          return jsonResp({ number: 42, state: "open", merged: false, draft: false, mergeable: true, head: { sha: HEAD_SHA } });
        },
      },
      policy: makePolicy("enforce"),
      store,
      notifier,
    });
    const res403 = await proc403.processTask("RD-403");
    assert.equal(res403.status, "ESCALATED");
    assert.ok(!res403.reason.includes("sk-secretvalue123456"));
    assert.equal(store.getTask("RD-403")?.infra_retries, 0);
  });

  it("chains RedDragonOrchestrator L0 MERGE_QUEUE entry into MergeQueueProcessor via onMergeQueueEntered", async () => {
    const repoDir = mkdtempSync(join(tmpdir(), "rd-mq-git-"));
    try {
      const git = (...args: string[]) =>
        execFileSync("git", args, { cwd: repoDir, encoding: "utf-8" }).trim();
      git("init", "-b", "main");
      git("config", "user.email", "test@example.com");
      git("config", "user.name", "Test");
      mkdirSync(join(repoDir, "doc"), { recursive: true });
      writeFileSync(join(repoDir, "doc", "README.md"), "# Init\n", "utf-8");
      git("add", ".");
      git("commit", "-m", "init");
      const baseSha = git("rev-parse", "HEAD");

      const runner: AgentSandboxRunner = {
        run: async () => {
          writeFileSync(join(repoDir, "doc", "notes.md"), "# Added\n", "utf-8");
          git("add", ".");
          git("commit", "-m", "add notes");
          return { exitCode: 0, untrustedResult: null, stderr: "" };
        },
      };

      const policy = makePolicy("enforce");
      const proc = new MergeQueueProcessor({
        githubCtx: {
          repo: "org/repo",
          token: "tok",
          fetchFn: async (_u, init) => {
            const currentSha = git("rev-parse", "HEAD");
            if (init?.method === "PUT") {
              return jsonResp({ merged: true, sha: MERGE_SHA });
            }
            return jsonResp({
              number: 77,
              state: "open",
              merged: false,
              draft: false,
              mergeable: true,
              head: { sha: currentSha },
            });
          },
        },
        policy,
        store,
        notifier,
      });

      const orchestrator = new RedDragonOrchestrator({
        repoDir,
        adapterName: "test",
        prNumber: 77,
        policy,
        store,
        runner,
        notifier,
        onMergeQueueEntered: async (taskId) => {
          await proc.processTask(taskId);
        },
      });

      const task: TaskInput = {
        schema_version: "2.0",
        task_id: "RD-E2E-L0",
        run_attempt: 1,
        mode: "IMPLEMENT",
        initiator: { user_id: "alice", trusted_author: true, source: "cli", source_ref: "test" },
        repo: { name: "org/repo", base_branch: "main", base_sha: baseSha, work_branch: "agent/l0" },
        estimated_risk_level: "L0",
        objective: "Add doc notes",
        acceptance_criteria: [],
        feedback_context: { stage: null, previous_diff_base_sha: null, items: [], log_excerpt_path: null },
        constraints: { allowed_paths: ["doc"], forbidden_paths: [], verify_command: "true" },
        budgets: { max_wall_time_sec: 600, max_turns: 10, max_cost_usd: 2 },
      };

      const outcome = await orchestrator.execute(task);
      assert.equal(outcome.finalState, "STAGING_DEPLOY");
      assert.equal(store.getTask("RD-E2E-L0")?.pr_number, 77);
      store.upsertTask({ ...store.getTask("RD-E2E-L0")!, task_id: "RD-AFTER", state: "INTAKE" });
      assert.equal(store.acquirePathLocks("org/repo", "RD-AFTER", ["doc"]).acquired, true);
    } finally {
      rmSync(repoDir, { recursive: true, force: true });
    }
  });
});
