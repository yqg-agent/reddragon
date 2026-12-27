import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { afterEach, beforeEach, describe, it } from "node:test";
import { existsSync } from "node:fs";
import { prepareIsolatedSandboxClone, runDispatch } from "../src/entries/dispatch.js";
import { SqliteStateStore } from "../src/store/sqlite-store.js";
import type { EscalationCardPayload, TaskInput } from "../src/types.js";

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, { cwd, encoding: "utf-8" }).trim();
}

function commitFile(repoDir: string, relPath: string, content: string, msg: string): string {
  const full = join(repoDir, relPath);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, content, "utf-8");
  git(repoDir, ["add", relPath]);
  git(repoDir, ["commit", "-m", msg]);
  return git(repoDir, ["rev-parse", "HEAD"]);
}

describe("dispatch 端到端闭环联调测试", () => {
  let repoDir: string;
  let stateDir: string;
  let baseSha: string;

  beforeEach(() => {
    repoDir = mkdtempSync(join(tmpdir(), "rd-dispatch-repo-"));
    stateDir = mkdtempSync(join(tmpdir(), "rd-dispatch-state-"));
    git(repoDir, ["init", "-b", "main"]);
    git(repoDir, ["config", "user.email", "t@reddragon.invalid"]);
    git(repoDir, ["config", "user.name", "Test"]);

    const root = join(process.cwd(), "..");
    commitFile(
      repoDir,
      "policies/risk-policy.yaml",
      readFileSync(join(root, "policies/risk-policy.yaml"), "utf-8"),
      "add risk policy"
    );
    commitFile(
      repoDir,
      "policies/security-policy.yaml",
      readFileSync(join(root, "policies/security-policy.yaml"), "utf-8"),
      "add sec policy"
    );
    commitFile(
      repoDir,
      "policies/reliability-checklist.yaml",
      readFileSync(join(root, "policies/reliability-checklist.yaml"), "utf-8"),
      "add checklist"
    );
    baseSha = commitFile(repoDir, "REVIEW.md", "# review\n", "add review");
  });

  afterEach(() => {
    rmSync(repoDir, { recursive: true, force: true });
    rmSync(stateDir, { recursive: true, force: true });
  });

  it("完整串联策略加载、SQLite 持久化、合规异构双轨评审与飞书审批挂起", async () => {
    commitFile(repoDir, "src/app.ts", "export const x = 1;\n", "feature");
    const cards: EscalationCardPayload[] = [];
    const task: TaskInput = {
      schema_version: "2.0",
      task_id: "RD-E2E-01",
      run_attempt: 1,
      mode: "IMPLEMENT",
      initiator: {
        user_id: "alice",
        trusted_author: true,
        source: "cli",
        source_ref: "test",
      },
      repo: {
        name: "yqg-agent/reddragon",
        base_branch: "main",
        base_sha: baseSha,
        work_branch: "agent/rd-e2e-01",
      },
      estimated_risk_level: "L1",
      objective: "端到端联调",
      acceptance_criteria: [],
      feedback_context: {
        stage: null,
        previous_diff_base_sha: null,
        items: [],
        log_excerpt_path: null,
      },
      constraints: {
        allowed_paths: ["src"],
        forbidden_paths: [],
        verify_command: "/workspace/policy/skills/verify/run.sh",
      },
      budgets: { max_wall_time_sec: 300, max_turns: 10, max_cost_usd: 5.0 },
    };

    const outcome = await runDispatch({
      repoDir,
      trustedRef: "main",
      dbPath: join(stateDir, "state.db"),
      archiveRootDir: join(stateDir, "artifacts"),
      adapterName: "claude-code",
      task,
      dryRun: true,
      notifier: {
        sendEscalationCard: async (p) => {
          cards.push(p);
        },
      },
      llmClient: {
        completeJson: async <T>() => ({ findings: [] }) as T,
      },
      models: {
        defaultCodingModelId: "glm-5.3-flash",
        bugScannerModelId: "glm-5.3-flash",
        voterModelId: "glm-5.3-flash",
        securityReviewerModelId: "qwen4-free",
      },
    });

    assert.equal(outcome.finalState, "HUMAN_GATE");
    assert.equal(outcome.riskLevel, "L1");
    assert.equal(cards.length, 1);
    assert.equal(cards[0]?.trigger, "APPROVAL_REQUIRED");

    const verifyStore = new SqliteStateStore(join(stateDir, "state.db"));
    try {
      const reviewEvt = verifyStore
        .listAuditEvents("RD-E2E-01")
        .find((e) => e.event_type === "DUAL_REVIEW_RESULT");
      assert.ok(reviewEvt);
      const payload = reviewEvt.payload as {
        passed: boolean;
        summary: string;
        modelsUsed: { securityReviewer?: string };
      };
      assert.equal(payload.passed, true);
      assert.equal(payload.summary, "0 Important / 0 Nit / 0 Pre-existing");
      assert.equal(payload.modelsUsed.securityReviewer, "qwen4-free");
    } finally {
      verifyStore.close();
    }
  });

  it("仓库处于熔断拦截状态时，dispatch 应直接拒绝并不启动沙箱", async () => {
    const dbPath = join(stateDir, "cb-state.db");
    const setupStore = new SqliteStateStore(dbPath);
    setupStore.upsertCircuitBreakerState({
      repo: "yqg-agent/reddragon",
      allow_new_auto_dispatch: false,
      l0_auto_merge_mode: "observe",
      actions: ["HALT_ALL_COMPLIANCE_P0"],
      reasons: ["模拟 P0 合规越界"],
    });
    setupStore.close();

    let runnerCalled = false;
    const cards: EscalationCardPayload[] = [];
    const outcome = await runDispatch({
      repoDir,
      trustedRef: "main",
      dbPath,
      archiveRootDir: join(stateDir, "artifacts"),
      adapterName: "claude-code",
      task: {
        schema_version: "2.0",
        task_id: "RD-CB-BLOCK",
        run_attempt: 1,
        mode: "IMPLEMENT",
        initiator: {
          user_id: "alice",
          trusted_author: true,
          source: "cli",
          source_ref: "test",
        },
        repo: {
          name: "yqg-agent/reddragon",
          base_branch: "main",
          base_sha: baseSha,
          work_branch: "agent/cb",
        },
        estimated_risk_level: "L0",
        objective: "blocked task",
        acceptance_criteria: [],
        feedback_context: {
          stage: null,
          previous_diff_base_sha: null,
          items: [],
          log_excerpt_path: null,
        },
        constraints: { allowed_paths: ["doc"], forbidden_paths: [], verify_command: "" },
        budgets: { max_wall_time_sec: 300, max_turns: 10, max_cost_usd: 2 },
      },
      runner: {
        run: async () => {
          runnerCalled = true;
          return { exitCode: 0, untrustedResult: null, stderr: "" };
        },
      },
      notifier: {
        sendEscalationCard: async (p) => {
          cards.push(p);
        },
      },
      models: {
        defaultCodingModelId: "glm-5.3-flash",
        bugScannerModelId: "glm-5.3-flash",
        voterModelId: "glm-5.3-flash",
        securityReviewerModelId: "qwen4-free",
      },
    });

    assert.equal(runnerCalled, false);
    assert.equal(outcome.finalState, "REJECTED");
    assert.equal(outcome.escalationTrigger, "CIRCUIT_BREAKER_TRIPPED");
    assert.equal(cards[0]?.trigger, "CIRCUIT_BREAKER_TRIPPED");
  });

  it("prepareIsolatedSandboxClone 创建独立 .git 目录并移除 origin 远端", () => {
    const cloneDir = join(stateDir, "isolated-clone");
    const clonedSha = prepareIsolatedSandboxClone({
      sourceRepoDir: repoDir,
      cloneDir,
      baseBranch: "main",
      workBranch: "agent/iso-1",
    });
    assert.equal(clonedSha, baseSha);
    // 独立克隆中的 .git 应是目录而非指向宿主机路径的文件
    assert.equal(existsSync(join(cloneDir, ".git", "HEAD")), true);
    const remotes = git(cloneDir, ["remote"]);
    assert.equal(remotes, "");
    assert.equal(git(cloneDir, ["rev-parse", "--abbrev-ref", "HEAD"]), "agent/iso-1");
  });
});
