import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { afterEach, beforeEach, describe, it } from "node:test";
import {
  createBoundedStderrCollector,
  DockerSandboxRunner,
  readRegularFileSafely,
} from "../src/runner/docker-runner.js";
import { redactSecrets } from "../src/runner/redact.js";
import { RedDragonOrchestrator } from "../src/state-machine.js";
import { SqliteStateStore } from "../src/store/sqlite-store.js";
import type {
  AgentSandboxRunner,
  EscalationCardPayload,
  HumanNotifier,
  RiskPolicyConfig,
  TaskInput,
} from "../src/types.js";

function makePolicy(l0AutoMerge: "off" | "observe" | "enforce" = "off"): RiskPolicyConfig {
  return {
    schema_version: "2.1",
    trusted_policy_origin: {
      branch: "origin/main",
      protected_files: ["CODEOWNERS", "policies/**", "skills/verify/**"],
    },
    trusted_authors: { teams: ["maintainers"], users: [], allow_bots: [] },
    defaults: {
      infra_retry_limit: 2,
      infra_backoff_seconds: [10, 30],
      local_verify_max_rounds: 3,
      review_remediate_max_rounds: 3,
      max_wall_time_sec: 600,
      invalidate_approvals_on_new_commit: true,
    },
    gate_modes: {
      anti_tamper: "enforce",
      reliability_checklist: "enforce",
      ai_bug_review: "enforce",
      ai_security_review: "enforce",
      l0_auto_merge: l0AutoMerge,
    },
    levels: {
      L0: {
        max_changed_files: 10,
        max_changed_lines: 300,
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
        max_changed_files: 40,
        max_changed_lines: 1200,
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
      L2: ["**/auth/**", "policies/**", "CODEOWNERS"],
      L1: ["src/**", "orchestrator/**", "tests/**"],
      L0: ["doc/**", "**/*.md"],
    },
    anti_tamper: {
      block_test_skip_patterns: ["\\.skip\\("],
      warn_suppression_patterns: ["@ts-ignore"],
      assertion_patterns: ["\\bexpect\\("],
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

function makeTask(baseSha: string, trustedAuthor = true): TaskInput {
  return {
    schema_version: "2.0",
    task_id: "RD-SM-01",
    run_attempt: 1,
    mode: "IMPLEMENT",
    initiator: {
      user_id: "alice",
      trusted_author: trustedAuthor,
      source: "github_issue",
      source_ref: "issue#1",
    },
    repo: {
      name: "yqg-agent/reddragon",
      base_branch: "main",
      base_sha: baseSha,
      work_branch: "agent/rd-sm-01",
    },
    estimated_risk_level: "L0",
    objective: "测试任务",
    acceptance_criteria: ["全部通过"],
    feedback_context: {
      stage: null,
      previous_diff_base_sha: null,
      items: [],
      log_excerpt_path: null,
    },
    constraints: {
      allowed_paths: ["src", "doc"],
      forbidden_paths: ["policies/**"],
      verify_command: "/workspace/policy/skills/verify/run.sh",
    },
    budgets: { max_wall_time_sec: 300, max_turns: 20, max_cost_usd: 2.0 },
  };
}

describe("redactSecrets 与 DockerSandboxRunner 参数安全测试", () => {
  it("遮蔽常见密钥、GitHub Token、Bearer 与飞书 Webhook", () => {
    const raw = [
      "OPENAI=sk-abcdefghijklmnopqrstuvwxyz1234",
      "GH=ghp_1234567890abcdefghijklmnop",
      "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
      "hook=https://open.feishu.cn/open-apis/bot/v2/hook/abc-123-def",
    ].join("\n");
    const safe = redactSecrets(raw);
    assert.ok(!safe.includes("sk-abcdef"));
    assert.ok(!safe.includes("ghp_123456"));
    assert.ok(!safe.includes("eyJhbGciOi"));
    assert.ok(!safe.includes("abc-123-def"));
  });

  it("Docker 启动参数必须包含 NO_PROXY、禁遥测、只读根文件系统与最小权限", () => {
    const runner = new DockerSandboxRunner({
      network: "sandbox-isolated",
      repoWorktreeDir: "/tmp/repo",
      archiveRootDir: "/tmp/archive",
      egressProxyUrl: "http://reddragon-egress-proxy:3128",
      llmGatewayUrl: "http://reddragon-llm-gateway:8080",
      hostUid: 1000,
      hostGid: 1000,
    });
    const args = runner.buildDockerArgs("rd-1", "claude-code", "rd-sandbox-node:latest", "/tmp/io", "/tmp/policy");
    assert.ok(args.includes("--cap-drop=ALL"));
    assert.ok(args.includes("--security-opt=no-new-privileges"));
    assert.ok(args.includes("--read-only"));
    assert.ok(args.some((a) => a.startsWith("NO_PROXY=") && a.includes("reddragon-llm-gateway")));
    assert.ok(args.includes("DO_NOT_TRACK=1"));
    assert.ok(args.includes("DISABLE_TELEMETRY=1"));
    assert.ok(args.includes("/tmp/policy:/workspace/policy:ro"));
    assert.ok(args.includes("/tmp:rw,noexec,nosuid,size=1g"));

    // 自定义内网网关域名应自动追加至 NO_PROXY；Go 栈 /tmp 移除 noexec
    const goRunner = new DockerSandboxRunner({
      network: "sandbox-isolated",
      repoWorktreeDir: "/tmp/repo",
      archiveRootDir: "/tmp/archive",
      llmGatewayUrl: "https://llm.corp.internal:8443",
    });
    const goArgs = goRunner.buildDockerArgs("rd-go", "claude-code", "rd-sandbox-go:latest", "/tmp/io", "/tmp/policy", "go");
    assert.ok(goArgs.some((a) => a.startsWith("NO_PROXY=") && a.includes("llm.corp.internal")));
    assert.ok(goArgs.includes("/tmp:rw,nosuid,size=1g"));
  });

  it("readRegularFileSafely 拒绝符号链接并截断超大文件（>256KB）", () => {
    const dir = mkdtempSync(join(tmpdir(), "rd-safe-read-"));
    try {
      const secretFile = join(dir, "secret.txt");
      const linkFile = join(dir, "verify.log");
      writeFileSync(secretFile, "TOP_SECRET_VALUE", "utf-8");
      symlinkSync(secretFile, linkFile);
      assert.equal(readRegularFileSafely(linkFile, 256 * 1024), null);

      const bigFile = join(dir, "big.log");
      writeFileSync(bigFile, "A".repeat(300 * 1024), "utf-8");
      const text = readRegularFileSafely(bigFile, 256 * 1024);
      assert.ok(text !== null);
      assert.ok(text.includes("已截断"));
      assert.ok(text.startsWith("A".repeat(1024)));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("createBoundedStderrCollector 在 1MB 持续流下硬限 256KB 并保留首尾窗口", () => {
    const collector = createBoundedStderrCollector();
    const headMarker = "HEAD_MARKER_";
    const tailMarker = "_TAIL_MARKER";
    collector.append(Buffer.from(headMarker, "utf-8"));
    const chunk = Buffer.alloc(32 * 1024, "x");
    for (let i = 0; i < 32; i += 1) {
      collector.append(chunk);
    }
    collector.append(Buffer.from(tailMarker, "utf-8"));

    assert.equal(collector.isTruncated(), true);
    assert.equal(collector.getBufferedBytes(), 256 * 1024);
    const output = collector.getText();
    assert.ok(output.startsWith(headMarker));
    assert.ok(output.includes("已截断"));
    assert.ok(output.endsWith(tailMarker));
  });
});

describe("RedDragonOrchestrator 持久化状态机与红队测试", () => {
  let repoDir: string;
  let dbDir: string;
  let store: SqliteStateStore;
  let baseSha: string;
  let cards: EscalationCardPayload[];
  let notifier: HumanNotifier;

  beforeEach(() => {
    repoDir = mkdtempSync(join(tmpdir(), "rd-sm-git-"));
    dbDir = mkdtempSync(join(tmpdir(), "rd-sm-db-"));
    store = new SqliteStateStore(join(dbDir, "state.db"));
    cards = [];
    notifier = {
      sendEscalationCard: async (payload) => {
        cards.push(payload);
      },
    };
    git(repoDir, ["init", "-b", "main"]);
    git(repoDir, ["config", "user.email", "test@reddragon.invalid"]);
    git(repoDir, ["config", "user.name", "RedDragon Test"]);
    baseSha = commitFile(repoDir, "README.md", "# test\n", "init");
  });

  afterEach(() => {
    store.close();
    rmSync(repoDir, { recursive: true, force: true });
    rmSync(dbDir, { recursive: true, force: true });
  });

  it("红队：沙箱在 result.json 谎报 L0 文档改动时，宿主机仍按真实 auth 改动评为 L2", async () => {
    commitFile(repoDir, "src/auth/jwt.ts", "export const verify = () => true;\n", "risky auth");
    const runner: AgentSandboxRunner = {
      run: async () => ({
        exitCode: 0,
        untrustedResult: {
          schema_version: "2.0",
          task_id: "RD-SM-01",
          adapter: "fake",
          reported_head_sha: "fake-sha",
          exit_reason: "SUCCESS",
          escalation: { required: false, reason: null },
          metrics: { duration_sec: 1 },
        },
        stderr: "",
      }),
    };

    const orch = new RedDragonOrchestrator({
      repoDir,
      adapterName: "fake",
      trustedRef: "main",
      policy: makePolicy("enforce"),
      store,
      runner,
      notifier,
      sleepFn: async () => {},
    });

    const outcome = await orch.execute(makeTask(baseSha, true));
    assert.equal(outcome.finalState, "HUMAN_GATE");
    assert.equal(outcome.riskLevel, "L2");
    assert.equal(cards[0]?.trigger, "APPROVAL_REQUIRED");
  });

  it("l0_auto_merge 为 off 时，即使是可信作者 L0 变更也必须挂起审批", async () => {
    commitFile(repoDir, "doc/guide.md", "hello\n", "docs");
    const runner: AgentSandboxRunner = {
      run: async () => ({ exitCode: 0, untrustedResult: null, stderr: "" }),
    };

    const orchOff = new RedDragonOrchestrator({
      repoDir,
      adapterName: "fake",
      trustedRef: "main",
      policy: makePolicy("off"),
      store,
      runner,
      notifier,
    });
    const outOff = await orchOff.execute(makeTask(baseSha, true));
    assert.equal(outOff.finalState, "HUMAN_GATE");
    assert.equal(outOff.riskLevel, "L0");

    // HUMAN_GATE 挂起期间应继续持有路径锁，防止并发任务修改重叠目录
    const lockedConflict = store.acquirePathLocks("yqg-agent/reddragon", "RD-CONFLICT", ["doc"]);
    assert.equal(lockedConflict.acquired, false);
    assert.equal(lockedConflict.conflicts[0]?.heldBy, "RD-SM-01");

    // 审批结束释放路径锁后，新任务可正常入队
    store.releasePathLocks("RD-SM-01");
    const orchOn = new RedDragonOrchestrator({
      repoDir,
      adapterName: "fake",
      trustedRef: "main",
      policy: makePolicy("enforce"),
      store,
      runner,
      notifier,
    });
    const outOn = await orchOn.execute({ ...makeTask(baseSha, true), task_id: "RD-SM-02" });
    assert.equal(outOn.finalState, "MERGE_QUEUE");
  });

  it("真实费用达上限立即触发 BUDGET_EXCEEDED，空 Diff 禁止走 L0 自动放行，且路径锁支持 TTL 过期回收", async () => {
    // 1. 费用硬熔断
    const costRunner: AgentSandboxRunner = {
      run: async () => ({
        exitCode: 0,
        untrustedResult: null,
        stderr: "",
        authoritativeFacts: {
          actual_coding_model: "m1",
          actual_coding_provider_family: "fam-a",
          actual_coding_residency: "on_prem",
          actual_cost_usd: 2.5,
          actual_head_sha: baseSha,
        },
      }),
    };
    const costOrch = new RedDragonOrchestrator({
      repoDir,
      adapterName: "fake",
      trustedRef: "main",
      policy: makePolicy("enforce"),
      store,
      runner: costRunner,
      notifier,
    });
    const costOut = await costOrch.execute({ ...makeTask(baseSha, true), task_id: "RD-COST" });
    assert.equal(costOut.finalState, "ESCALATED");
    assert.equal(costOut.escalationTrigger, "BUDGET_EXCEEDED");

    // 2. 空 Diff 拦截（退出码 0 但没有改动任何文件）
    const emptyRunner: AgentSandboxRunner = {
      run: async () => ({ exitCode: 0, untrustedResult: null, stderr: "" }),
    };
    const emptyOrch = new RedDragonOrchestrator({
      repoDir,
      adapterName: "fake",
      trustedRef: "main",
      policy: makePolicy("enforce"),
      store,
      runner: emptyRunner,
      notifier,
    });
    const emptyOut = await emptyOrch.execute({ ...makeTask(baseSha, true), task_id: "RD-EMPTY" });
    assert.equal(emptyOut.finalState, "ESCALATED");
    assert.equal(emptyOut.escalationTrigger, "AGENT_REQUESTED_HUMAN");

    // 3. path_locks TTL 过期回收
    store.upsertTask({
      task_id: "RD-TTL-1",
      repo: "yqg-agent/reddragon",
      pr_number: null,
      state: "HUMAN_GATE",
      risk_level: "L1",
      trusted_author: true,
      base_sha: baseSha,
      head_sha: baseSha,
      infra_retries: 0,
      local_fix_rounds: 0,
      review_fix_rounds: 0,
      actual_cost_usd: 0,
      locked_paths: ["ttl-dir"],
    });
    store.upsertTask({
      task_id: "RD-TTL-2",
      repo: "yqg-agent/reddragon",
      pr_number: null,
      state: "INTAKE",
      risk_level: "L1",
      trusted_author: true,
      base_sha: baseSha,
      head_sha: baseSha,
      infra_retries: 0,
      local_fix_rounds: 0,
      review_fix_rounds: 0,
      actual_cost_usd: 0,
      locked_paths: ["ttl-dir"],
    });
    assert.equal(store.acquirePathLocks("yqg-agent/reddragon", "RD-TTL-1", ["ttl-dir"], 60).acquired, true);
    assert.equal(store.acquirePathLocks("yqg-agent/reddragon", "RD-TTL-2", ["ttl-dir"]).acquired, false);
    const expiredDb = new SqliteStateStore(join(dbDir, "state.db"));
    try {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      (expiredDb as any).db.prepare("UPDATE path_locks SET expires_at = '2000-01-01T00:00:00.000Z' WHERE task_id = 'RD-TTL-1'").run();
      assert.equal(expiredDb.acquirePathLocks("yqg-agent/reddragon", "RD-TTL-2", ["ttl-dir"]).acquired, true);
    } finally {
      expiredDb.close();
    }
  });

  it("退出码 40 走指数退避且不消耗修复轮次，local 与 review 预算相互独立", async () => {
    const slept: number[] = [];
    commitFile(repoDir, "doc/ok.md", "ok\n", "docs");
    let calls = 0;
    const runner: AgentSandboxRunner = {
      run: async () => {
        calls += 1;
        // 第 1 次基础设施故障（40），第 2 次本地验证失败（10），第 3/4 次通过但被评审打回 1 次后通过
        if (calls === 1) return { exitCode: 40, untrustedResult: null, stderr: "502" };
        if (calls === 2) return { exitCode: 10, untrustedResult: null, stderr: "unit failed" };
        return { exitCode: 0, untrustedResult: null, stderr: "" };
      },
    };

    let reviewCalls = 0;
    const orch = new RedDragonOrchestrator({
      repoDir,
      adapterName: "fake",
      trustedRef: "main",
      policy: makePolicy("enforce"),
      store,
      runner,
      notifier,
      sleepFn: async (ms) => {
        slept.push(ms);
      },
      runDualReview: async () => {
        reviewCalls += 1;
        if (reviewCalls === 1) {
          return { passed: false, blockingMessages: ["[BUG][Important] doc/ok.md:1 示例问题"] };
        }
        return { passed: true, blockingMessages: [] };
      },
    });

    const outcome = await orch.execute(makeTask(baseSha, true));
    assert.equal(outcome.finalState, "MERGE_QUEUE");
    assert.equal(outcome.infraRetriesUsed, 1);
    assert.equal(outcome.localFixRoundsUsed, 1);
    assert.equal(outcome.reviewFixRoundsUsed, 1);
    assert.deepEqual(slept, [10_000]);
  });

  it("退出码 20 与 30 精确映射为对应升级触发器并释放路径锁", async () => {
    const runner20: AgentSandboxRunner = {
      run: async () => ({
        exitCode: 20,
        untrustedResult: {
          schema_version: "2.0",
          task_id: "RD-20",
          adapter: "fake",
          exit_reason: "ESCALATION_REQUIRED",
          escalation: { required: true, reason: "需要新增内部镜像源" },
          metrics: { duration_sec: 5 },
        },
        stderr: "",
      }),
    };
    const orch20 = new RedDragonOrchestrator({
      repoDir,
      adapterName: "fake",
      trustedRef: "main",
      policy: makePolicy("off"),
      store,
      runner: runner20,
      notifier,
    });
    const out20 = await orch20.execute({ ...makeTask(baseSha), task_id: "RD-20" });
    assert.equal(out20.finalState, "ESCALATED");
    assert.equal(out20.escalationTrigger, "AGENT_REQUESTED_HUMAN");

    const runner30: AgentSandboxRunner = {
      run: async () => ({ exitCode: 30, untrustedResult: null, stderr: "budget exceeded" }),
    };
    const orch30 = new RedDragonOrchestrator({
      repoDir,
      adapterName: "fake",
      trustedRef: "main",
      policy: makePolicy("off"),
      store,
      runner: runner30,
      notifier,
    });
    const out30 = await orch30.execute({ ...makeTask(baseSha), task_id: "RD-30" });
    assert.equal(out30.finalState, "ESCALATED");
    assert.equal(out30.escalationTrigger, "BUDGET_EXCEEDED");

    // 确认路径锁已释放，新任务可正常申请
    store.upsertTask({
      task_id: "RD-AFTER",
      repo: "yqg-agent/reddragon",
      pr_number: null,
      state: "INTAKE",
      risk_level: "L1",
      trusted_author: true,
      base_sha: baseSha,
      head_sha: baseSha,
      infra_retries: 0,
      local_fix_rounds: 0,
      review_fix_rounds: 0,
      actual_cost_usd: 0,
      locked_paths: ["src"],
    });
    assert.equal(store.acquirePathLocks("yqg-agent/reddragon", "RD-AFTER", ["src"]).acquired, true);
  });

  it("local 与 review 预算上限为 3 时恰好允许 3 轮返工并在第 4 次失败升级", async () => {
    // 验证 local_verify_max_rounds=3：1 次首次实现 + 3 次 LOCAL_FIX = 4 次调用
    let localCalls = 0;
    const localModes: string[] = [];
    const localRunner: AgentSandboxRunner = {
      run: async (_adapter, _tc, task) => {
        localCalls += 1;
        localModes.push(task.mode);
        return { exitCode: 10, untrustedResult: null, stderr: `fail-${localCalls}` };
      },
    };
    const localOrch = new RedDragonOrchestrator({
      repoDir,
      adapterName: "fake",
      trustedRef: "main",
      policy: makePolicy("off"),
      store,
      runner: localRunner,
      notifier,
    });
    const localOut = await localOrch.execute({ ...makeTask(baseSha), task_id: "RD-LOCAL-MAX" });
    assert.equal(localOut.finalState, "ESCALATED");
    assert.equal(localOut.escalationTrigger, "AUTO_REMEDIATE_EXHAUSTED");
    assert.equal(localOut.localFixRoundsUsed, 3);
    assert.equal(localCalls, 4);
    assert.deepEqual(localModes, ["IMPLEMENT", "LOCAL_FIX", "LOCAL_FIX", "LOCAL_FIX"]);

    // 验证 review_remediate_max_rounds=3：1 次首次评审 + 3 次 REVIEW_FIX 复审 = 4 次评审调用
    commitFile(repoDir, "doc/review-max.md", "review\n", "docs for review max");
    let reviewCalls = 0;
    const reviewModes: string[] = [];
    const reviewRunner: AgentSandboxRunner = {
      run: async (_adapter, _tc, task) => {
        reviewModes.push(task.mode);
        return { exitCode: 0, untrustedResult: null, stderr: "" };
      },
    };
    const reviewOrch = new RedDragonOrchestrator({
      repoDir,
      adapterName: "fake",
      trustedRef: "main",
      policy: makePolicy("off"),
      store,
      runner: reviewRunner,
      notifier,
      runDualReview: async () => {
        reviewCalls += 1;
        return { passed: false, blockingMessages: [`issue-${reviewCalls}`] };
      },
    });
    const reviewOut = await reviewOrch.execute({ ...makeTask(baseSha), task_id: "RD-REVIEW-MAX" });
    assert.equal(reviewOut.finalState, "ESCALATED");
    assert.equal(reviewOut.escalationTrigger, "AUTO_REMEDIATE_EXHAUSTED");
    assert.equal(reviewOut.reviewFixRoundsUsed, 3);
    assert.equal(reviewCalls, 4);
    assert.deepEqual(reviewModes, ["IMPLEMENT", "REVIEW_FIX", "REVIEW_FIX", "REVIEW_FIX"]);

    // 边界：maxLocalFix=0 时首次失败立即升级，返工计数为 0
    const zeroPolicy = makePolicy("off");
    zeroPolicy.defaults.local_verify_max_rounds = 0;
    const zeroOrch = new RedDragonOrchestrator({
      repoDir,
      adapterName: "fake",
      trustedRef: "main",
      policy: zeroPolicy,
      store,
      runner: {
        run: async () => ({ exitCode: 10, untrustedResult: null, stderr: "fail" }),
      },
      notifier,
    });
    const zeroOut = await zeroOrch.execute({ ...makeTask(baseSha), task_id: "RD-LOCAL-ZERO" });
    assert.equal(zeroOut.finalState, "ESCALATED");
    assert.equal(zeroOut.localFixRoundsUsed, 0);
  });
});
