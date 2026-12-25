import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { SqliteStateStore } from "../src/store/sqlite-store.js";

describe("SqliteStateStore 持久化与并发互斥测试", () => {
  let tempDir: string;
  let dbPath: string;
  let store: SqliteStateStore;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "rd-store-test-"));
    dbPath = join(tempDir, "state.db");
    store = new SqliteStateStore(dbPath);
  });

  afterEach(() => {
    store.close();
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("支持任务持久化并在重新打开数据库后无损恢复", () => {
    store.upsertTask({
      task_id: "RD-001",
      repo: "yqg-agent/reddragon",
      pr_number: 12,
      state: "HUMAN_GATE",
      risk_level: "L1",
      trusted_author: true,
      base_sha: "aaa111",
      head_sha: "bbb222",
      infra_retries: 1,
      local_fix_rounds: 2,
      review_fix_rounds: 0,
      actual_cost_usd: 1.35,
      locked_paths: ["orchestrator/src"],
    });
    store.close();

    // 模拟进程重启后重开 SQLite
    store = new SqliteStateStore(dbPath);
    const loaded = store.getTask("RD-001");
    assert.ok(loaded);
    assert.equal(loaded.state, "HUMAN_GATE");
    assert.equal(loaded.local_fix_rounds, 2);
    assert.deepEqual(loaded.locked_paths, ["orchestrator/src"]);
  });

  it("路径互斥锁应拦截重叠目录并在释放后允许重新获取", () => {
    store.upsertTask({
      task_id: "RD-A",
      repo: "repo",
      pr_number: null,
      state: "SANDBOX_CODING",
      risk_level: "L1",
      trusted_author: true,
      base_sha: "a",
      head_sha: "a",
      infra_retries: 0,
      local_fix_rounds: 0,
      review_fix_rounds: 0,
      actual_cost_usd: 0,
      locked_paths: [],
    });
    store.upsertTask({
      task_id: "RD-B",
      repo: "repo",
      pr_number: null,
      state: "QUEUED",
      risk_level: "L1",
      trusted_author: true,
      base_sha: "a",
      head_sha: "a",
      infra_retries: 0,
      local_fix_rounds: 0,
      review_fix_rounds: 0,
      actual_cost_usd: 0,
      locked_paths: [],
    });

    assert.equal(store.acquirePathLocks("repo", "RD-A", ["orchestrator/src"]).acquired, true);

    // 子目录冲突
    const conflict = store.acquirePathLocks("repo", "RD-B", ["orchestrator/src/policy"]);
    assert.equal(conflict.acquired, false);
    assert.equal(conflict.conflicts[0]?.heldBy, "RD-A");

    // 互不重叠目录允许并发
    assert.equal(store.acquirePathLocks("repo", "RD-B", ["doc/specs"]).acquired, true);

    // 释放 RD-A 后可获取
    store.releasePathLocks("RD-A");
    assert.equal(
      store.acquirePathLocks("repo", "RD-B", ["orchestrator/src/policy"]).acquired,
      true
    );
  });

  it("审批计数绑定 head_sha 且同一审批人去重，回调事件支持防重放", () => {
    store.upsertTask({
      task_id: "RD-002",
      repo: "repo",
      pr_number: 5,
      state: "HUMAN_GATE",
      risk_level: "L2",
      trusted_author: true,
      base_sha: "base",
      head_sha: "sha1",
      infra_retries: 0,
      local_fix_rounds: 0,
      review_fix_rounds: 0,
      actual_cost_usd: 0,
      locked_paths: [],
    });

    const first = store.recordApproval({
      task_id: "RD-002",
      head_sha: "sha1",
      stage: "MERGE",
      approver_id: "alice",
      feishu_open_id: "ou_alice",
      role: "module_owner",
      decision: "APPROVE",
      comment: "通过",
    });
    const dup = store.recordApproval({
      task_id: "RD-002",
      head_sha: "sha1",
      stage: "MERGE",
      approver_id: "alice",
      feishu_open_id: "ou_alice",
      role: "module_owner",
      decision: "APPROVE",
      comment: "重复点击",
    });
    assert.equal(first, true);
    assert.equal(dup, false);
    assert.equal(store.countApprovals("RD-002", "sha1", "MERGE"), 1);
    // 新 Commit SHA 下旧审批自动归零
    assert.equal(store.countApprovals("RD-002", "sha2", "MERGE"), 0);

    assert.equal(store.markEventProcessed("evt-1", "feishu"), true);
    assert.equal(store.markEventProcessed("evt-1", "feishu"), false);
  });

  it("审计流水按顺序记录并可查询", () => {
    store.appendAuditEvent("RD-003", "STATE_CHANGE", { from: "INTAKE", to: "QUEUED" });
    store.appendAuditEvent("RD-003", "HOST_AUDIT", { ok: true });
    const events = store.listAuditEvents("RD-003");
    assert.equal(events.length, 2);
    assert.equal(events[0]?.event_type, "STATE_CHANGE");
    assert.deepEqual(events[1]?.payload, { ok: true });
  });
});
