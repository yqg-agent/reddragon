import { DatabaseSync } from "node:sqlite";
import type {
  ApprovalRecord,
  FeishuCardRecord,
  ReleaseRecord,
  TaskRecord,
  WaiverRecord,
} from "../types.js";

/**
 * 基于 Node.js 内置 node:sqlite（WAL 模式）的持久化状态存储。
 * 选择零原生依赖的 SQLite，是为了让 MVP 单节点编排器在等待飞书审批数小时或进程重启后无损恢复。
 */
export class SqliteStateStore {
  private readonly db: DatabaseSync;

  constructor(dbPath: string) {
    this.db = new DatabaseSync(dbPath);
    // 启用 WAL 模式与外键约束，兼顾读写并发与数据一致性
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.db.exec("PRAGMA busy_timeout = 5000;");
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS tasks (
        task_id TEXT PRIMARY KEY,
        repo TEXT NOT NULL,
        pr_number INTEGER,
        state TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        trusted_author INTEGER NOT NULL,
        base_sha TEXT NOT NULL,
        head_sha TEXT NOT NULL,
        infra_retries INTEGER NOT NULL DEFAULT 0,
        local_fix_rounds INTEGER NOT NULL DEFAULT 0,
        review_fix_rounds INTEGER NOT NULL DEFAULT 0,
        actual_cost_usd REAL NOT NULL DEFAULT 0,
        locked_paths_json TEXT NOT NULL DEFAULT '[]',
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS approvals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id TEXT NOT NULL,
        head_sha TEXT NOT NULL,
        stage TEXT NOT NULL,
        approver_id TEXT NOT NULL,
        feishu_open_id TEXT NOT NULL,
        role TEXT NOT NULL,
        decision TEXT NOT NULL,
        comment TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(task_id, head_sha, stage, approver_id),
        FOREIGN KEY(task_id) REFERENCES tasks(task_id)
      );

      CREATE TABLE IF NOT EXISTS waivers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id TEXT NOT NULL,
        head_sha TEXT NOT NULL,
        finding_fingerprint TEXT NOT NULL,
        waiver_type TEXT NOT NULL,
        reason TEXT NOT NULL,
        approver_id TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        tracking_issue_url TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY(task_id) REFERENCES tasks(task_id)
      );

      CREATE TABLE IF NOT EXISTS releases (
        release_id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        driver TEXT NOT NULL,
        env TEXT NOT NULL,
        artifact_digest TEXT NOT NULL,
        previous_stable_digest TEXT,
        status TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY(task_id) REFERENCES tasks(task_id)
      );

      CREATE TABLE IF NOT EXISTS feishu_cards (
        card_id TEXT PRIMARY KEY,
        message_id TEXT NOT NULL,
        task_id TEXT NOT NULL,
        head_sha TEXT NOT NULL,
        trigger TEXT NOT NULL,
        status TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY(task_id) REFERENCES tasks(task_id)
      );

      CREATE TABLE IF NOT EXISTS path_locks (
        repo TEXT NOT NULL,
        path_prefix TEXT NOT NULL,
        task_id TEXT NOT NULL,
        locked_at TEXT NOT NULL,
        expires_at TEXT,
        PRIMARY KEY(repo, path_prefix),
        FOREIGN KEY(task_id) REFERENCES tasks(task_id)
      );

      CREATE TABLE IF NOT EXISTS processed_events (
        event_id TEXT PRIMARY KEY,
        source TEXT NOT NULL,
        received_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS circuit_breakers (
        repo TEXT PRIMARY KEY,
        allow_new_auto_dispatch INTEGER NOT NULL,
        l0_auto_merge_mode TEXT NOT NULL,
        actions_json TEXT NOT NULL,
        reasons_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    `);

    // 兼容历史库：若 path_locks 尚无 expires_at 列，则幂等补齐 TTL 租约字段
    const lockCols = this.db.prepare("PRAGMA table_info(path_locks)").all() as Array<{ name: string }>;
    if (!lockCols.some((c) => c.name === "expires_at")) {
      this.db.exec("ALTER TABLE path_locks ADD COLUMN expires_at TEXT;");
    }
  }

  /** 新增或更新任务状态快照 */
  upsertTask(record: Omit<TaskRecord, "updated_at">): TaskRecord {
    const updatedAt = new Date().toISOString();
    const stmt = this.db.prepare(`
      INSERT INTO tasks (
        task_id, repo, pr_number, state, risk_level, trusted_author,
        base_sha, head_sha, infra_retries, local_fix_rounds, review_fix_rounds,
        actual_cost_usd, locked_paths_json, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(task_id) DO UPDATE SET
        repo = excluded.repo,
        pr_number = excluded.pr_number,
        state = excluded.state,
        risk_level = excluded.risk_level,
        trusted_author = excluded.trusted_author,
        base_sha = excluded.base_sha,
        head_sha = excluded.head_sha,
        infra_retries = excluded.infra_retries,
        local_fix_rounds = excluded.local_fix_rounds,
        review_fix_rounds = excluded.review_fix_rounds,
        actual_cost_usd = excluded.actual_cost_usd,
        locked_paths_json = excluded.locked_paths_json,
        updated_at = excluded.updated_at
    `);
    stmt.run(
      record.task_id,
      record.repo,
      record.pr_number,
      record.state,
      record.risk_level,
      record.trusted_author ? 1 : 0,
      record.base_sha,
      record.head_sha,
      record.infra_retries,
      record.local_fix_rounds,
      record.review_fix_rounds,
      record.actual_cost_usd,
      JSON.stringify(record.locked_paths),
      updatedAt
    );
    return { ...record, updated_at: updatedAt };
  }

  /** 读取指定任务记录 */
  getTask(taskId: string): TaskRecord | null {
    const row = this.db
      .prepare("SELECT * FROM tasks WHERE task_id = ?")
      .get(taskId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      task_id: String(row.task_id),
      repo: String(row.repo),
      pr_number: row.pr_number === null ? null : Number(row.pr_number),
      state: String(row.state) as TaskRecord["state"],
      risk_level: String(row.risk_level) as TaskRecord["risk_level"],
      trusted_author: Number(row.trusted_author) === 1,
      base_sha: String(row.base_sha),
      head_sha: String(row.head_sha),
      infra_retries: Number(row.infra_retries),
      local_fix_rounds: Number(row.local_fix_rounds),
      review_fix_rounds: Number(row.review_fix_rounds),
      actual_cost_usd: Number(row.actual_cost_usd),
      locked_paths: JSON.parse(String(row.locked_paths_json)) as string[],
      updated_at: String(row.updated_at),
    };
  }

  /**
   * 原子申请模块路径互斥锁，防止两个并行任务同时修改同一目录造成冲突与预算浪费。
   * 支持 expires_at TTL 租约回收，避免异常崩溃后留下永久僵尸锁。
   * 返回 { acquired: true } 或冲突的任务 ID 列表。
   */
  acquirePathLocks(
    repo: string,
    taskId: string,
    pathPrefixes: string[],
    ttlSeconds = 86_400
  ): { acquired: boolean; conflicts: Array<{ path: string; heldBy: string }> } {
    const normalized = Array.from(
      new Set(pathPrefixes.map((p) => p.replace(/\/+$/, "") || "."))
    );
    const conflicts: Array<{ path: string; heldBy: string }> = [];

    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const nowMs = Date.now();
      const now = new Date(nowMs).toISOString();
      // 先回收已过期租约，防止进程硬崩溃后路径锁永久卡死
      this.db
        .prepare("DELETE FROM path_locks WHERE repo = ? AND expires_at IS NOT NULL AND expires_at <= ?")
        .run(repo, now);

      const existing = this.db
        .prepare("SELECT path_prefix, task_id FROM path_locks WHERE repo = ?")
        .all(repo) as Array<{ path_prefix: string; task_id: string }>;

      for (const req of normalized) {
        for (const held of existing) {
          if (held.task_id === taskId) continue;
          // 检测目录前缀重叠（例如 orchestrator 与 orchestrator/src 或仓库根 "."）
          if (isPathOverlapping(req, held.path_prefix)) {
            conflicts.push({ path: req, heldBy: held.task_id });
          }
        }
      }

      if (conflicts.length > 0) {
        this.db.exec("ROLLBACK;");
        return { acquired: false, conflicts };
      }

      const expiresAt = new Date(nowMs + Math.max(1, ttlSeconds) * 1000).toISOString();
      const insert = this.db.prepare(
        "INSERT OR REPLACE INTO path_locks (repo, path_prefix, task_id, locked_at, expires_at) VALUES (?, ?, ?, ?, ?)"
      );
      for (const prefix of normalized) {
        insert.run(repo, prefix, taskId, now, expiresAt);
      }
      this.db.exec("COMMIT;");
      return { acquired: true, conflicts: [] };
    } catch (err) {
      this.db.exec("ROLLBACK;");
      throw err;
    }
  }

  /** 释放指定任务持有的全部路径锁 */
  releasePathLocks(taskId: string): void {
    this.db.prepare("DELETE FROM path_locks WHERE task_id = ?").run(taskId);
  }

  /** 记录飞书审批决策（同一 Commit + 阶段 + 审批人仅计一次票） */
  recordApproval(record: ApprovalRecord): boolean {
    const now = new Date().toISOString();
    const res = this.db
      .prepare(`
        INSERT OR IGNORE INTO approvals (
          task_id, head_sha, stage, approver_id, feishu_open_id,
          role, decision, comment, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        record.task_id,
        record.head_sha,
        record.stage,
        record.approver_id,
        record.feishu_open_id,
        record.role,
        record.decision,
        record.comment,
        now
      );
    return Number(res.changes) > 0;
  }

  /** 统计某一 Commit SHA 与阶段下的唯一有效同意票数 */
  countApprovals(taskId: string, headSha: string, stage: string): number {
    const row = this.db
      .prepare(`
        SELECT COUNT(DISTINCT approver_id) AS cnt
        FROM approvals
        WHERE task_id = ? AND head_sha = ? AND stage = ? AND decision = 'APPROVE'
      `)
      .get(taskId, headSha, stage) as { cnt: number };
    return Number(row.cnt);
  }

  /** 查询某一 Commit SHA 与阶段下已投同意票的审批人与角色列表（用于 L2 角色隔离校验） */
  listApprovedRecords(
    taskId: string,
    headSha: string,
    stage: "MERGE" | "PROD_DEPLOY"
  ): Array<{ approver_id: string; role: string }> {
    return this.db
      .prepare(`
        SELECT approver_id, role
        FROM approvals
        WHERE task_id = ? AND head_sha = ? AND stage = ? AND decision = 'APPROVE'
      `)
      .all(taskId, headSha, stage) as Array<{ approver_id: string; role: string }>;
  }

  /** 记录人类告警豁免审计信息 */
  recordWaiver(record: WaiverRecord): void {
    this.db
      .prepare(`
        INSERT INTO waivers (
          task_id, head_sha, finding_fingerprint, waiver_type,
          reason, approver_id, expires_at, tracking_issue_url, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        record.task_id,
        record.head_sha,
        record.finding_fingerprint,
        record.waiver_type,
        record.reason,
        record.approver_id,
        record.expires_at,
        record.tracking_issue_url,
        new Date().toISOString()
      );
  }

  /** 查询指定发布记录状态（供 resumeRelease 防重入校验） */
  getRelease(releaseId: string): {
    release_id: string;
    task_id: string;
    status: string;
    env: string;
  } | null {
    return (
      (this.db
        .prepare("SELECT release_id, task_id, status, env FROM releases WHERE release_id = ?")
        .get(releaseId) as
        | { release_id: string; task_id: string; status: string; env: string }
        | undefined) ?? null
    );
  }

  /** 保存或更新发布记录 */
  upsertRelease(record: ReleaseRecord): void {
    this.db
      .prepare(`
        INSERT INTO releases (
          release_id, task_id, risk_level, driver, env,
          artifact_digest, previous_stable_digest, status, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(release_id) DO UPDATE SET
          status = excluded.status,
          env = excluded.env,
          artifact_digest = excluded.artifact_digest,
          previous_stable_digest = excluded.previous_stable_digest,
          updated_at = excluded.updated_at
      `)
      .run(
        record.release_id,
        record.task_id,
        record.risk_level,
        record.driver,
        record.env,
        record.artifact_digest,
        record.previous_stable_digest,
        record.status,
        new Date().toISOString()
      );
  }

  /** 记录飞书交互卡片元数据（用于原地刷新卡片状态） */
  upsertFeishuCard(record: FeishuCardRecord): void {
    this.db
      .prepare(`
        INSERT INTO feishu_cards (card_id, message_id, task_id, head_sha, trigger, status, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(card_id) DO UPDATE SET
          status = excluded.status,
          updated_at = excluded.updated_at
      `)
      .run(
        record.card_id,
        record.message_id,
        record.task_id,
        record.head_sha,
        record.trigger,
        record.status,
        new Date().toISOString()
      );
  }

  /** 保存或更新仓库级熔断器持久化状态（需人工显式 reset 才能恢复放行） */
  upsertCircuitBreakerState(state: {
    repo: string;
    allow_new_auto_dispatch: boolean;
    l0_auto_merge_mode: "off" | "observe" | "enforce";
    actions: string[];
    reasons: string[];
  }): void {
    this.db
      .prepare(`
        INSERT INTO circuit_breakers (
          repo, allow_new_auto_dispatch, l0_auto_merge_mode,
          actions_json, reasons_json, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(repo) DO UPDATE SET
          allow_new_auto_dispatch = excluded.allow_new_auto_dispatch,
          l0_auto_merge_mode = excluded.l0_auto_merge_mode,
          actions_json = excluded.actions_json,
          reasons_json = excluded.reasons_json,
          updated_at = excluded.updated_at
      `)
      .run(
        state.repo,
        state.allow_new_auto_dispatch ? 1 : 0,
        state.l0_auto_merge_mode,
        JSON.stringify(state.actions),
        JSON.stringify(state.reasons),
        new Date().toISOString()
      );
  }

  /** 读取仓库当前持久化的熔断状态 */
  getCircuitBreakerState(repo: string): {
    repo: string;
    allow_new_auto_dispatch: boolean;
    l0_auto_merge_mode: "off" | "observe" | "enforce";
    actions: string[];
    reasons: string[];
    updated_at: string;
  } | null {
    const row = this.db
      .prepare("SELECT * FROM circuit_breakers WHERE repo = ?")
      .get(repo) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      repo: String(row.repo),
      allow_new_auto_dispatch: Number(row.allow_new_auto_dispatch) === 1,
      l0_auto_merge_mode: String(row.l0_auto_merge_mode) as "off" | "observe" | "enforce",
      actions: JSON.parse(String(row.actions_json)) as string[],
      reasons: JSON.parse(String(row.reasons_json)) as string[],
      updated_at: String(row.updated_at),
    };
  }

  /** 人工完成根因复盘与验证后显式解除熔断 */
  resetCircuitBreaker(repo: string): void {
    this.db.prepare("DELETE FROM circuit_breakers WHERE repo = ?").run(repo);
  }

  /** 飞书回调事件防重放去重：首次返回 true，重复返回 false */
  markEventProcessed(eventId: string, source: string): boolean {
    const res = this.db
      .prepare(
        "INSERT OR IGNORE INTO processed_events (event_id, source, received_at) VALUES (?, ?, ?)"
      )
      .run(eventId, source, new Date().toISOString());
    return Number(res.changes) > 0;
  }

  /** 追加不可篡改审计流水 */
  appendAuditEvent(taskId: string, eventType: string, payload: unknown): void {
    this.db
      .prepare(
        "INSERT INTO audit_events (task_id, event_type, payload_json, created_at) VALUES (?, ?, ?, ?)"
      )
      .run(taskId, eventType, JSON.stringify(payload), new Date().toISOString());
  }

  /** 查询指定任务的审计事件流水 */
  listAuditEvents(taskId: string): Array<{
    event_type: string;
    payload: unknown;
    created_at: string;
  }> {
    const rows = this.db
      .prepare(
        "SELECT event_type, payload_json, created_at FROM audit_events WHERE task_id = ? ORDER BY id ASC"
      )
      .all(taskId) as Array<{
      event_type: string;
      payload_json: string;
      created_at: string;
    }>;
    return rows.map((r) => ({
      event_type: r.event_type,
      payload: JSON.parse(r.payload_json) as unknown,
      created_at: r.created_at,
    }));
  }

  /** 关闭数据库连接 */
  close(): void {
    this.db.close();
  }
}

function isPathOverlapping(a: string, b: string): boolean {
  if (a === "." || b === "." || a === b) return true;
  return a.startsWith(`${b}/`) || b.startsWith(`${a}/`);
}
