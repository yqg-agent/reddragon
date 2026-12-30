import { createHash, timingSafeEqual } from "node:crypto";
import { msg } from "../i18n.js";
import type { SqliteStateStore } from "../store/sqlite-store.js";
import type { RiskPolicyConfig } from "../types.js";

export interface FeishuUserMapping {
  githubLogin: string;
  roles: string[];
  isBot?: boolean;
}

export interface FeishuCallbackActionValue {
  card_id: string;
  task_id: string;
  head_sha: string;
  trigger: string;
  action: "APPROVE" | "REQUEST_REWORK" | "TAKE_OVER" | "CLOSE_PR";
  comment?: string;
}

export interface FeishuCallbackHeaders {
  timestamp?: string;
  nonce?: string;
  signature?: string;
}

export interface FeishuCallbackResult {
  httpStatus: number;
  body: Record<string, unknown>;
}

export interface FeishuCallbackHandlerOptions {
  encryptKey: string;
  verificationToken?: string;
  store: SqliteStateStore;
  policy: RiskPolicyConfig;
  /** Mapping from Feishu open_id to GitHub login and roles (loaded from protected config/directory). */
  userDirectory: Record<string, FeishuUserMapping>;
  /** Optional callbacks invoked once quorum is met. */
  onMergeApproved?: (taskId: string, headSha: string) => Promise<void>;
  onProdReleaseApproved?: (taskId: string, headSha: string, approverId: string) => Promise<void>;
  /** Maximum allowed timestamp skew in seconds (default 300s against replays). */
  maxSkewSec?: number;
  nowSec?: () => number;
}

/**
 * Verifies Feishu interactive card signatures using constant-time comparison.
 * Formula: SHA-256(timestamp + nonce + encryptKey + rawBody)
 */
export function verifyFeishuSignature(params: {
  timestamp: string;
  nonce: string;
  encryptKey: string;
  rawBody: string;
  signature: string;
}): boolean {
  if (!params.timestamp || !params.nonce || !params.signature || !params.encryptKey) {
    return false;
  }
  const digest = createHash("sha256")
    .update(`${params.timestamp}${params.nonce}${params.encryptKey}${params.rawBody}`, "utf-8")
    .digest("hex");
  const a = Buffer.from(digest, "utf-8");
  const b = Buffer.from(params.signature, "utf-8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/**
 * Feishu interactive callback handler:
 * 1. Supports url_verification handshake;
 * 2. Enforces X-Lark-Signature, timestamp window (<= 5 min), and persistent event_id replay protection;
 * 3. Enforces open_id -> GitHub login role mapping and rejects bot accounts;
 * 4. Enforces strict commit SHA binding (stale cards are rejected after new commits).
 */
export class FeishuCallbackHandler {
  private readonly maxSkewSec: number;
  private readonly nowSec: () => number;

  constructor(private readonly opts: FeishuCallbackHandlerOptions) {
    this.maxSkewSec = opts.maxSkewSec ?? 300;
    this.nowSec = opts.nowSec ?? (() => Math.floor(Date.now() / 1000));
  }

  async handle(rawBody: string, headers: FeishuCallbackHeaders): Promise<FeishuCallbackResult> {
    let payload: Record<string, unknown>;
    try {
      payload = JSON.parse(rawBody) as Record<string, unknown>;
    } catch {
      return { httpStatus: 400, body: { error: msg("Invalid JSON payload", "非法 JSON 载荷") } };
    }

    // 1. Feishu callback URL verification handshake.
    if (payload.type === "url_verification" && typeof payload.challenge === "string") {
      if (
        this.opts.verificationToken &&
        payload.token !== this.opts.verificationToken
      ) {
        return {
          httpStatus: 403,
          body: { error: msg("Verification token mismatch", "Verification Token 不匹配") },
        };
      }
      return { httpStatus: 200, body: { challenge: payload.challenge } };
    }

    // 2. Signature verification and timestamp skew window.
    const ts = headers.timestamp ?? "";
    const nonce = headers.nonce ?? "";
    const sig = headers.signature ?? "";
    if (
      !verifyFeishuSignature({
        timestamp: ts,
        nonce,
        encryptKey: this.opts.encryptKey,
        rawBody,
        signature: sig,
      })
    ) {
      return {
        httpStatus: 401,
        body: { error: msg("Feishu callback signature verification failed", "飞书回调签名校验失败") },
      };
    }
    const tsNum = Number(ts);
    if (!Number.isFinite(tsNum) || Math.abs(this.nowSec() - tsNum) > this.maxSkewSec) {
      return {
        httpStatus: 401,
        body: { error: msg("Feishu callback timestamp outside allowed window", "飞书回调时间戳超出允许窗口") },
      };
    }

    // 3. Persistent event_id replay protection.
    const eventHeader = payload.header as { event_id?: string } | undefined;
    const eventId =
      eventHeader?.event_id ??
      (typeof payload.uuid === "string" ? payload.uuid : "") ??
      "";
    if (eventId && !this.opts.store.markEventProcessed(eventId, "feishu")) {
      return {
        httpStatus: 200,
        body: toast(
          "info",
          msg("This action was already processed; do not submit again.", "该操作已处理，请勿重复提交。")
        ),
      };
    }

    // 4. Parse actor identity and action payload.
    const openId = extractOpenId(payload);
    const value = extractActionValue(payload);
    if (!openId || !value) {
      return {
        httpStatus: 400,
        body: { error: msg("Missing operator open_id or action value", "缺少操作人 open_id 或动作参数") },
      };
    }

    const user = this.opts.userDirectory[openId];
    if (!user || user.isBot) {
      this.opts.store.appendAuditEvent(value.task_id, "CALLBACK_REJECTED", {
        reason: "UNMAPPED_OR_BOT_USER",
        openId,
      });
      return {
        httpStatus: 200,
        body: toast(
          "error",
          msg(
            "You do not have approval permission (unmapped or bot account).",
            "你没有审批权限（未映射账号或 Bot 账号）。"
          )
        ),
      };
    }

    const task = this.opts.store.getTask(value.task_id);
    if (!task) {
      return {
        httpStatus: 200,
        body: toast("error", msg(`Task not found: ${value.task_id}.`, `未找到任务 ${value.task_id}。`)),
      };
    }

    // 5. Commit SHA binding check.
    if (!value.head_sha || value.head_sha !== task.head_sha) {
      this.opts.store.appendAuditEvent(task.task_id, "CALLBACK_REJECTED", {
        reason: "STALE_COMMIT_SHA",
        callbackSha: value.head_sha,
        currentSha: task.head_sha,
      });
      return {
        httpStatus: 200,
        body: toast(
          "warning",
          msg(
            "PR has new commits; this approval card is stale. Verify the latest commit.",
            "PR 已有新提交，旧卡片审批已失效，请核验最新 Commit。"
          )
        ),
      };
    }

    const stage = value.trigger === "STAGE_CONFIRM_REQUIRED" ? "PROD_DEPLOY" : "MERGE";
    const levelPolicy = this.opts.policy.levels[task.risk_level];
    const requiredApprovals = Math.max(1, levelPolicy.required_human_approvals);
    const requiredRoles = levelPolicy.approver_roles ?? [];
    const authorizedUserRoles =
      requiredRoles.length > 0
        ? user.roles.filter((r) => requiredRoles.includes(r))
        : [user.roles[0] ?? "viewer"];

    if (value.action === "APPROVE") {
      // P0-2: Enforce allowed states so ESCALATED / CLOSED / REJECTED tasks cannot be approved.
      const allowedStates =
        stage === "PROD_DEPLOY"
          ? new Set(["HUMAN_GATE", "PROD_APPROVAL"])
          : new Set(["HUMAN_GATE"]);

      if (!allowedStates.has(task.state)) {
        this.opts.store.appendAuditEvent(task.task_id, "CALLBACK_REJECTED", {
          reason: "INVALID_STATE_FOR_APPROVAL",
          currentState: task.state,
          stage,
          openId,
        });
        return {
          httpStatus: 200,
          body: toast(
            "error",
            msg(
              `Task state is ${task.state}; direct approval is not allowed. Investigate or choose rework/take over.`,
              `当前任务状态为 ${task.state}，不允许直接批准合并/放行，请先排查异常或选择返工/接管。`
            )
          ),
        };
      }

      const existingApprovals = this.opts.store.listApprovedRecords(
        task.task_id,
        task.head_sha,
        stage
      );
      const coveredRoles = new Set(existingApprovals.map((a) => a.role));

      if (requiredRoles.length > 0 && authorizedUserRoles.length === 0) {
        return {
          httpStatus: 200,
          body: toast(
            "error",
            msg(
              `Insufficient permission: this risk level requires role [${requiredRoles.join("/")}].`,
              `权限不足：该风险等级要求角色 [${requiredRoles.join("/")}]。`
            )
          ),
        };
      }

      const assignedRole =
        authorizedUserRoles.find((r) => !coveredRoles.has(r)) ?? authorizedUserRoles[0]!;

      const inserted = this.opts.store.recordApproval({
        task_id: task.task_id,
        head_sha: task.head_sha,
        stage,
        approver_id: user.githubLogin,
        feishu_open_id: openId,
        role: assignedRole,
        decision: "APPROVE",
        comment: value.comment ?? "",
      });
      if (!inserted) {
        return {
          httpStatus: 200,
          body: toast(
            "info",
            msg("You have already approved the current commit.", "你已对当前 Commit 投过同意票。")
          ),
        };
      }

      // P0-5: Verify both distinct approval count and required role coverage.
      const allApprovals = this.opts.store.listApprovedRecords(
        task.task_id,
        task.head_sha,
        stage
      );
      const count = allApprovals.length;
      const nowCoveredRoles = new Set(allApprovals.map((a) => a.role));
      const missingRoles =
        requiredApprovals > 1
          ? requiredRoles.filter((role) => !nowCoveredRoles.has(role))
          : [];

      this.opts.store.appendAuditEvent(task.task_id, "APPROVAL_RECORDED", {
        stage,
        approver: user.githubLogin,
        role: assignedRole,
        count,
        requiredApprovals,
        missingRoles,
      });

      if (count >= requiredApprovals && missingRoles.length === 0) {
        if (stage === "PROD_DEPLOY") {
          await this.opts.onProdReleaseApproved?.(task.task_id, task.head_sha, user.githubLogin);
          return {
            httpStatus: 200,
            body: toast(
              "success",
              msg(
                `Received ${count}/${requiredApprovals} approvals; production deployment authorized.`,
                `已收齐 ${count}/${requiredApprovals} 票，已放行生产部署。`
              )
            ),
          };
        }
        this.opts.store.upsertTask({ ...task, state: "MERGE_QUEUE" });
        await this.opts.onMergeApproved?.(task.task_id, task.head_sha);
        return {
          httpStatus: 200,
          body: toast(
            "success",
            msg(
              `Received ${count}/${requiredApprovals} approvals; task moved to Merge Queue.`,
              `已收齐 ${count}/${requiredApprovals} 票，任务已进入 Merge Queue。`
            )
          ),
        };
      }

      const missingHint =
        missingRoles.length > 0
          ? msg(
              `, still missing role [${missingRoles.join(", ")}]`,
              `，仍缺少角色 [${missingRoles.join(", ")}] 审批`
            )
          : "";
      return {
        httpStatus: 200,
        body: toast(
          "success",
          msg(
            `Approval recorded (${count}/${requiredApprovals}${missingHint}); waiting for remaining approver(s).`,
            `已记录你的审批（${count}/${requiredApprovals}${missingHint}），等待剩余审批人确认。`
          )
        ),
      };
    }

    if (
      value.action === "REQUEST_REWORK" ||
      value.action === "TAKE_OVER" ||
      value.action === "CLOSE_PR"
    ) {
      // Allow rework/takeover/close only in human-pending or escalated states.
      const allowedActionStates = new Set(["HUMAN_GATE", "ESCALATED", "PROD_APPROVAL"]);
      if (!allowedActionStates.has(task.state)) {
        this.opts.store.appendAuditEvent(task.task_id, "CALLBACK_REJECTED", {
          reason: "INVALID_STATE_FOR_ACTION",
          action: value.action,
          currentState: task.state,
          openId,
        });
        return {
          httpStatus: 200,
          body: toast(
            "error",
            msg(
              `Task state is ${task.state}; action ${value.action} is not allowed.`,
              `当前任务状态为 ${task.state}，不允许执行 ${value.action}。`
            )
          ),
        };
      }

      if (requiredRoles.length > 0 && authorizedUserRoles.length === 0) {
        this.opts.store.appendAuditEvent(task.task_id, "CALLBACK_REJECTED", {
          reason: "INSUFFICIENT_ROLE_FOR_ACTION",
          action: value.action,
          openId,
        });
        return {
          httpStatus: 200,
          body: toast(
            "error",
            msg(
              `Insufficient permission: this risk level requires role [${requiredRoles.join("/")}].`,
              `权限不足：该风险等级要求角色 [${requiredRoles.join("/")}]。`
            )
          ),
        };
      }

      if (value.action === "REQUEST_REWORK") {
        this.opts.store.upsertTask({ ...task, state: "REVIEW_FIX" });
        this.opts.store.appendAuditEvent(task.task_id, "REQUEST_REWORK", {
          by: user.githubLogin,
          comment: value.comment ?? "",
        });
        return {
          httpStatus: 200,
          body: toast(
            "info",
            msg("Marked for rework; the agent will address the feedback.", "已标记返工，将安排 Agent 按意见整改。")
          ),
        };
      }

      this.opts.store.releasePathLocks(task.task_id);
      this.opts.store.upsertTask({ ...task, state: "CLOSED" });
      this.opts.store.appendAuditEvent(task.task_id, value.action, { by: user.githubLogin });
      return {
        httpStatus: 200,
        body: toast(
          "info",
          value.action === "TAKE_OVER"
            ? msg("Released automated task locks; handed over to human.", "已释放自动任务锁，转交人工接管。")
            : msg("Task and PR marked closed.", "任务与 PR 已标记关闭。")
        ),
      };
    }

    return { httpStatus: 400, body: { error: msg("Unknown action", "未知动作") } };
  }
}

function toast(type: "success" | "info" | "warning" | "error", content: string) {
  return { toast: { type, content } };
}

function extractOpenId(payload: Record<string, unknown>): string | null {
  if (typeof payload.open_id === "string") return payload.open_id;
  const event = payload.event as { operator?: { open_id?: string } } | undefined;
  return event?.operator?.open_id ?? null;
}

function extractActionValue(payload: Record<string, unknown>): FeishuCallbackActionValue | null {
  const direct = payload.action as { value?: FeishuCallbackActionValue } | undefined;
  if (direct?.value?.task_id) return direct.value;
  const event = payload.event as { action?: { value?: FeishuCallbackActionValue } } | undefined;
  return event?.action?.value?.task_id ? event.action.value : null;
}
