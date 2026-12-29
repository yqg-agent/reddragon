import { createHash, timingSafeEqual } from "node:crypto";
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
  /** 飞书 open_id -> GitHub 账号与角色映射（来自受保护配置/企业通讯录） */
  userDirectory: Record<string, FeishuUserMapping>;
  /** 可选：审批满足阈值或人工确认发布后触发的异步回调 */
  onMergeApproved?: (taskId: string, headSha: string) => Promise<void>;
  onProdReleaseApproved?: (taskId: string, headSha: string, approverId: string) => Promise<void>;
  /** 最大允许时间戳偏差（秒，默认 300s 防重放） */
  maxSkewSec?: number;
  nowSec?: () => number;
}

/**
 * 飞书交互卡片签名校验（常量时间比对，避免时序侧信道攻击）。
 * 计算规则：SHA-256(timestamp + nonce + encryptKey + rawBody)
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
 * 飞书自建应用交互回调处理器：
 * 1. 支持 url_verification 握手；
 * 2. 强制 X-Lark-Signature 验签与时间戳偏差（≤ 5 分钟）+ event_id 持久化防重放；
 * 3. 强制 open_id ↔ GitHub login 角色映射、禁止 Bot 计票；
 * 4. 强制 Commit SHA 强绑定（新 Commit 推送后旧卡片审批立即拒绝）。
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
      return { httpStatus: 400, body: { error: "非法 JSON 载荷" } };
    }

    // 1. 飞书回调 URL 握手验证
    if (payload.type === "url_verification" && typeof payload.challenge === "string") {
      if (
        this.opts.verificationToken &&
        payload.token !== this.opts.verificationToken
      ) {
        return { httpStatus: 403, body: { error: "Verification Token 不匹配" } };
      }
      return { httpStatus: 200, body: { challenge: payload.challenge } };
    }

    // 2. 验签与时间戳窗口防重放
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
      return { httpStatus: 401, body: { error: "飞书回调签名校验失败" } };
    }
    const tsNum = Number(ts);
    if (!Number.isFinite(tsNum) || Math.abs(this.nowSec() - tsNum) > this.maxSkewSec) {
      return { httpStatus: 401, body: { error: "飞书回调时间戳超出允许窗口" } };
    }

    // 3. 事件唯一 ID 持久化防重放
    const eventHeader = payload.header as { event_id?: string } | undefined;
    const eventId =
      eventHeader?.event_id ??
      (typeof payload.uuid === "string" ? payload.uuid : "") ??
      "";
    if (eventId && !this.opts.store.markEventProcessed(eventId, "feishu")) {
      return { httpStatus: 200, body: toast("info", "该操作已处理，请勿重复提交。") };
    }

    // 4. 解析操作人身份与动作载荷
    const openId = extractOpenId(payload);
    const value = extractActionValue(payload);
    if (!openId || !value) {
      return { httpStatus: 400, body: { error: "缺少操作人 open_id 或动作参数" } };
    }

    const user = this.opts.userDirectory[openId];
    if (!user || user.isBot) {
      this.opts.store.appendAuditEvent(value.task_id, "CALLBACK_REJECTED", {
        reason: "UNMAPPED_OR_BOT_USER",
        openId,
      });
      return { httpStatus: 200, body: toast("error", "你没有审批权限（未映射账号或 Bot 账号）。") };
    }

    const task = this.opts.store.getTask(value.task_id);
    if (!task) {
      return { httpStatus: 200, body: toast("error", `未找到任务 ${value.task_id}。`) };
    }

    // 5. Commit SHA 强绑定校验
    if (!value.head_sha || value.head_sha !== task.head_sha) {
      this.opts.store.appendAuditEvent(task.task_id, "CALLBACK_REJECTED", {
        reason: "STALE_COMMIT_SHA",
        callbackSha: value.head_sha,
        currentSha: task.head_sha,
      });
      return {
        httpStatus: 200,
        body: toast("warning", "PR 已有新提交，旧卡片审批已失效，请核验最新 Commit。"),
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
      // P0-2：强制校验任务状态，严禁 ESCALATED / CLOSED / REJECTED 等异常拦截态被审批放行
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
            `当前任务状态为 ${task.state}，不允许直接批准合并/放行，请先排查异常或选择返工/接管。`
          ),
        };
      }

      // 校验角色授权：优先选取命中必需列表且当前尚未被覆盖的角色
      const existingApprovals = this.opts.store.listApprovedRecords(
        task.task_id,
        task.head_sha,
        stage
      );
      const coveredRoles = new Set(existingApprovals.map((a) => a.role));

      if (requiredRoles.length > 0 && authorizedUserRoles.length === 0) {
        return {
          httpStatus: 200,
          body: toast("error", `权限不足：该风险等级要求角色 [${requiredRoles.join("/")}]。`),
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
        return { httpStatus: 200, body: toast("info", "你已对当前 Commit 投过同意票。") };
      }

      // P0-5：同时校验独立审批总数与必需角色覆盖（防止两名同角色人员绕过 L2 安全/架构审批）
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
            body: toast("success", `已收齐 ${count}/${requiredApprovals} 票，已放行生产部署。`),
          };
        }
        this.opts.store.upsertTask({ ...task, state: "MERGE_QUEUE" });
        await this.opts.onMergeApproved?.(task.task_id, task.head_sha);
        return {
          httpStatus: 200,
          body: toast("success", `已收齐 ${count}/${requiredApprovals} 票，任务已进入 Merge Queue。`),
        };
      }

      const missingHint =
        missingRoles.length > 0 ? `，仍缺少角色 [${missingRoles.join(", ")}] 审批` : "";
      return {
        httpStatus: 200,
        body: toast(
          "success",
          `已记录你的审批（${count}/${requiredApprovals}${missingHint}），等待剩余审批人确认。`
        ),
      };
    }

    if (
      value.action === "REQUEST_REWORK" ||
      value.action === "TAKE_OVER" ||
      value.action === "CLOSE_PR"
    ) {
      // 仅允许在人工挂起或异常升级态执行返工/接管/关闭，防止旧卡片覆盖已入队、部署中或终态任务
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
            `当前任务状态为 ${task.state}，不允许执行 ${value.action}。`
          ),
        };
      }

      // 与 APPROVE 一致校验风险等级对应角色，避免无权限的已映射账号越权改写状态或释放锁
      if (requiredRoles.length > 0 && authorizedUserRoles.length === 0) {
        this.opts.store.appendAuditEvent(task.task_id, "CALLBACK_REJECTED", {
          reason: "INSUFFICIENT_ROLE_FOR_ACTION",
          action: value.action,
          openId,
        });
        return {
          httpStatus: 200,
          body: toast("error", `权限不足：该风险等级要求角色 [${requiredRoles.join("/")}]。`),
        };
      }

      if (value.action === "REQUEST_REWORK") {
        this.opts.store.upsertTask({ ...task, state: "REVIEW_FIX" });
        this.opts.store.appendAuditEvent(task.task_id, "REQUEST_REWORK", {
          by: user.githubLogin,
          comment: value.comment ?? "",
        });
        return { httpStatus: 200, body: toast("info", "已标记返工，将安排 Agent 按意见整改。") };
      }

      this.opts.store.releasePathLocks(task.task_id);
      this.opts.store.upsertTask({ ...task, state: "CLOSED" });
      this.opts.store.appendAuditEvent(task.task_id, value.action, { by: user.githubLogin });
      return {
        httpStatus: 200,
        body: toast(
          "info",
          value.action === "TAKE_OVER" ? "已释放自动任务锁，转交人工接管。" : "任务与 PR 已标记关闭。"
        ),
      };
    }

    return { httpStatus: 400, body: { error: "未知动作" } };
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
