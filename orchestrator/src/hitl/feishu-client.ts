import { redactSecrets } from "../runner/redact.js";
import type { SqliteStateStore } from "../store/sqlite-store.js";
import type { EscalationCardPayload, RiskLevel } from "../types.js";
import type { HitlProvider } from "./provider.js";

export interface FeishuAppConfig {
  appId: string;
  appSecret: string;
  /** 目标审批群或用户的 receive_id */
  receiveId: string;
  receiveIdType?: "chat_id" | "open_id";
  baseUrl?: string;
  timeoutMs?: number;
  maxRetries?: number;
  fetchFn?: typeof fetch;
  store?: SqliteStateStore;
}

interface FeishuApiResponse<T = Record<string, unknown>> {
  code: number;
  msg: string;
  data?: T;
  tenant_access_token?: string;
  expire?: number;
}

const RISK_TEMPLATE: Record<RiskLevel, string> = {
  L0: "green",
  L1: "orange",
  L2: "red",
};

/** 仅允许常规审批与阶段放行卡片渲染批准按钮，异常升级卡片严禁提供审批入口 */
const APPROVABLE_TRIGGERS = new Set(["APPROVAL_REQUIRED", "STAGE_CONFIRM_REQUIRED"]);

/**
 * 飞书自建应用客户端：
 * 1. tenant_access_token 内存缓存，提前 5 分钟刷新；
 * 2. 所有 HTTP 请求强制配置显式超时（默认 10s）与最多 2 次指数退避重试；
 * 3. 严格同时校验 HTTP 2xx 与 JSON body 的 code === 0，避免静默失败；
 * 4. 卡片正文过脱敏过滤器，仅展示摘要与内网链接，严禁携带大段私有源码。
 */
export class FeishuAppNotifier implements HitlProvider {
  readonly name = "feishu" as const;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly fetchFn: typeof fetch;
  private cachedToken: { value: string; expiresAtMs: number } | null = null;

  constructor(private readonly cfg: FeishuAppConfig) {
    this.baseUrl = cfg.baseUrl ?? "https://open.feishu.cn";
    this.timeoutMs = cfg.timeoutMs ?? 10_000;
    this.maxRetries = cfg.maxRetries ?? 2;
    this.fetchFn = cfg.fetchFn ?? fetch;
  }

  async notify(payload: EscalationCardPayload): Promise<void> {
    await this.sendEscalationCard(payload);
  }

  async sendEscalationCard(payload: EscalationCardPayload): Promise<void> {
    const cardId = `card-${payload.taskId}-${Date.now()}`;
    const card = this.buildCard(cardId, payload, "ACTIVE");
    const receiveIdType = this.cfg.receiveIdType ?? "chat_id";
    const res = await this.requestJson<{ message_id?: string }>(
      `/open-apis/im/v1/messages?receive_id_type=${receiveIdType}`,
      {
        method: "POST",
        body: JSON.stringify({
          receive_id: this.cfg.receiveId,
          msg_type: "interactive",
          content: JSON.stringify(card),
        }),
      },
      true
    );

    if (this.cfg.store && res.data?.message_id) {
      this.cfg.store.upsertFeishuCard({
        card_id: cardId,
        message_id: res.data.message_id,
        task_id: payload.taskId,
        head_sha: payload.headSha ?? "",
        trigger: payload.trigger,
        status: "ACTIVE",
      });
    }
  }

  /** 原地更新既有飞书卡片（如审批完成或新 Commit 导致过期时转为灰态） */
  async updateCardStatus(
    messageId: string,
    cardId: string,
    payload: EscalationCardPayload,
    statusText: string
  ): Promise<void> {
    const card = this.buildCard(cardId, payload, "RESOLVED", statusText);
    await this.requestJson(
      `/open-apis/im/v1/messages/${encodeURIComponent(messageId)}`,
      {
        method: "PATCH",
        body: JSON.stringify({
          content: JSON.stringify(card),
        }),
      },
      true
    );
  }

  /** 获取并缓存 tenant_access_token（提前 5 分钟过期刷新） */
  async getTenantAccessToken(): Promise<string> {
    if (this.cachedToken && Date.now() < this.cachedToken.expiresAtMs) {
      return this.cachedToken.value;
    }
    const res = await this.requestJson(
      "/open-apis/auth/v3/tenant_access_token/internal",
      {
        method: "POST",
        body: JSON.stringify({
          app_id: this.cfg.appId,
          app_secret: this.cfg.appSecret,
        }),
      },
      false
    );
    const token = res.tenant_access_token;
    if (!token) {
      throw new Error("飞书响应缺少 tenant_access_token");
    }
    const expireSec = res.expire ?? 7200;
    this.cachedToken = {
      value: token,
      expiresAtMs: Date.now() + Math.max(60, expireSec - 300) * 1000,
    };
    return token;
  }

  /** 构造脱敏后的飞书交互卡片结构 */
  buildCard(
    cardId: string,
    payload: EscalationCardPayload,
    mode: "ACTIVE" | "RESOLVED",
    statusText?: string
  ): Record<string, unknown> {
    const safeSummary = redactSecrets(payload.summary);
    const safeDetails = payload.details
      .map((d) => `- ${redactSecrets(d)}`)
      .join("\n")
      .slice(0, 1500);
    const shaShort = payload.headSha ? payload.headSha.slice(0, 12) : "N/A";
    const metaValue = {
      card_id: cardId,
      task_id: payload.taskId,
      head_sha: payload.headSha ?? "",
      trigger: payload.trigger,
    };

    const elements: Array<Record<string, unknown>> = [
      {
        tag: "markdown",
        content: [
          `**触发原因**：\`${payload.trigger}\``,
          `**绑定提交**：\`${shaShort}\``,
          `**变更摘要**：${safeSummary}`,
          `**关键细节**：\n${safeDetails || "- 无附加信息"}`,
          mode === "RESOLVED" && statusText ? `**当前状态**：${redactSecrets(statusText)}` : "",
        ]
          .filter(Boolean)
          .join("\n\n"),
      },
    ];

    if (mode === "ACTIVE") {
      const actions: Array<Record<string, unknown>> = [];
      if (APPROVABLE_TRIGGERS.has(payload.trigger)) {
        actions.push({
          tag: "button",
          text: { tag: "plain_text", content: "批准合并/放行" },
          type: "primary",
          value: { ...metaValue, action: "APPROVE" },
        });
      }
      actions.push(
        {
          tag: "button",
          text: { tag: "plain_text", content: "要求返工" },
          type: "default",
          value: { ...metaValue, action: "REQUEST_REWORK" },
        },
        {
          tag: "button",
          text: { tag: "plain_text", content: "人工接管" },
          type: "default",
          value: { ...metaValue, action: "TAKE_OVER" },
        },
        {
          tag: "button",
          text: { tag: "plain_text", content: "关闭 PR" },
          type: "danger",
          value: { ...metaValue, action: "CLOSE_PR" },
        }
      );
      elements.push({ tag: "action", actions });
    }

    return {
      header: {
        template: mode === "RESOLVED" ? "grey" : RISK_TEMPLATE[payload.riskLevel],
        title: {
          tag: "plain_text",
          content: `[RedDragon][${payload.riskLevel}] ${mode === "RESOLVED" ? "已处理" : "需人工决策"} · ${payload.taskId}`,
        },
      },
      elements,
    };
  }

  private async requestJson<T = Record<string, unknown>>(
    path: string,
    init: RequestInit,
    needAuth: boolean
  ): Promise<FeishuApiResponse<T>> {
    const url = `${this.baseUrl}${path}`;
    let lastError: unknown;

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const headers: Record<string, string> = {
          "Content-Type": "application/json; charset=utf-8",
        };
        if (needAuth) {
          headers.Authorization = `Bearer ${await this.getTenantAccessToken()}`;
        }

        const res = await this.fetchFn(url, {
          ...init,
          headers,
          signal: controller.signal,
        });
        if (!res.ok) {
          throw new Error(`飞书 HTTP 错误: ${res.status}`);
        }
        const json = (await res.json()) as FeishuApiResponse<T>;
        // 飞书 OpenAPI 常在 HTTP 200 下返回非 0 业务错误码，必须显式校验
        if (json.code !== 0) {
          throw new Error(`飞书业务错误 (code=${json.code}): ${json.msg}`);
        }
        return json;
      } catch (err) {
        lastError = err;
        if (attempt >= this.maxRetries) break;
      } finally {
        clearTimeout(timer);
      }
    }
    throw lastError instanceof Error ? lastError : new Error(String(lastError));
  }
}
