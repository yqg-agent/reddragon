import { msg } from "../i18n.js";
import { redactSecrets } from "../runner/redact.js";
import type { SqliteStateStore } from "../store/sqlite-store.js";
import type { EscalationCardPayload, RiskLevel } from "../types.js";
import type { HitlProvider } from "./provider.js";

export interface FeishuAppConfig {
  appId: string;
  appSecret: string;
  /** Target approval chat or user receive_id. */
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

/** Only normal approval and stage-confirm cards render Approve buttons; anomaly escalations never do. */
const APPROVABLE_TRIGGERS = new Set(["APPROVAL_REQUIRED", "STAGE_CONFIRM_REQUIRED"]);

/**
 * Feishu custom-app client:
 * 1. Caches tenant_access_token in memory and refreshes 5 minutes early;
 * 2. Enforces explicit timeouts (default 10s) and up to 2 retries on all HTTP calls;
 * 3. Validates both HTTP 2xx and JSON code === 0 to prevent silent failures;
 * 4. Redacts card payloads and omits raw proprietary source code.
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

  /** Updates an existing Feishu card in place (e.g., turning resolved/expired cards grey). */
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

  /** Fetches and caches tenant_access_token (refreshing 5 minutes before expiry). */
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
      throw new Error(
        msg("Feishu response missing tenant_access_token", "飞书响应缺少 tenant_access_token")
      );
    }
    const expireSec = res.expire ?? 7200;
    this.cachedToken = {
      value: token,
      expiresAtMs: Date.now() + Math.max(60, expireSec - 300) * 1000,
    };
    return token;
  }

  /** Builds a redacted Feishu interactive card payload. */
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
          msg(`**Trigger**: \`${payload.trigger}\``, `**触发原因**：\`${payload.trigger}\``),
          msg(`**Commit**: \`${shaShort}\``, `**绑定提交**：\`${shaShort}\``),
          msg(`**Summary**: ${safeSummary}`, `**变更摘要**：${safeSummary}`),
          msg(
            `**Details**:\n${safeDetails || "- No extra details"}`,
            `**关键细节**：\n${safeDetails || "- 无附加信息"}`
          ),
          mode === "RESOLVED" && statusText
            ? msg(
                `**Status**: ${redactSecrets(statusText)}`,
                `**当前状态**：${redactSecrets(statusText)}`
              )
            : "",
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
          text: { tag: "plain_text", content: msg("Approve", "批准合并/放行") },
          type: "primary",
          value: { ...metaValue, action: "APPROVE" },
        });
      }
      actions.push(
        {
          tag: "button",
          text: { tag: "plain_text", content: msg("Request Rework", "要求返工") },
          type: "default",
          value: { ...metaValue, action: "REQUEST_REWORK" },
        },
        {
          tag: "button",
          text: { tag: "plain_text", content: msg("Take Over", "人工接管") },
          type: "default",
          value: { ...metaValue, action: "TAKE_OVER" },
        },
        {
          tag: "button",
          text: { tag: "plain_text", content: msg("Close PR", "关闭 PR") },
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
          content: `[RedDragon][${payload.riskLevel}] ${mode === "RESOLVED" ? msg("Resolved", "已处理") : msg("Action Required", "需人工决策")} · ${payload.taskId}`,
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
          throw new Error(msg(`Feishu HTTP error: ${res.status}`, `飞书 HTTP 错误: ${res.status}`));
        }
        const json = (await res.json()) as FeishuApiResponse<T>;
        // Feishu OpenAPI often returns HTTP 200 with a non-zero business code.
        if (json.code !== 0) {
          throw new Error(
            msg(
              `Feishu API error (code=${json.code}): ${json.msg}`,
              `飞书业务错误 (code=${json.code}): ${json.msg}`
            )
          );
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
