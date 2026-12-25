import type { LlmReviewClient } from "./dual-review.js";
import { redactSecrets } from "../runner/redact.js";
import type { SecurityPolicyConfig } from "../types.js";

export interface ModelEndpointRoute {
  /** 模型对应的 OpenAI 兼容 API 根地址 */
  baseUrl: string;
  /** 可选自定义 Chat Completions 路径（默认自动识别 /v1、/v4 等版本后缀） */
  chatPath?: string;
  /** 可选直接传入的 API Key（仅供内存注入，严禁硬编码） */
  apiKey?: string;
  /** 可选环境变量名（优先于 apiKey 之外的默认 Key 读取） */
  apiKeyEnv?: string;
}

export interface GatewayClientOptions {
  /** 默认 LLM 网关根地址（未在 routes 中单独配置时回退使用） */
  baseUrl: string;
  /** 默认 API Key（仅注入可信 CI/编排器后端，绝不进入沙箱容器） */
  apiKey?: string;
  /** 可选：按 model_id 路由到不同端点与凭证（例如云端智谱 + 本地 oMLX） */
  routes?: Record<string, ModelEndpointRoute>;
  securityPolicy: SecurityPolicyConfig;
  fetchFn?: typeof fetch;
  /** 允许的最大响应体字节数（防止异常超大响应耗尽内存） */
  maxResponseBytes?: number;
}

interface ChatCompletionResponse {
  choices?: Array<{
    message?: {
      content?: string | null;
    };
  }>;
}

/**
 * 私有化 / 合规 OpenAI 兼容 LLM 网关客户端：
 * 1. 发出请求前强制校验模型在 security-policy.yaml 白名单内且驻留层级合规；
 * 2. 支持按 model_id 路由到不同端点与凭证（如智谱 OpenAI 兼容 + 本地 oMLX）；
 * 3. 禁止跟随重定向（redirect: "error"），防止被服务端误导至未获准域名；
 * 4. 配置显式 AbortController 超时并对异常消息进行敏感信息脱敏。
 */
export class CompliantGatewayReviewClient implements LlmReviewClient {
  private readonly baseUrl: string;
  private readonly fetchFn: typeof fetch;
  private readonly maxResponseBytes: number;

  constructor(private readonly opts: GatewayClientOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
    this.fetchFn = opts.fetchFn ?? fetch;
    this.maxResponseBytes = opts.maxResponseBytes ?? 2 * 1024 * 1024;
  }

  /** 发送结构化 JSON 请求并做白名单、多端点路由与超时保护 */
  async completeJson<T>(params: {
    model: string;
    systemPrompt: string;
    userPrompt: string;
    timeoutMs: number;
  }): Promise<T> {
    this.assertModelCompliant(params.model);
    const target = this.resolveRoute(params.model);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), params.timeoutMs);

    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };
      if (target.apiKey) {
        headers.Authorization = `Bearer ${target.apiKey}`;
      }

      const res = await this.fetchFn(`${target.baseUrl}${target.chatPath}`, {
        method: "POST",
        redirect: "error",
        headers,
        body: JSON.stringify({
          model: params.model,
          temperature: 0,
          response_format: { type: "json_object" },
          messages: [
            { role: "system", content: params.systemPrompt },
            { role: "user", content: params.userPrompt },
          ],
        }),
        signal: controller.signal,
      });

      if (!res.ok) {
        const errText = redactSecrets((await res.text()).slice(0, 400));
        throw new Error(`私有化网关请求失败: HTTP ${res.status} ${errText}`);
      }

      const rawText = await res.text();
      if (Buffer.byteLength(rawText, "utf-8") > this.maxResponseBytes) {
        throw new Error(`私有化网关响应体超过上限 (${this.maxResponseBytes} bytes)`);
      }

      const body = JSON.parse(rawText) as ChatCompletionResponse;
      const content = body.choices?.[0]?.message?.content;
      if (!content || typeof content !== "string") {
        throw new Error("私有化网关响应缺少 choices[0].message.content");
      }
      return parseJsonContent<T>(content);
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        throw new Error(`私有化网关调用超时 (${params.timeoutMs}ms): model=${params.model}`);
      }
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(redactSecrets(msg));
    } finally {
      clearTimeout(timer);
    }
  }

  private resolveRoute(modelId: string): { baseUrl: string; chatPath: string; apiKey?: string } {
    const custom = this.opts.routes?.[modelId];
    const baseUrl = (custom?.baseUrl ?? this.baseUrl).replace(/\/+$/, "");
    // 若 baseUrl 已带 /v1、/v4 等版本前缀，直接拼 /chat/completions（兼容智谱与百炼），否则拼 /v1/chat/completions（兼容 oMLX）
    const chatPath =
      custom?.chatPath ?? (/\/v\d+$/.test(baseUrl) ? "/chat/completions" : "/v1/chat/completions");
    if (!custom) {
      return { baseUrl, chatPath, apiKey: this.opts.apiKey };
    }
    const envKey = custom.apiKeyEnv ? process.env[custom.apiKeyEnv] : undefined;
    // 若显式配置了 apiKeyEnv 但未设置环境变量，不回退到其他供应商的默认 Key，避免误传凭证
    const apiKey = custom.apiKey ?? envKey ?? (custom.apiKeyEnv ? undefined : this.opts.apiKey);
    return {
      baseUrl,
      chatPath,
      apiKey,
    };
  }

  private assertModelCompliant(modelId: string): void {
    const entry = this.opts.securityPolicy.allowed_models.find((m) => m.id === modelId);
    if (!entry) {
      throw new Error(`合规拦截：模型未在白名单内 (${modelId})`);
    }
    const allowedTiers = new Set(
      this.opts.securityPolicy.data_residency.allowed_residency_tiers
    );
    if (!allowedTiers.has(entry.residency)) {
      throw new Error(`合规拦截：模型 ${modelId} 数据驻留层级未获批准 (${entry.residency})`);
    }
    if (
      this.opts.securityPolicy.data_residency.enforce_no_cross_border &&
      entry.residency === "global_zdr"
    ) {
      throw new Error(`合规拦截：强制不出境模式下禁止调用 global_zdr 模型 (${modelId})`);
    }
    if (entry.residency === "global_zdr" && entry.zero_data_retention !== true) {
      throw new Error(`合规拦截：global_zdr 模型必须显式声明 zero_data_retention: true (${modelId})`);
    }
  }
}

/** 提取并解析模型返回的 JSON 字符串（兼容 ```json 代码块包裹） */
export function parseJsonContent<T>(content: string): T {
  const trimmed = content.trim();
  const fenced = trimmed.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  const jsonText = fenced?.[1] ?? trimmed;
  return JSON.parse(jsonText) as T;
}
