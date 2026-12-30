import { msg } from "../i18n.js";
import { validateSingleModelEndpoint } from "../policy/trusted-policy.js";
import { redactSecrets } from "../runner/redact.js";
import type { SecurityPolicyConfig } from "../types.js";
import type { LlmReviewClient } from "./dual-review.js";

export interface ModelEndpointRoute {
  /** OpenAI-compatible API base URL for the model. */
  baseUrl: string;
  /** Optional custom chat completions path (auto-detects /v1, /v4, etc. by default). */
  chatPath?: string;
  /** Optional in-memory API key (never hardcode secrets). */
  apiKey?: string;
  /** Optional environment variable name holding the provider API key. */
  apiKeyEnv?: string;
}

export interface GatewayClientOptions {
  /** Default LLM gateway base URL when not overridden in routes. */
  baseUrl: string;
  /** Default API key (used only in trusted CI/orchestrator backends, never in sandboxes). */
  apiKey?: string;
  /** Optional per-model routing table (e.g. cloud API + local oMLX). */
  routes?: Record<string, ModelEndpointRoute>;
  securityPolicy: SecurityPolicyConfig;
  fetchFn?: typeof fetch;
  /** Maximum allowed response body size in bytes to guard against memory exhaustion. */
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
 * Compliant OpenAI-compatible LLM gateway client:
 * 1. Validates model allowlist and residency policy before sending any request;
 * 2. Supports per-model endpoint and credential routing;
 * 3. Disables redirect following (redirect: "error") to prevent redirects to unapproved hosts;
 * 4. Applies explicit AbortController timeouts and redacts secrets from errors.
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

  /** Resolves the effective endpoint URL for a model so pre-flight checks share one source of truth. */
  resolveEndpointUrl(modelId: string): string {
    return this.resolveRoute(modelId).baseUrl;
  }

  /** Sends a structured JSON review request with allowlist, routing, and timeout protection. */
  async completeJson<T>(params: {
    model: string;
    systemPrompt: string;
    userPrompt: string;
    timeoutMs: number;
  }): Promise<T> {
    const target = this.resolveRoute(params.model);
    this.assertModelCompliant(params.model, target.baseUrl);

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
        throw new Error(
          msg(
            `Compliant gateway request failed: HTTP ${res.status} ${errText}`,
            `私有化网关请求失败: HTTP ${res.status} ${errText}`
          )
        );
      }

      const rawText = await res.text();
      if (Buffer.byteLength(rawText, "utf-8") > this.maxResponseBytes) {
        throw new Error(
          msg(
            `Compliant gateway response exceeded limit (${this.maxResponseBytes} bytes)`,
            `私有化网关响应体超过上限 (${this.maxResponseBytes} bytes)`
          )
        );
      }

      const body = JSON.parse(rawText) as ChatCompletionResponse;
      const content = body.choices?.[0]?.message?.content;
      if (!content || typeof content !== "string") {
        throw new Error(
          msg(
            "Compliant gateway response missing choices[0].message.content",
            "私有化网关响应缺少 choices[0].message.content"
          )
        );
      }
      return parseJsonContent<T>(content);
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        throw new Error(
          msg(
            `Compliant gateway request timed out (${params.timeoutMs}ms): model=${params.model}`,
            `私有化网关调用超时 (${params.timeoutMs}ms): model=${params.model}`
          )
        );
      }
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(redactSecrets(detail));
    } finally {
      clearTimeout(timer);
    }
  }

  private resolveRoute(modelId: string): { baseUrl: string; chatPath: string; apiKey?: string } {
    const custom = this.opts.routes?.[modelId];
    const baseUrl = (custom?.baseUrl ?? this.baseUrl).replace(/\/+$/, "");
    // Append /chat/completions directly when baseUrl already ends with /v<N>; otherwise prepend /v1.
    const chatPath =
      custom?.chatPath ?? (/\/v\d+$/.test(baseUrl) ? "/chat/completions" : "/v1/chat/completions");
    if (!custom) {
      return { baseUrl, chatPath, apiKey: this.opts.apiKey };
    }
    const envKey = custom.apiKeyEnv ? process.env[custom.apiKeyEnv] : undefined;
    // Never fall back to another vendor's default API key when apiKeyEnv is explicitly declared but unset.
    const apiKey = custom.apiKey ?? envKey ?? (custom.apiKeyEnv ? undefined : this.opts.apiKey);
    return {
      baseUrl,
      chatPath,
      apiKey,
    };
  }

  private assertModelCompliant(modelId: string, endpointUrl: string): void {
    const check = validateSingleModelEndpoint({
      modelId,
      endpointUrl,
      securityPolicy: this.opts.securityPolicy,
      label: msg("Model", "模型"),
    });
    if (!check.ok) {
      throw new Error(msg(`Compliance block: ${check.reason}`, `合规拦截：${check.reason}`));
    }
  }
}

/** Extracts and parses JSON content from a model response (supports ```json code fences). */
export function parseJsonContent<T>(content: string): T {
  const trimmed = content.trim();
  const fenced = trimmed.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  const jsonText = fenced?.[1] ?? trimmed;
  return JSON.parse(jsonText) as T;
}
