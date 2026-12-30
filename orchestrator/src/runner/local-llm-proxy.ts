import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AuthoritativeExecutionFacts, ResidencyTier } from "../types.js";

export interface ModelPricingUsdPer1M {
  input: number;
  output: number;
}

export interface LocalLlmProxyOptions {
  /** Upstream base URL (must be in allowedUpstreamHosts; fail-closed). */
  upstreamBaseUrl: string;
  /** Real upstream API key kept strictly in host memory (never passed into containers). */
  upstreamApiKey: string;
  /** Explicit allowlist of permitted upstream hostnames. */
  allowedUpstreamHosts: string[];
  /** Provider family metadata returned in authoritative facts. */
  providerFamily: string;
  /** Residency tier metadata returned in authoritative facts. */
  residency: ResidencyTier;
  /** Optional per-model pricing map (USD per 1M tokens) for authoritative spend accounting. */
  pricingUsdPer1M?: Record<string, ModelPricingUsdPer1M>;
  /** Optional upstream request timeout in milliseconds (default 60_000ms). */
  upstreamTimeoutMs?: number;
  /** Bind host (default 127.0.0.1). */
  listenHost?: string;
  /** Bind port (default 0 for OS-assigned ephemeral port). */
  listenPort?: number;
  /** Optional custom fetch implementation for deterministic unit testing. */
  fetchFn?: typeof fetch;
}

export interface LocalLlmProxyHandle {
  url: string;
  port: number;
  /** Single-use ephemeral bearer token injected into the sandbox container as LLM_TASK_TOKEN. */
  ephemeralToken: string;
  getTotalCostUsd(): number;
  getLastModel(): string | null;
  getRequestCount(): number;
  buildAuthoritativeFacts(actualHeadSha: string): AuthoritativeExecutionFacts;
  close(): Promise<void>;
}

const DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024;

function normalizeHost(hostname: string): string {
  const lower = hostname.trim().toLowerCase();
  return lower.startsWith("[") && lower.endsWith("]") ? lower.slice(1, -1) : lower;
}

function tokenMatches(expected: string, actual: string): boolean {
  const a = Buffer.from(expected, "utf-8");
  const b = Buffer.from(actual, "utf-8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function extractBearer(req: IncomingMessage): string {
  const auth = req.headers.authorization;
  if (typeof auth === "string" && auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  const apiKey = req.headers["x-api-key"];
  return typeof apiKey === "string" ? apiKey.trim() : "";
}

function readBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.byteLength;
      if (total > maxBytes) {
        reject(new Error("Request body exceeded maximum size"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function estimateCostUsd(
  model: string,
  inputTokens: number,
  outputTokens: number,
  pricing: Record<string, ModelPricingUsdPer1M>
): number {
  const rate = pricing[model] ?? pricing["*"];
  if (!rate) return 0;
  return (inputTokens * rate.input + outputTokens * rate.output) / 1_000_000;
}

/**
 * Zero-dependency host-side credential-injecting LLM proxy:
 * 1. Validates the container's ephemeral bearer token in constant time;
 * 2. Enforces an explicit upstream host allowlist (fail-closed);
 * 3. Injects the real upstream API key solely on the host side;
 * 4. Tracks authoritative model ID and token/USD usage with explicit upstream timeouts.
 */
export async function startLocalLlmProxy(
  opts: LocalLlmProxyOptions
): Promise<LocalLlmProxyHandle> {
  const upstreamUrl = new URL(opts.upstreamBaseUrl);
  const upstreamHost = normalizeHost(upstreamUrl.hostname);
  const allowed = opts.allowedUpstreamHosts.some((h) => normalizeHost(h) === upstreamHost);
  if (!allowed) {
    throw new Error(`Upstream host is not in allowedUpstreamHosts: ${upstreamHost}`);
  }

  const ephemeralToken = `rd_eph_${randomBytes(24).toString("hex")}`;
  const fetchFn = opts.fetchFn ?? fetch;
  const timeoutMs = opts.upstreamTimeoutMs ?? 60_000;
  const pricing = opts.pricingUsdPer1M ?? {};
  const listenHost = opts.listenHost ?? "127.0.0.1";
  const listenPort = opts.listenPort ?? 0;

  let totalCostUsd = 0;
  let lastModel: string | null = null;
  let requestCount = 0;

  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      const provided = extractBearer(req);
      if (!provided || !tokenMatches(ephemeralToken, provided)) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid or missing ephemeral task token" }));
        return;
      }

      const rawPath = req.url ?? "/";
      const targetUrl = new URL(
        `${upstreamUrl.pathname.replace(/\/+$/, "")}${rawPath.startsWith("/") ? rawPath : `/${rawPath}`}`,
        upstreamUrl.origin
      );
      if (normalizeHost(targetUrl.hostname) !== upstreamHost) {
        res.writeHead(403, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Cross-origin upstream redirect blocked" }));
        return;
      }

      let body: Buffer;
      try {
        body = await readBody(req, DEFAULT_MAX_BODY_BYTES);
      } catch {
        res.writeHead(413, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Payload too large" }));
        return;
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const headers: Record<string, string> = {
          authorization: `Bearer ${opts.upstreamApiKey}`,
          "x-api-key": opts.upstreamApiKey,
        };
        if (typeof req.headers["content-type"] === "string") {
          headers["content-type"] = req.headers["content-type"];
        }
        if (typeof req.headers["anthropic-version"] === "string") {
          headers["anthropic-version"] = req.headers["anthropic-version"];
        }

        const method = (req.method ?? "POST").toUpperCase();
        const upstreamRes = await fetchFn(targetUrl.toString(), {
          method,
          headers,
          body: method === "GET" || method === "HEAD" ? undefined : new Uint8Array(body),
          signal: controller.signal,
        });
        const respBuf = Buffer.from(await upstreamRes.arrayBuffer());
        requestCount += 1;

        // Parse authoritative model and token usage from JSON responses when available.
        const respContentType = upstreamRes.headers.get("content-type") ?? "application/json";
        if (upstreamRes.ok && respContentType.includes("json")) {
          try {
            const parsed = JSON.parse(respBuf.toString("utf-8")) as {
              model?: string;
              usage?: {
                prompt_tokens?: number;
                completion_tokens?: number;
                input_tokens?: number;
                output_tokens?: number;
              };
            };
            if (typeof parsed.model === "string" && parsed.model.trim()) {
              lastModel = parsed.model.trim();
            }
            const inTok = parsed.usage?.input_tokens ?? parsed.usage?.prompt_tokens ?? 0;
            const outTok = parsed.usage?.output_tokens ?? parsed.usage?.completion_tokens ?? 0;
            if (inTok > 0 || outTok > 0) {
              totalCostUsd += estimateCostUsd(lastModel ?? "*", inTok, outTok, pricing);
            }
          } catch {
            // Non-usage JSON payloads remain valid responses.
          }
        }

        res.writeHead(upstreamRes.status, { "content-type": respContentType });
        res.end(respBuf);
      } catch (err) {
        const message = err instanceof Error && err.name === "AbortError"
          ? `Upstream request timed out after ${timeoutMs}ms`
          : "Upstream proxy request failed";
        res.writeHead(502, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: message }));
      } finally {
        clearTimeout(timer);
      }
    })();
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(listenPort, listenHost, () => resolve());
  });
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : listenPort;

  return {
    url: `http://${listenHost}:${port}`,
    port,
    ephemeralToken,
    getTotalCostUsd: () => Math.round(totalCostUsd * 1_000_000) / 1_000_000,
    getLastModel: () => lastModel,
    getRequestCount: () => requestCount,
    buildAuthoritativeFacts: (actualHeadSha: string): AuthoritativeExecutionFacts => ({
      actual_coding_model: lastModel ?? "unknown",
      actual_coding_provider_family: opts.providerFamily,
      actual_coding_residency: opts.residency,
      actual_cost_usd: Math.round(totalCostUsd * 1_000_000) / 1_000_000,
      actual_head_sha: actualHeadSha,
    }),
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
