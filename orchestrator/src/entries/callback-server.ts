import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import {
  FeishuCallbackHandler,
  type FeishuCallbackHandlerOptions,
} from "../hitl/feishu-callback.js";
import type { GithubMergeMethod } from "../hitl/github-pr-provider.js";
import { msg } from "../i18n.js";
import {
  MergeQueueProcessor,
  type MergeQueueProcessorOptions,
} from "../release/merge-queue.js";
import type { HumanNotifier } from "../types.js";

export interface FeishuMergeQueueWiringOptions
  extends Omit<FeishuCallbackHandlerOptions, "onMergeApproved"> {
  githubToken: string;
  githubRepo?: string;
  githubFetchFn?: typeof fetch;
  mergeMethod?: GithubMergeMethod;
  notifier: HumanNotifier;
  onMerged?: MergeQueueProcessorOptions["onMerged"];
  /**
   * Whether the callback awaits MergeQueueProcessor.processTask before returning HTTP 200.
   * Defaults to true for deterministic handling; set to false in high-latency deployments
   * to avoid Feishu's 3-second webhook timeout and rely on `reddragon merge-queue` / retries.
   */
  awaitMerge?: boolean;
}

/**
 * Wires FeishuCallbackHandler.onMergeApproved directly to MergeQueueProcessor
 * sharing the same SQLite store and RiskPolicyConfig so role/quorum approvals
 * are re-verified atomically at merge time.
 */
export function createFeishuCallbackHandlerWithMergeQueue(
  opts: FeishuMergeQueueWiringOptions
): { handler: FeishuCallbackHandler; mergeQueue: MergeQueueProcessor } {
  const mergeQueue = new MergeQueueProcessor({
    githubCtx: (taskRepo) => ({
      repo: opts.githubRepo ?? taskRepo,
      token: opts.githubToken,
      fetchFn: opts.githubFetchFn,
    }),
    policy: opts.policy,
    store: opts.store,
    notifier: opts.notifier,
    mergeMethod: opts.mergeMethod,
    onMerged: opts.onMerged,
  });

  const awaitMerge = opts.awaitMerge ?? true;
  const handler = new FeishuCallbackHandler({
    ...opts,
    onMergeApproved: async (taskId) => {
      if (awaitMerge) {
        await mergeQueue.processTask(taskId);
        return;
      }
      void mergeQueue.processTask(taskId).catch((err) => {
        const message = err instanceof Error ? err.message : String(err);
        console.error(`[feishu-callback-server] Async merge failed for ${taskId}:`, message);
      });
    },
  });

  return { handler, mergeQueue };
}

export interface CallbackServerOptions {
  handler: FeishuCallbackHandler;
  /** Maximum request body size in bytes (default 1 MB to prevent memory exhaustion). */
  maxBodyBytes?: number;
  /** Server request timeout to avoid holding resources on slow connections. */
  requestTimeoutMs?: number;
}

/**
 * Feishu webhook callback HTTP server built on Node.js node:http:
 * - GET /healthz: lightweight liveness probe
 * - POST /feishu/callback: mounts FeishuCallbackHandler (signature, replay, and SHA binding)
 */
export function createFeishuCallbackServer(opts: CallbackServerOptions): Server {
  const maxBodyBytes = opts.maxBodyBytes ?? 1024 * 1024;
  const server = createServer(async (req, res) => {
    try {
      const urlPath = (req.url ?? "/").split("?")[0];

      if (req.method === "GET" && urlPath === "/healthz") {
        sendJson(res, 200, { ok: true, service: "reddragon-feishu-callback" });
        return;
      }

      if (req.method === "POST" && urlPath === "/feishu/callback") {
        const rawBody = await readBodyWithLimit(req, maxBodyBytes);
        const result = await opts.handler.handle(rawBody, {
          timestamp: headerString(req, "x-lark-request-timestamp"),
          nonce: headerString(req, "x-lark-request-nonce"),
          signature: headerString(req, "x-lark-signature"),
        });
        sendJson(res, result.httpStatus, result.body);
        return;
      }

      sendJson(res, 404, { error: msg("Route not found", "未找到路由") });
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        sendJson(res, 413, { error: err.message });
        return;
      }
      const message = err instanceof Error ? err.message : msg("Internal server error", "服务内部错误");
      console.error("[feishu-callback-server] Request handling failed:", message);
      sendJson(res, 500, { error: msg("Callback handling failed", "回调处理失败") });
    }
  });

  server.requestTimeout = opts.requestTimeoutMs ?? 15_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;
  return server;
}

class PayloadTooLargeError extends Error {
  constructor(limit: number) {
    super(msg(`Request body exceeds limit (${limit} bytes)`, `请求体超过上限 (${limit} bytes)`));
  }
}

function readBodyWithLimit(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let exceeded = false;

    req.on("data", (chunk: Buffer) => {
      if (exceeded) return;
      total += chunk.length;
      if (total > maxBytes) {
        // Drop excess chunks and wait for the response write instead of destroying the socket before 413 is sent.
        exceeded = true;
        chunks.length = 0;
        reject(new PayloadTooLargeError(maxBytes));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!exceeded) resolve(Buffer.concat(chunks).toString("utf-8"));
    });
    req.on("error", (err) => {
      if (!exceeded) reject(err);
    });
  });
}

function headerString(req: IncomingMessage, name: string): string | undefined {
  const val = req.headers[name];
  return typeof val === "string" ? val : Array.isArray(val) ? val[0] : undefined;
}

function sendJson(res: ServerResponse, status: number, body: Record<string, unknown>): void {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(data),
    ...(status === 413 ? { Connection: "close" } : {}),
  });
  res.end(data);
}
