import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { FeishuCallbackHandler } from "../hitl/feishu-callback.js";

export interface CallbackServerOptions {
  handler: FeishuCallbackHandler;
  /** 允许的最大请求体字节数（默认 1MB，防止超大请求导致内存耗尽） */
  maxBodyBytes?: number;
  /** 服务端超时设置，避免慢连接占用资源 */
  requestTimeoutMs?: number;
}

/**
 * 基于 Node.js 原生 node:http 的飞书回调服务：
 * - GET /healthz：轻量探活
 * - POST /feishu/callback：挂载 FeishuCallbackHandler（含验签、防重放、SHA 强绑定）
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

      sendJson(res, 404, { error: "未找到路由" });
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        sendJson(res, 413, { error: err.message });
        return;
      }
      const message = err instanceof Error ? err.message : "服务内部错误";
      console.error("[feishu-callback-server] 处理请求失败:", message);
      sendJson(res, 500, { error: "回调处理失败" });
    }
  });

  server.requestTimeout = opts.requestTimeoutMs ?? 15_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;
  return server;
}

class PayloadTooLargeError extends Error {
  constructor(limit: number) {
    super(`请求体超过上限 (${limit} bytes)`);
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
        // 丢弃超限分片并等待响应写回，避免直接 destroy 导致客户端收不到 413 响应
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
