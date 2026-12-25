import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CompliantGatewayReviewClient,
  parseJsonContent,
} from "../src/reviewers/gateway-client.js";
import type { SecurityPolicyConfig } from "../src/types.js";

const SEC_POLICY: SecurityPolicyConfig = {
  schema_version: "2.1",
  data_residency: {
    enforce_no_cross_border: true,
    allowed_residency_tiers: ["on_prem", "cn_compliant"],
    block_cli_telemetry: true,
    forbidden_egress_methods: ["POST"],
    allow_post_only_to: ["reddragon-llm-gateway"],
  },
  allowed_models: [
    {
      id: "onprem-qwen-coder",
      provider_family: "qwen",
      residency: "on_prem",
      roles: ["bug_review", "voter", "security_review"],
    },
  ],
  scanner_mapping: {
    gitleaks: { default: "Important" },
    semgrep: {
      CRITICAL: "Important",
      HIGH: "Important",
      MEDIUM: { L0: "Nit", L1: "Nit", L2: "Important" },
      LOW: "Nit",
    },
    osv_scanner: { min_blocking_cvss: 7 },
    license: { blocked_licenses: [] },
  },
  trigger_auth: {
    allowed_author_associations: ["OWNER", "MEMBER"],
    max_concurrent_tasks_per_repo: 3,
    daily_budget_usd: 100,
  },
};

describe("CompliantGatewayReviewClient 合规网关客户端测试", () => {
  it("拒绝未在白名单内的模型且不发起任何网络请求", async () => {
    let called = false;
    const client = new CompliantGatewayReviewClient({
      baseUrl: "http://reddragon-llm-gateway:8080",
      apiKey: "secret-key",
      securityPolicy: SEC_POLICY,
      fetchFn: async () => {
        called = true;
        return new Response("{}", { status: 200 });
      },
    });

    await assert.rejects(
      () =>
        client.completeJson({
          model: "unauthorized-overseas-model",
          systemPrompt: "sys",
          userPrompt: "usr",
          timeoutMs: 1000,
        }),
      /合规拦截/
    );
    assert.equal(called, false);
  });

  it("正确解析代码块包裹的 JSON 并禁止跟随重定向", async () => {
    let capturedRedirect: RequestRedirect | undefined;
    const client = new CompliantGatewayReviewClient({
      baseUrl: "http://reddragon-llm-gateway:8080/",
      apiKey: "secret-key",
      securityPolicy: SEC_POLICY,
      fetchFn: async (_url, init) => {
        capturedRedirect = init?.redirect;
        return new Response(
          JSON.stringify({
            choices: [{ message: { content: '```json\n{"findings":[{"title":"ok"}]}\n```' } }],
          }),
          { status: 200 }
        );
      },
    });

    const data = await client.completeJson<{ findings: Array<{ title: string }> }>({
      model: "onprem-qwen-coder",
      systemPrompt: "sys",
      userPrompt: "usr",
      timeoutMs: 1000,
    });
    assert.equal(capturedRedirect, "error");
    assert.equal(data.findings[0]?.title, "ok");
    assert.deepEqual(parseJsonContent<{ a: number }>("{\"a\":1}"), { a: 1 });
  });

  it("超时与 HTTP 错误消息必须经过脱敏", async () => {
    const errClient = new CompliantGatewayReviewClient({
      baseUrl: "http://reddragon-llm-gateway:8080",
      apiKey: "secret-key",
      securityPolicy: SEC_POLICY,
      fetchFn: async () =>
        new Response("bad token sk-abcdefghijklmnop", { status: 500 }),
    });
    await assert.rejects(
      () =>
        errClient.completeJson({
          model: "onprem-qwen-coder",
          systemPrompt: "sys",
          userPrompt: "usr",
          timeoutMs: 1000,
        }),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.ok(!err.message.includes("sk-abcdef"));
        return true;
      }
    );

    const timeoutClient = new CompliantGatewayReviewClient({
      baseUrl: "http://reddragon-llm-gateway:8080",
      apiKey: "secret-key",
      securityPolicy: SEC_POLICY,
      fetchFn: async (_url, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            const abortErr = new Error("aborted");
            abortErr.name = "AbortError";
            reject(abortErr);
          });
        }),
    });
    await assert.rejects(
      () =>
        timeoutClient.completeJson({
          model: "onprem-qwen-coder",
          systemPrompt: "sys",
          userPrompt: "usr",
          timeoutMs: 30,
        }),
      /超时/
    );
  });

  it("支持按 model_id 路由到不同端点（云端带 Key / 本地 oMLX 免 Key）", async () => {
    const calls: Array<{ url: string; auth?: string }> = [];
    const prevKey = process.env.TEST_ZHIPU_KEY;
    process.env.TEST_ZHIPU_KEY = "zhipu-test-key";

    try {
      const client = new CompliantGatewayReviewClient({
        baseUrl: "http://fallback:8080",
        apiKey: "fallback-key",
        routes: {
          "glm-5.3-flash": {
            baseUrl: "https://open.bigmodel.cn/api/coding/paas/v4",
            apiKeyEnv: "TEST_ZHIPU_KEY",
          },
          "qwen4-free": {
            baseUrl: "http://127.0.0.1:8008",
          },
        },
        securityPolicy: {
          ...SEC_POLICY,
          allowed_models: [
            {
              id: "glm-5.3-flash",
              provider_family: "zhipu",
              residency: "cn_compliant",
              zero_data_retention: true,
              roles: ["coding", "bug_review", "voter"],
            },
            {
              id: "qwen4-free",
              provider_family: "qwen",
              residency: "on_prem",
              roles: ["security_review"],
            },
          ],
        },
        fetchFn: async (url, init) => {
          const headers = (init?.headers ?? {}) as Record<string, string>;
          calls.push({ url: String(url), auth: headers.Authorization });
          return new Response(
            JSON.stringify({ choices: [{ message: { content: '{"ok":true}' } }] }),
            { status: 200 }
          );
        },
      });

      await client.completeJson({
        model: "glm-5.3-flash",
        systemPrompt: "s",
        userPrompt: "u",
        timeoutMs: 1000,
      });
      await client.completeJson({
        model: "qwen4-free",
        systemPrompt: "s",
        userPrompt: "u",
        timeoutMs: 1000,
      });

      assert.equal(calls[0]?.url, "https://open.bigmodel.cn/api/coding/paas/v4/chat/completions");
      assert.equal(calls[0]?.auth, "Bearer zhipu-test-key");
      assert.equal(calls[1]?.url, "http://127.0.0.1:8008/v1/chat/completions");
    } finally {
      if (prevKey === undefined) delete process.env.TEST_ZHIPU_KEY;
      else process.env.TEST_ZHIPU_KEY = prevKey;
    }
  });
});
