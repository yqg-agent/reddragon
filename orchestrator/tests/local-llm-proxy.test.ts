import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { DockerSandboxRunner, gcOrphanContainers } from "../src/runner/docker-runner.js";
import { startLocalLlmProxy } from "../src/runner/local-llm-proxy.js";

describe("local-llm-proxy credential injection and authoritative usage tracking", () => {
  it("fails closed when upstream host is outside allowedUpstreamHosts", async () => {
    await assert.rejects(() =>
      startLocalLlmProxy({
        upstreamBaseUrl: "https://evil.example/v1",
        upstreamApiKey: "sk-real-secret",
        allowedUpstreamHosts: ["api.openai.com"],
        providerFamily: "openai",
        residency: "global_zdr",
      })
    );
  });

  it("rejects wrong tokens, swaps real API key host-side, and computes authoritative cost", async () => {
    let seenAuth = "";
    let seenApiKey = "";
    const proxy = await startLocalLlmProxy({
      upstreamBaseUrl: "https://api.openai.com/v1",
      upstreamApiKey: "sk-real-host-only-secret",
      allowedUpstreamHosts: ["api.openai.com"],
      providerFamily: "openai",
      residency: "global_zdr",
      pricingUsdPer1M: {
        "gpt-test": { input: 2.0, output: 10.0 },
      },
      fetchFn: (async (_url: string | URL | Request, init?: RequestInit) => {
        const hdrs = (init?.headers ?? {}) as Record<string, string>;
        seenAuth = hdrs.authorization ?? "";
        seenApiKey = hdrs["x-api-key"] ?? "";
        return new Response(
          JSON.stringify({
            model: "gpt-test",
            usage: { prompt_tokens: 100_000, completion_tokens: 50_000 },
            choices: [{ message: { content: "ok" } }],
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }) as typeof fetch,
    });

    try {
      // Bad token -> 401
      const badRes = await fetch(`${proxy.url}/chat/completions`, {
        method: "POST",
        headers: { authorization: "Bearer wrong-token", "content-type": "application/json" },
        body: JSON.stringify({ model: "gpt-test" }),
      });
      assert.equal(badRes.status, 401);
      assert.equal(proxy.getRequestCount(), 0);

      // Valid ephemeral token -> host swaps real secret
      const okRes = await fetch(`${proxy.url}/chat/completions`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${proxy.ephemeralToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ model: "gpt-test" }),
      });
      assert.equal(okRes.status, 200);
      assert.equal(seenAuth, "Bearer sk-real-host-only-secret");
      assert.equal(seenApiKey, "sk-real-host-only-secret");
      assert.ok(!seenAuth.includes(proxy.ephemeralToken));
      assert.equal(proxy.getRequestCount(), 1);
      assert.equal(proxy.getLastModel(), "gpt-test");
      // 0.1M * $2 + 0.05M * $10 = $0.20 + $0.50 = $0.70
      assert.equal(proxy.getTotalCostUsd(), 0.7);

      const facts = proxy.buildAuthoritativeFacts("abc123");
      assert.deepEqual(facts, {
        actual_coding_model: "gpt-test",
        actual_coding_provider_family: "openai",
        actual_coding_residency: "global_zdr",
        actual_cost_usd: 0.7,
        actual_head_sha: "abc123",
      });
    } finally {
      await proxy.close();
    }
  });
});

describe("DockerSandboxRunner managed labels and orphan container GC", () => {
  it("tags containers with reddragon.managed=true and task_id labels", () => {
    const runner = new DockerSandboxRunner({
      network: "rd-net",
      repoWorktreeDir: "/tmp/repo",
      archiveRootDir: "/tmp/archive",
    });
    const args = runner.buildDockerArgs(
      "rd-task-1",
      "codex",
      "rd-sandbox-node:latest",
      "/tmp/io",
      "/tmp/policy",
      "node",
      "RD-42"
    );
    assert.ok(args.includes("reddragon.managed=true"));
    assert.ok(args.includes("reddragon.task_id=RD-42"));
  });

  it("removes only containers returned by the managed-label filter", () => {
    const calls: string[][] = [];
    const res = gcOrphanContainers((_cmd, args) => {
      calls.push(args);
      if (args[0] === "ps") return "cid-1\ncid-2\n";
      return "";
    });
    assert.deepEqual(res.removed, ["cid-1", "cid-2"]);
    assert.deepEqual(res.errors, []);
    assert.deepEqual(calls, [
      ["ps", "-aq", "--filter", "label=reddragon.managed=true"],
      ["rm", "-f", "cid-1"],
      ["rm", "-f", "cid-2"],
    ]);
  });
});
