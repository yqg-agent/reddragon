import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  collectGithubRepoMetrics,
  computeRepoMetricsSnapshot,
} from "../src/release/metrics-collector.js";

describe("metrics-collector revert rate and AI review signal sensor", () => {
  const NOW = Date.parse("2026-12-30T00:00:00Z");

  it("computes revert rate and reaction-based aiReviewSignalRate within window", () => {
    const snap = computeRepoMetricsSnapshot({
      repo: "yqg-agent/reddragon",
      windowDays: 30,
      nowMs: NOW,
      pulls: [
        { number: 1, title: "feat: add metrics", merged_at: "2026-12-20T00:00:00Z" },
        { number: 2, title: 'Revert "feat: add metrics"', merged_at: "2026-12-21T00:00:00Z" },
        { number: 3, title: "docs: update guide", merged_at: "2026-12-22T00:00:00Z" },
        { number: 4, title: "fix: old pr", merged_at: "2026-10-01T00:00:00Z" },
        { number: 5, title: "chore: unmerged", merged_at: null },
      ],
      comments: [
        {
          body: "<!-- reddragon-review fingerprints=fp1 -->\nFindings...",
          reactions: { "+1": 3, rocket: 1, "-1": 1 },
        },
        {
          body: "[RedDragon] Approval summary",
          reactions: { heart: 1, confused: 1 },
        },
        {
          body: "Regular human comment",
          reactions: { "-1": 99 },
        },
      ],
    });

    assert.equal(snap.mergedPrCount, 3);
    assert.equal(snap.revertPrCount, 1);
    assert.equal(snap.revertRate, 0.3333);
    assert.equal(snap.reddragonCommentCount, 2);
    assert.equal(snap.positiveReactions, 5);
    assert.equal(snap.negativeReactions, 2);
    assert.equal(snap.aiReviewSignalRate, 0.7143);
  });

  it("returns undefined aiReviewSignalRate when no reactions exist", () => {
    const snap = computeRepoMetricsSnapshot({
      repo: "yqg-agent/reddragon",
      windowDays: 14,
      nowMs: NOW,
      pulls: [],
      comments: [{ body: "<!-- reddragon-review -->", reactions: {} }],
    });
    assert.equal(snap.mergedPrCount, 0);
    assert.equal(snap.revertRate, 0);
    assert.equal(snap.aiReviewSignalRate, undefined);
  });

  it("collects metrics from mocked GitHub REST API responses", async () => {
    const recent = new Date(Date.now() - 86_400_000).toISOString();
    const calls: string[] = [];
    const snap = await collectGithubRepoMetrics({
      windowDays: 30,
      ctx: {
        repo: "yqg-agent/reddragon",
        token: "fake-token",
        fetchFn: (async (url: string | URL | Request) => {
          const u = String(url);
          calls.push(u);
          if (u.includes("/pulls?")) {
            return new Response(
              JSON.stringify([{ number: 42, title: "feat: demo", merged_at: recent }]),
              { status: 200, headers: { "content-type": "application/json" } }
            );
          }
          if (u.includes("/issues/42/comments?")) {
            return new Response(
              JSON.stringify([
                { body: "<!-- reddragon-review -->", reactions: { "+1": 4, "-1": 1 } },
              ]),
              { status: 200, headers: { "content-type": "application/json" } }
            );
          }
          return new Response("not found", { status: 404 });
        }) as typeof fetch,
      },
    });

    assert.equal(calls.length, 2);
    assert.equal(snap.mergedPrCount, 1);
    assert.equal(snap.aiReviewSignalRate, 0.8);
  });
});
