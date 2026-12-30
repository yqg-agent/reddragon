import type { GithubApiContext } from "../hitl/github-pr-provider.js";

export interface PullRequestMetricInput {
  number: number;
  title: string;
  merged_at?: string | null;
}

export interface ReviewCommentMetricInput {
  body?: string | null;
  reactions?: {
    "+1"?: number;
    "-1"?: number;
    heart?: number;
    rocket?: number;
    confused?: number;
  };
}

export interface RepoMetricsSnapshot {
  repo: string;
  windowDays: number;
  mergedPrCount: number;
  revertPrCount: number;
  revertRate: number;
  reddragonCommentCount: number;
  positiveReactions: number;
  negativeReactions: number;
  /** Ratio of positive to total reactions on RedDragon review comments (undefined when no reactions exist). */
  aiReviewSignalRate?: number;
}

const REDDRAGON_MARKER_RE = /(<!--\s*reddragon-review\b|\[RedDragon\])/i;
const REVERT_TITLE_RE = /^(revert\s*["':]|revert\()/i;

/**
 * Pure aggregation computing revert rate and reaction-based AI review signal rate
 * compatible with GuardrailSnapshot.aiReviewSignalRate in circuit-breaker.ts.
 */
export function computeRepoMetricsSnapshot(params: {
  repo: string;
  windowDays: number;
  pulls: PullRequestMetricInput[];
  comments: ReviewCommentMetricInput[];
  nowMs?: number;
}): RepoMetricsSnapshot {
  const { repo, windowDays, pulls, comments } = params;
  const cutoffMs = (params.nowMs ?? Date.now()) - Math.max(1, windowDays) * 86_400_000;

  let mergedPrCount = 0;
  let revertPrCount = 0;
  for (const pr of pulls) {
    if (!pr.merged_at) continue;
    const mergedMs = Date.parse(pr.merged_at);
    if (!Number.isFinite(mergedMs) || mergedMs < cutoffMs) continue;
    mergedPrCount += 1;
    if (REVERT_TITLE_RE.test(pr.title.trim())) {
      revertPrCount += 1;
    }
  }

  let reddragonCommentCount = 0;
  let positiveReactions = 0;
  let negativeReactions = 0;
  for (const c of comments) {
    if (!c.body || !REDDRAGON_MARKER_RE.test(c.body)) continue;
    reddragonCommentCount += 1;
    const r = c.reactions ?? {};
    positiveReactions += (r["+1"] ?? 0) + (r.heart ?? 0) + (r.rocket ?? 0);
    negativeReactions += (r["-1"] ?? 0) + (r.confused ?? 0);
  }

  const totalReactions = positiveReactions + negativeReactions;
  const aiReviewSignalRate =
    totalReactions > 0 ? Math.round((positiveReactions / totalReactions) * 10000) / 10000 : undefined;
  const revertRate =
    mergedPrCount > 0 ? Math.round((revertPrCount / mergedPrCount) * 10000) / 10000 : 0;

  return {
    repo,
    windowDays,
    mergedPrCount,
    revertPrCount,
    revertRate,
    reddragonCommentCount,
    positiveReactions,
    negativeReactions,
    aiReviewSignalRate,
  };
}

/**
 * Read-only GitHub REST API sensor collecting recent revert rate and RedDragon review
 * comment reactions (explicit timeout per request, capped comment lookups).
 */
export async function collectGithubRepoMetrics(params: {
  ctx: GithubApiContext;
  windowDays?: number;
  maxPrCommentLookups?: number;
}): Promise<RepoMetricsSnapshot> {
  const { ctx, windowDays = 30, maxPrCommentLookups = 10 } = params;
  const baseUrl = ctx.baseUrl ?? "https://api.github.com";
  const fetchFn = ctx.fetchFn ?? fetch;
  const timeoutMs = ctx.timeoutMs ?? 15_000;

  const getJson = async <T>(path: string): Promise<T> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchFn(`${baseUrl}${path}`, {
        headers: {
          Accept: "application/vnd.github+json",
          Authorization: `Bearer ${ctx.token}`,
          "X-GitHub-Api-Version": "2022-11-28",
        },
        signal: controller.signal,
      });
      if (!res.ok) {
        throw new Error(`GitHub metrics request failed (${res.status}) on ${path}`);
      }
      return (await res.json()) as T;
    } finally {
      clearTimeout(timer);
    }
  };

  const pulls = await getJson<PullRequestMetricInput[]>(
    `/repos/${ctx.repo}/pulls?state=closed&sort=updated&direction=desc&per_page=100`
  );
  const cutoffMs = Date.now() - Math.max(1, windowDays) * 86_400_000;
  const recentMerged = pulls
    .filter((p) => p.merged_at && Date.parse(p.merged_at) >= cutoffMs)
    .slice(0, Math.max(0, maxPrCommentLookups));

  const comments: ReviewCommentMetricInput[] = [];
  for (const pr of recentMerged) {
    const issueComments = await getJson<ReviewCommentMetricInput[]>(
      `/repos/${ctx.repo}/issues/${pr.number}/comments?per_page=100`
    );
    comments.push(...issueComments);
  }

  return computeRepoMetricsSnapshot({
    repo: ctx.repo,
    windowDays,
    pulls,
    comments,
  });
}
