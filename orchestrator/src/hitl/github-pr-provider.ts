import { createHash } from "node:crypto";
import { appendFileSync } from "node:fs";
import { msg } from "../i18n.js";
import type { ApproversConfig, EscalationCardPayload, RiskLevel } from "../types.js";
import type { HitlProvider } from "./provider.js";

/** Official GitHub Actions App ID (used to verify Check Run provenance against spoofing). */
export const GITHUB_ACTIONS_APP_ID = 15368;

/** Machine-parseable standard gate exit codes. */
export const GATE_EXIT_CODES = {
  PASS: 0,
  BLOCKED_DETERMINISTIC: 10,
  BLOCKED_REVIEW: 11,
  AWAITING_APPROVAL: 12,
  ESCALATED_MAX_ROUNDS: 13,
  INFRA_ERROR: 40,
} as const;

export type GateExitCode = (typeof GATE_EXIT_CODES)[keyof typeof GATE_EXIT_CODES];

/** Computes a deterministic 8-hex-char fingerprint of sorted changed file paths. */
export function computeFilesSig(changedFiles: string[]): string {
  const sorted = [...new Set(changedFiles)].sort().join("\n");
  return createHash("sha256").update(sorted, "utf-8").digest("hex").slice(0, 8);
}

/** Builds a machine-parseable Check Run output.title. */
export function formatCheckRunTitle(
  prefix:
    | "[PASS]"
    | "[BLOCKED:DETERMINISTIC]"
    | "[BLOCKED:REVIEW]"
    | "[AWAITING_APPROVAL]"
    | "[ESCALATED:MAX_ROUNDS]"
    | "[INFRA_ERROR]",
  filesSig?: string
): string {
  if (prefix === "[INFRA_ERROR]" || !filesSig) return prefix;
  return `${prefix}[sig:${filesSig}]`;
}

/** Unconditionally appends the full Markdown gate report to runner-local GITHUB_STEP_SUMMARY (always writable). */
export function writeGithubStepSummary(
  markdown: string,
  summaryPath = process.env.GITHUB_STEP_SUMMARY
): boolean {
  if (!summaryPath) return false;
  appendFileSync(summaryPath, `${markdown}\n\n`, "utf-8");
  return true;
}

export interface GithubApiContext {
  repo: string; // owner/repo
  token: string;
  baseUrl?: string;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

interface GithubResponse<T> {
  status: number;
  data: T | null;
  rateLimitRemaining: number | null;
  message?: string;
}

async function githubRequest<T>(
  ctx: GithubApiContext,
  path: string,
  init: RequestInit = {}
): Promise<GithubResponse<T>> {
  const baseUrl = ctx.baseUrl ?? "https://api.github.com";
  const fetchFn = ctx.fetchFn ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ctx.timeoutMs ?? 15_000);
  try {
    const res = await fetchFn(`${baseUrl}${path}`, {
      ...init,
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${ctx.token}`,
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json",
        ...(init.headers ?? {}),
      },
      signal: controller.signal,
    });
    const rlHeader = res.headers?.get?.("x-ratelimit-remaining");
    const rateLimitRemaining = rlHeader !== null && rlHeader !== undefined ? Number(rlHeader) : null;
    if (!res.ok) {
      let message = `HTTP ${res.status}`;
      try {
        const errBody = (await res.json()) as { message?: string };
        if (errBody.message) message = errBody.message;
      } catch {
        // Ignore non-JSON error bodies.
      }
      return { status: res.status, data: null, rateLimitRemaining, message };
    }
    const text = await res.text();
    const data = text ? (JSON.parse(text) as T) : null;
    return { status: res.status, data, rateLimitRemaining };
  } finally {
    clearTimeout(timer);
  }
}

export interface PrReviewRecord {
  user?: { login?: string; type?: string };
  state?: string;
  commit_id?: string;
  submitted_at?: string;
}

export interface CheckRunRecord {
  name?: string;
  conclusion?: string | null;
  app?: { id?: number; slug?: string };
  output?: { title?: string | null; summary?: string | null };
}

export interface ApprovalEvaluation {
  approved: boolean;
  mode: "team" | "solo";
  validApprovers: string[];
  coveredRoles: string[];
  missingRoles: string[];
  soloConfirmed: boolean;
  reason: string;
}

/**
 * Zero-infrastructure github-pr approval evaluation:
 * - mode: team: requires distinct human approvers >= requiredApprovals covering all required L2 roles;
 * - mode: solo: allows maintainer native approval on Bot PRs, or [SOLO_CONFIRMED] via workflow_dispatch on maintainer PRs.
 */
export async function evaluateGithubPrApprovals(params: {
  ctx: GithubApiContext;
  prNumber: number;
  prAuthorLogin: string;
  headSha: string;
  riskLevel: RiskLevel;
  requiredApprovals: number;
  requiredRoles: string[];
  approvers?: ApproversConfig;
}): Promise<ApprovalEvaluation> {
  const { ctx, prNumber, prAuthorLogin, headSha, requiredApprovals, requiredRoles, approvers } =
    params;
  const mode = approvers?.mode ?? "team";

  const reviewsRes = await githubRequest<PrReviewRecord[]>(
    ctx,
    `/repos/${ctx.repo}/pulls/${prNumber}/reviews?per_page=100`
  );
  if (reviewsRes.status >= 400 || !Array.isArray(reviewsRes.data)) {
    return {
      approved: false,
      mode,
      validApprovers: [],
      coveredRoles: [],
      missingRoles: requiredRoles,
      soloConfirmed: false,
      reason: msg(
        `Failed to fetch PR reviews (${reviewsRes.status}): ${reviewsRes.message ?? "unknown"}`,
        `拉取 PR Reviews 失败 (${reviewsRes.status}): ${reviewsRes.message ?? "unknown"}`
      ),
    };
  }

  // Keep only the latest non-DISMISSED review per user.
  const latestByUser = new Map<string, PrReviewRecord>();
  for (const r of reviewsRes.data) {
    const login = r.user?.login;
    if (!login || r.user?.type !== "User") continue; // Disallow bot votes.
    if (login === prAuthorLogin) continue; // Disallow self-approval.
    if (r.state === "DISMISSED") continue;
    const prev = latestByUser.get(login);
    if (!prev || (r.submitted_at ?? "") >= (prev.submitted_at ?? "")) {
      latestByUser.set(login, r);
    }
  }

  const validApprovers: string[] = [];
  for (const [login, review] of latestByUser.entries()) {
    if (review.state === "APPROVED" && review.commit_id === headSha) {
      validApprovers.push(login);
    }
  }

  if (mode === "solo") {
    const maintainer = approvers?.solo_policy?.maintainer;
    const nativeApproved = maintainer ? validApprovers.includes(maintainer) : false;
    if (nativeApproved) {
      return {
        approved: true,
        mode,
        validApprovers,
        coveredRoles: requiredRoles,
        missingRoles: [],
        soloConfirmed: false,
        reason: msg(
          `Solo maintainer @${maintainer} natively approved the current commit.`,
          `单人维护者 @${maintainer} 已在当前 Commit 原生批准。`
        ),
      };
    }

    // Verify immutable Check Run credential written by workflow_dispatch confirm-l2.
    const soloRes = await githubRequest<{ check_runs?: CheckRunRecord[] }>(
      ctx,
      `/repos/${ctx.repo}/commits/${headSha}/check-runs?check_name=${encodeURIComponent("reddragon/l2-approval")}&filter=latest&per_page=10`
    );
    const confirmed = Boolean(
      soloRes.status < 400 &&
        soloRes.data?.check_runs?.some(
          (cr) =>
            cr.app?.id === GITHUB_ACTIONS_APP_ID &&
            cr.conclusion === "success" &&
            (cr.output?.title ?? "").startsWith(`[SOLO_CONFIRMED] by @${maintainer ?? ""}`)
        )
    );
    return {
      approved: confirmed && Boolean(maintainer),
      mode,
      validApprovers,
      coveredRoles: confirmed ? requiredRoles : [],
      missingRoles: confirmed ? [] : requiredRoles,
      soloConfirmed: confirmed,
      reason: confirmed
        ? msg(
            `Detected immutable [SOLO_CONFIRMED] credential from @${maintainer}.`,
            `已检测到单人维护者 @${maintainer} 的 [SOLO_CONFIRMED] 不可变凭证。`
          )
        : msg(
            `Waiting for solo maintainer @${maintainer ?? "(unconfigured)"} approval or confirm-l2 (head_sha: ${headSha}).`,
            `等待单人维护者 @${maintainer ?? "(未配置)"} 审批或触发 confirm-l2（head_sha: ${headSha}）。`
          ),
    };
  }

  // Team mode: distinct humans must cover each required role (dual-role individuals still count as one vote).
  const roleMap = approvers?.roles ?? {};
  const availableUsers = new Set(validApprovers);
  const coveredRoles: string[] = [];
  const missingRoles: string[] = [];

  if (requiredApprovals > 1 && requiredRoles.length > 0) {
    const matched = matchDistinctRoles(requiredRoles, roleMap, validApprovers);
    for (const role of requiredRoles) {
      if (matched.has(role)) coveredRoles.push(role);
      else missingRoles.push(role);
    }
  } else {
    for (const role of requiredRoles) {
      const members = roleMap[role] ?? [];
      if (members.some((u) => availableUsers.has(u))) coveredRoles.push(role);
      else missingRoles.push(role);
    }
  }

  const enoughPeople = validApprovers.length >= Math.max(1, requiredApprovals);
  const enoughRoles = requiredRoles.length === 0 || missingRoles.length === 0;
  const approved = enoughPeople && enoughRoles;
  return {
    approved,
    mode,
    validApprovers,
    coveredRoles,
    missingRoles,
    soloConfirmed: false,
    reason: approved
      ? msg(
          `Received ${validApprovers.length}/${Math.max(1, requiredApprovals)} distinct approval(s) covering all required roles.`,
          `已收齐 ${validApprovers.length}/${Math.max(1, requiredApprovals)} 位独立审批人且必需角色已覆盖。`
        )
      : msg(
          `Valid approvals: ${validApprovers.length}/${Math.max(1, requiredApprovals)}${missingRoles.length > 0 ? `, missing roles [${missingRoles.join(", ")}]` : ""}.`,
          `当前有效审批 ${validApprovers.length}/${Math.max(1, requiredApprovals)}${missingRoles.length > 0 ? `，缺少角色 [${missingRoles.join(", ")}]` : ""}。`
        ),
  };
}

function matchDistinctRoles(
  roles: string[],
  roleMap: Record<string, string[]>,
  users: string[]
): Set<string> {
  const used = new Set<string>();
  const matched = new Set<string>();
  for (const role of roles) {
    const candidates = (roleMap[role] ?? []).filter((u) => users.includes(u) && !used.has(u));
    if (candidates.length > 0) {
      used.add(candidates[0]!);
      matched.add(role);
    }
  }
  // If greedy matching misses a valid assignment, try DFS (role lists are tiny, typically 2-3 items).
  if (matched.size < roles.length && roles.length <= 4) {
    const best = new Set<string>();
    const dfs = (idx: number, pickedUsers: Set<string>, pickedRoles: Set<string>) => {
      if (pickedRoles.size > best.size) {
        best.clear();
        for (const r of pickedRoles) best.add(r);
      }
      if (idx >= roles.length || best.size === roles.length) return;
      const role = roles[idx]!;
      for (const u of roleMap[role] ?? []) {
        if (!users.includes(u) || pickedUsers.has(u)) continue;
        pickedUsers.add(u);
        pickedRoles.add(role);
        dfs(idx + 1, pickedUsers, pickedRoles);
        pickedUsers.delete(u);
        pickedRoles.delete(role);
      }
      dfs(idx + 1, pickedUsers, pickedRoles);
    };
    dfs(0, new Set(), new Set());
    return best;
  }
  return matched;
}

/**
 * Counts reviewFixRounds using the real GitHub REST API chain:
 * 1. GET /repos/{owner}/{repo}/actions/workflows/{workflow_id}/runs?event=pull_request&status=completed&per_page=30
 * 2. Filter matching author/PR failures and deduplicate up to 10 head_shas
 * 3. Query GET /repos/{owner}/{repo}/commits/{sha}/check-runs while respecting x-ratelimit-remaining >= 100
 * Counts only distinct SHAs where app.id === 15368 and title matches both [BLOCKED:REVIEW] and [sig:<filesSig>].
 */
export async function countReviewFixRoundsFromGithub(params: {
  ctx: GithubApiContext;
  workflowId: string;
  prNumber: number;
  prAuthorLogin: string;
  filesSig: string;
  checkName?: string;
  maxCommitQueries?: number;
}): Promise<{ rounds: number; rateLimited: boolean; inspectedShas: number }> {
  const {
    ctx,
    workflowId,
    prNumber,
    prAuthorLogin,
    filesSig,
    checkName = "RedDragon Gate",
    maxCommitQueries = 10,
  } = params;

  const runsRes = await githubRequest<{
    workflow_runs?: Array<{
      head_sha?: string;
      conclusion?: string | null;
      actor?: { login?: string };
      pull_requests?: Array<{ number?: number }>;
    }>;
  }>(
    ctx,
    `/repos/${ctx.repo}/actions/workflows/${encodeURIComponent(workflowId)}/runs?event=pull_request&status=completed&per_page=30`
  );
  if (runsRes.status >= 400 || !runsRes.data?.workflow_runs) {
    return { rounds: 0, rateLimited: false, inspectedShas: 0 };
  }

  const candidateShas: string[] = [];
  const seen = new Set<string>();
  for (const run of runsRes.data.workflow_runs) {
    if (run.conclusion !== "failure" || !run.head_sha || seen.has(run.head_sha)) continue;
    const samePr = Boolean(run.pull_requests?.some((pr) => pr.number === prNumber));
    const sameAuthor = run.actor?.login === prAuthorLogin;
    if (!samePr && !sameAuthor) continue;
    seen.add(run.head_sha);
    candidateShas.push(run.head_sha);
    if (candidateShas.length >= maxCommitQueries) break;
  }

  let rounds = 0;
  let inspectedShas = 0;
  let rateLimited = false;
  let remaining = runsRes.rateLimitRemaining;

  for (const sha of candidateShas) {
    if (remaining !== null && remaining < 100) {
      rateLimited = true;
      break;
    }
    const crRes = await githubRequest<{ check_runs?: CheckRunRecord[] }>(
      ctx,
      `/repos/${ctx.repo}/commits/${sha}/check-runs?check_name=${encodeURIComponent(checkName)}&filter=latest&per_page=10`
    );
    inspectedShas += 1;
    if (crRes.rateLimitRemaining !== null) {
      remaining = crRes.rateLimitRemaining;
    }
    if (crRes.status >= 400 || !crRes.data?.check_runs) continue;
    const isReviewBlock = crRes.data.check_runs.some((cr) => {
      const title = cr.output?.title ?? "";
      return (
        cr.app?.id === GITHUB_ACTIONS_APP_ID &&
        title.includes("[BLOCKED:REVIEW]") &&
        title.includes(`[sig:${filesSig}]`)
      );
    });
    if (isReviewBlock) rounds += 1;
  }

  return { rounds, rateLimited, inspectedShas };
}

/**
 * Publishes a Check Run and automatically falls back to Step Summary on HTTP 403
 * without changing the gate exit code.
 */
export async function publishCheckRunWith403Fallback(params: {
  ctx: GithubApiContext;
  name: string;
  headSha: string;
  conclusion: "success" | "failure" | "neutral";
  title: string;
  summary: string;
}): Promise<{ ok: boolean; downgraded403: boolean }> {
  const res = await githubRequest(params.ctx, `/repos/${params.ctx.repo}/check-runs`, {
    method: "POST",
    body: JSON.stringify({
      name: params.name,
      head_sha: params.headSha,
      status: "completed",
      conclusion: params.conclusion,
      output: {
        title: params.title,
        summary: params.summary.slice(0, 60_000),
      },
    }),
  });

  if (res.status === 403) {
    console.warn(
      msg(
        "[reddragon:report] Read-only token detected (HTTP 403); Check Run write fell back to Job Step Summary.",
        "[reddragon:report] 检测到只读 Token (HTTP 403)，Check Run 写入已自动降级至 Job Step Summary。"
      )
    );
    return { ok: false, downgraded403: true };
  }
  if (res.status >= 400) {
    console.warn(
      msg(
        `[reddragon:report] Check Run write failed (HTTP ${res.status}): ${res.message ?? ""}`,
        `[reddragon:report] Check Run 写入失败 (HTTP ${res.status}): ${res.message ?? ""}`
      )
    );
    return { ok: false, downgraded403: false };
  }
  return { ok: true, downgraded403: false };
}

/**
 * mode: solo option B confirmation executor (all 5 checks required):
 * 1. actor === approvers.solo_policy.maintainer and allow_l2_single_human_confirm === true;
 * 2. Live PR head.sha matches the 40-char SHA input (prevents TOCTOU);
 * 3. Never waive [BLOCKED:DETERMINISTIC] or [INFRA_ERROR];
 * 4. Trimmed reason has at least 8 characters;
 * 5. Writes immutable reddragon/l2-approval Check Run and optionally reruns the failed gate job.
 */
export async function executeSoloL2Confirm(params: {
  ctx: GithubApiContext;
  actor: string;
  prNumber: number;
  headSha: string;
  reason: string;
  approvers?: ApproversConfig;
  failedGateRunId?: number;
}): Promise<{ ok: boolean; message: string }> {
  const { ctx, actor, prNumber, headSha, reason, approvers, failedGateRunId } = params;
  const maintainer = approvers?.solo_policy?.maintainer;
  if (
    approvers?.mode !== "solo" ||
    !approvers.solo_policy?.allow_l2_single_human_confirm ||
    !maintainer ||
    actor !== maintainer
  ) {
    return {
      ok: false,
      message: msg(
        `Insufficient permission: only solo_policy.maintainer (@${maintainer ?? "unconfigured"}) may confirm when allow_l2_single_human_confirm=true.`,
        `权限不足：仅 solo_policy.maintainer (@${maintainer ?? "未配置"}) 可在 allow_l2_single_human_confirm=true 时确认。`
      ),
    };
  }
  if (!/^[0-9a-f]{40}$/i.test(headSha)) {
    return {
      ok: false,
      message: msg(
        "head_sha must be an exact 40-character hexadecimal commit SHA.",
        "head_sha 必须是精确的 40 位十六进制 Commit SHA。"
      ),
    };
  }
  if (reason.trim().length < 8) {
    return {
      ok: false,
      message: msg(
        "Manual confirmation reason must be at least 8 characters.",
        "人工核验理由至少需要 8 个字符。"
      ),
    };
  }

  const prRes = await githubRequest<{ head?: { sha?: string } }>(
    ctx,
    `/repos/${ctx.repo}/pulls/${prNumber}`
  );
  if (prRes.status >= 400 || prRes.data?.head?.sha !== headSha) {
    return {
      ok: false,
      message: msg(
        `PR #${prNumber} head.sha (${prRes.data?.head?.sha ?? "unknown"}) does not match input ${headSha} (TOCTOU blocked).`,
        `PR #${prNumber} 最新 head.sha (${prRes.data?.head?.sha ?? "unknown"}) 与输入 ${headSha} 不一致（TOCTOU 拦截）。`
      ),
    };
  }

  const crRes = await githubRequest<{ check_runs?: CheckRunRecord[] }>(
    ctx,
    `/repos/${ctx.repo}/commits/${headSha}/check-runs?check_name=${encodeURIComponent("RedDragon Gate")}&filter=latest&per_page=10`
  );
  const blockedByHardRule = Boolean(
    crRes.data?.check_runs?.some((cr) => {
      const title = cr.output?.title ?? "";
      return title.includes("[BLOCKED:DETERMINISTIC]") || title.includes("[INFRA_ERROR]");
    })
  );
  if (blockedByHardRule) {
    return {
      ok: false,
      message: msg(
        "Waiving deterministic blocks ([BLOCKED:DETERMINISTIC]) or infrastructure errors ([INFRA_ERROR]) is forbidden.",
        "严禁豁免确定性阻断（[BLOCKED:DETERMINISTIC]）或基础设施异常（[INFRA_ERROR]）。"
      ),
    };
  }

  const writeRes = await publishCheckRunWith403Fallback({
    ctx,
    name: "reddragon/l2-approval",
    headSha,
    conclusion: "success",
    title: `[SOLO_CONFIRMED] by @${actor}`,
    summary: msg(
      `Solo maintainer @${actor} verified and confirmed PR #${prNumber} (${headSha}).\n\nReason: ${reason.trim()}`,
      `单人维护者 @${actor} 已核验并确认 PR #${prNumber} (${headSha})。\n\n理由：${reason.trim()}`
    ),
  });
  if (!writeRes.ok) {
    return {
      ok: false,
      message: msg(
        "Failed to write reddragon/l2-approval Check Run.",
        "写入 reddragon/l2-approval Check Run 失败。"
      ),
    };
  }

  if (failedGateRunId) {
    await githubRequest(
      ctx,
      `/repos/${ctx.repo}/actions/runs/${failedGateRunId}/rerun-failed-jobs`,
      { method: "POST" }
    );
  }
  return {
    ok: true,
    message: msg(
      `Recorded [SOLO_CONFIRMED] credential (${headSha}).`,
      `已写入 [SOLO_CONFIRMED] 凭证 (${headSha})。`
    ),
  };
}

export interface PullRequestDetails {
  number: number;
  state: "open" | "closed";
  merged: boolean;
  draft: boolean;
  mergeable: boolean | null;
  mergeable_state?: string | null;
  merge_commit_sha?: string | null;
  head?: { sha?: string; ref?: string };
  base?: { sha?: string; ref?: string };
  user?: { login?: string; type?: string };
}

export type GithubMergeMethod = "merge" | "squash" | "rebase";

export type GithubMergeApiResult =
  | {
      status: "merged";
      sha: string;
      message: string;
    }
  | {
      status: "conflict";
      httpStatus: number;
      message: string;
    }
  | {
      status: "sha_mismatch";
      httpStatus: number;
      message: string;
    }
  | {
      status: "blocked";
      httpStatus: number;
      message: string;
    }
  | {
      status: "transient_error";
      httpStatus: number;
      message: string;
    };

/** Fetches live PR details from GitHub REST API (explicit timeout via githubRequest). */
export async function getGithubPullRequest(
  ctx: GithubApiContext,
  prNumber: number
): Promise<{ ok: true; pr: PullRequestDetails } | { ok: false; status: number; message: string }> {
  const res = await githubRequest<PullRequestDetails>(
    ctx,
    `/repos/${ctx.repo}/pulls/${prNumber}`
  );
  if (res.status >= 400 || !res.data) {
    return {
      ok: false,
      status: res.status,
      message: res.message ?? `HTTP ${res.status}`,
    };
  }
  return { ok: true, pr: res.data };
}

/**
 * Merges a GitHub PR with mandatory atomic head SHA pinning.
 * Classifies HTTP outcomes so callers can distinguish retryable errors,
 * conflicts/rule blocks (rework), and permanent auth/config errors (escalate).
 */
export async function mergeGithubPullRequest(params: {
  ctx: GithubApiContext;
  prNumber: number;
  expectedHeadSha: string;
  mergeMethod?: GithubMergeMethod;
  commitTitle?: string;
  commitMessage?: string;
}): Promise<GithubMergeApiResult> {
  const { ctx, prNumber, expectedHeadSha, mergeMethod = "squash", commitTitle, commitMessage } =
    params;
  if (!/^[0-9a-f]{40}$/i.test(expectedHeadSha)) {
    return {
      status: "blocked",
      httpStatus: 400,
      message: msg(
        "expectedHeadSha must be an exact 40-character hexadecimal commit SHA.",
        "expectedHeadSha 必须是精确的 40 位十六进制 Commit SHA。"
      ),
    };
  }

  let res: GithubResponse<{ sha?: string; merged?: boolean; message?: string }>;
  try {
    res = await githubRequest<{ sha?: string; merged?: boolean; message?: string }>(
      ctx,
      `/repos/${ctx.repo}/pulls/${prNumber}/merge`,
      {
        method: "PUT",
        body: JSON.stringify({
          sha: expectedHeadSha,
          merge_method: mergeMethod,
          ...(commitTitle ? { commit_title: commitTitle } : {}),
          ...(commitMessage ? { commit_message: commitMessage } : {}),
        }),
      }
    );
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return {
      status: "transient_error",
      httpStatus: 0,
      message: detail,
    };
  }

  if (res.status >= 200 && res.status < 300 && res.data?.merged) {
    return {
      status: "merged",
      sha: res.data.sha ?? "",
      message: res.data.message ?? "Pull Request successfully merged",
    };
  }

  const message = res.message ?? `HTTP ${res.status}`;
  if (res.status === 409) {
    const lower = message.toLowerCase();
    if (lower.includes("head branch was modified") || lower.includes("sha")) {
      return { status: "sha_mismatch", httpStatus: 409, message };
    }
    return { status: "conflict", httpStatus: 409, message };
  }
  if (res.status === 405) {
    return { status: "conflict", httpStatus: 405, message };
  }
  if (res.status === 429 || res.status >= 500) {
    return { status: "transient_error", httpStatus: res.status, message };
  }
  return { status: "blocked", httpStatus: res.status, message };
}

/** Default zero-infra HitlProvider implementation writing to Step Summary and console logs. */
export class GithubPrHitlProvider implements HitlProvider {
  readonly name = "github-pr" as const;

  constructor(private readonly opts: { summaryPath?: string } = {}) {}

  async sendEscalationCard(payload: EscalationCardPayload): Promise<void> {
    await this.notify(payload);
  }

  async notify(payload: EscalationCardPayload): Promise<void> {
    const md = [
      `### [RedDragon][${payload.riskLevel}] ${payload.trigger} · ${payload.taskId}`,
      payload.headSha ? msg(`- Commit: \`${payload.headSha}\``, `- 绑定提交：\`${payload.headSha}\``) : "",
      msg(`- Summary: ${payload.summary}`, `- 摘要：${payload.summary}`),
      ...payload.details.map((d) => `- ${d}`),
    ]
      .filter(Boolean)
      .join("\n");
    writeGithubStepSummary(md, this.opts.summaryPath);
    console.log(`[github-pr:hitl] ${payload.trigger} | ${payload.taskId} | ${payload.summary}`);
  }
}
