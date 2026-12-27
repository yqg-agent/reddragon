import { createHash } from "node:crypto";
import { appendFileSync } from "node:fs";
import type { ApproversConfig, EscalationCardPayload, RiskLevel } from "../types.js";
import type { HitlProvider } from "./provider.js";

/** GitHub Actions 官方 App ID（用于校验 Check Run 来源防伪造） */
export const GITHUB_ACTIONS_APP_ID = 15368;

/** 机器可解析的标准门禁退出码 */
export const GATE_EXIT_CODES = {
  PASS: 0,
  BLOCKED_DETERMINISTIC: 10,
  BLOCKED_REVIEW: 11,
  AWAITING_APPROVAL: 12,
  ESCALATED_MAX_ROUNDS: 13,
  INFRA_ERROR: 40,
} as const;

export type GateExitCode = (typeof GATE_EXIT_CODES)[keyof typeof GATE_EXIT_CODES];

/** 计算有效变更文件路径排序指纹（8 位十六进制），用于跨重开 PR 的轻量防抽奖计数 */
export function computeFilesSig(changedFiles: string[]): string {
  const sorted = [...new Set(changedFiles)].sort().join("\n");
  return createHash("sha256").update(sorted, "utf-8").digest("hex").slice(0, 8);
}

/** 构造机器可解析的 Check Run output.title */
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

/** 将完整中文门禁报告无条件追加写入 Runner 本地 GITHUB_STEP_SUMMARY（只读 Token / Fork 均 100% 可写） */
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
        // 忽略非 JSON 错误体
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
 * 零基础设施 github-pr 审批裁决：
 * - mode: team：要求独立自然人 >= requiredApprovals，且 L2 必需角色由不同人覆盖；
 * - mode: solo：允许独立 Bot 提 PR 后维护者原生 Approve，或维护者本人提 PR 后通过 workflow_dispatch 写入 [SOLO_CONFIRMED]。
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
      reason: `拉取 PR Reviews 失败 (${reviewsRes.status}): ${reviewsRes.message ?? "unknown"}`,
    };
  }

  // 每位审批人仅取最新一条非 DISMISSED 表态
  const latestByUser = new Map<string, PrReviewRecord>();
  for (const r of reviewsRes.data) {
    const login = r.user?.login;
    if (!login || r.user?.type !== "User") continue; // 禁 Bot 计票
    if (login === prAuthorLogin) continue; // 禁作者自批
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
        reason: `单人维护者 @${maintainer} 已在当前 Commit 原生批准。`,
      };
    }

    // 核验 workflow_dispatch confirm-l2 写入的不可变 Check Run 凭证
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
        ? `已检测到单人维护者 @${maintainer} 的 [SOLO_CONFIRMED] 不可变凭证。`
        : `等待单人维护者 @${maintainer ?? "(未配置)"} 审批或触发 confirm-l2（head_sha: ${headSha}）。`,
    };
  }

  // team 模式：严格要求不同自然人分别覆盖必需角色（即使一人兼任两角色也只能算一票）
  const roleMap = approvers?.roles ?? {};
  const availableUsers = new Set(validApprovers);
  const coveredRoles: string[] = [];
  const missingRoles: string[] = [];

  if (requiredApprovals > 1 && requiredRoles.length > 0) {
    // 使用简单回溯匹配检验是否存在“不同自然人 → 必需角色”的单射分配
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
      ? `已收齐 ${validApprovers.length}/${Math.max(1, requiredApprovals)} 位独立审批人且必需角色已覆盖。`
      : `当前有效审批 ${validApprovers.length}/${Math.max(1, requiredApprovals)}${missingRoles.length > 0 ? `，缺少角色 [${missingRoles.join(", ")}]` : ""}。`,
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
  // 若顺序贪心未全匹配，尝试更优排列（最多 2-3 个角色规模很小）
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
 * 使用真实 GitHub REST API 调用链统计 reviewFixRounds：
 * 1. GET /repos/{owner}/{repo}/actions/workflows/{workflow_id}/runs?event=pull_request&status=completed&per_page=30
 * 2. 内存过滤同作者或同 PR 且 conclusion === "failure"，按 head_sha 去重最多 10 个
 * 3. 逐个查 GET /repos/{owner}/{repo}/commits/{sha}/check-runs（控 x-ratelimit-remaining >= 100）
 * 仅计数 app.id === 15368 且标题同时匹配 [BLOCKED:REVIEW] 与 [sig:<filesSig>] 的独立 SHA。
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
 * 写入 Check Run（遇 HTTP 403 自动降级至 Step Summary，绝不改变门禁退出码）。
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
    console.warn("[reddragon:report] 检测到只读 Token (HTTP 403)，Check Run 写入已自动降级至 Job Step Summary。");
    return { ok: false, downgraded403: true };
  }
  if (res.status >= 400) {
    console.warn(`[reddragon:report] Check Run 写入失败 (HTTP ${res.status}): ${res.message ?? ""}`);
    return { ok: false, downgraded403: false };
  }
  return { ok: true, downgraded403: false };
}

/**
 * mode: solo 方案 B 确认执行器（5 条硬校验缺一不可）：
 * 1. actor === approvers.solo_policy.maintainer 且 allow_l2_single_human_confirm === true；
 * 2. 实时查询 PR 当前 head.sha 与输入的 40 位 SHA 全等（防 TOCTOU）；
 * 3. 禁止豁免 [BLOCKED:DETERMINISTIC] 与 [INFRA_ERROR]；
 * 4. reason 去除空白后至少 8 个字符；
 * 5. 写入不可变 reddragon/l2-approval Check Run 并触发最近失败 gate Run 重跑。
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
      message: `权限不足：仅 solo_policy.maintainer (@${maintainer ?? "未配置"}) 可在 allow_l2_single_human_confirm=true 时确认。`,
    };
  }
  if (!/^[0-9a-f]{40}$/i.test(headSha)) {
    return { ok: false, message: "head_sha 必须是精确的 40 位十六进制 Commit SHA。" };
  }
  if (reason.trim().length < 8) {
    return { ok: false, message: "人工核验理由至少需要 8 个字符。" };
  }

  const prRes = await githubRequest<{ head?: { sha?: string } }>(
    ctx,
    `/repos/${ctx.repo}/pulls/${prNumber}`
  );
  if (prRes.status >= 400 || prRes.data?.head?.sha !== headSha) {
    return {
      ok: false,
      message: `PR #${prNumber} 最新 head.sha (${prRes.data?.head?.sha ?? "unknown"}) 与输入 ${headSha} 不一致（TOCTOU 拦截）。`,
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
      message: "严禁豁免确定性阻断（[BLOCKED:DETERMINISTIC]）或基础设施异常（[INFRA_ERROR]）。",
    };
  }

  const writeRes = await publishCheckRunWith403Fallback({
    ctx,
    name: "reddragon/l2-approval",
    headSha,
    conclusion: "success",
    title: `[SOLO_CONFIRMED] by @${actor}`,
    summary: `单人维护者 @${actor} 已核验并确认 PR #${prNumber} (${headSha})。\n\n理由：${reason.trim()}`,
  });
  if (!writeRes.ok) {
    return { ok: false, message: "写入 reddragon/l2-approval Check Run 失败。" };
  }

  if (failedGateRunId) {
    await githubRequest(
      ctx,
      `/repos/${ctx.repo}/actions/runs/${failedGateRunId}/rerun-failed-jobs`,
      { method: "POST" }
    );
  }
  return { ok: true, message: `已写入 [SOLO_CONFIRMED] 凭证 (${headSha})。` };
}

/** HitlProvider 默认零基础设施实现：将审批/升级通知写入 Step Summary 与控制台日志 */
export class GithubPrHitlProvider implements HitlProvider {
  readonly name = "github-pr" as const;

  constructor(private readonly opts: { summaryPath?: string } = {}) {}

  async sendEscalationCard(payload: EscalationCardPayload): Promise<void> {
    await this.notify(payload);
  }

  async notify(payload: EscalationCardPayload): Promise<void> {
    const md = [
      `### [RedDragon][${payload.riskLevel}] ${payload.trigger} · ${payload.taskId}`,
      payload.headSha ? `- 绑定提交：\`${payload.headSha}\`` : "",
      `- 摘要：${payload.summary}`,
      ...payload.details.map((d) => `- ${d}`),
    ]
      .filter(Boolean)
      .join("\n");
    writeGithubStepSummary(md, this.opts.summaryPath);
    console.log(`[github-pr:hitl] ${payload.trigger} | ${payload.taskId} | ${payload.summary}`);
  }
}
