import { msg } from "../i18n.js";
import type { GateMode, ModelPolicyMode, RiskPolicyConfig, SecurityPolicyConfig } from "../types.js";

const GATE_RANK: Record<GateMode, number> = { off: 0, observe: 1, enforce: 2 };

function normalizeHostList(list: readonly string[] | undefined): Set<string> {
  return new Set((list ?? []).map((h) => h.trim().toLowerCase()).filter(Boolean));
}

export interface PolicyWeakeningItem {
  field: string;
  before: string;
  after: string;
  message: string;
}

/**
 * Policy Diff Guard:
 * When a PR modifies .reddragon/** or policies/**, compares base and head effective configs
 * and surfaces every security relaxation so reviewers see the exact risk list before merge.
 */
export function detectPolicyWeakening(params: {
  baseRisk: RiskPolicyConfig;
  headRisk: RiskPolicyConfig;
  baseSecurity: SecurityPolicyConfig;
  headSecurity: SecurityPolicyConfig;
}): PolicyWeakeningItem[] {
  const { baseRisk, headRisk, baseSecurity, headSecurity } = params;
  const items: PolicyWeakeningItem[] = [];

  // 1. Removed protected path rules.
  const headProtected = new Set(headRisk.trusted_policy_origin.protected_files);
  for (const p of baseRisk.trusted_policy_origin.protected_files) {
    if (!headProtected.has(p)) {
      items.push({
        field: "trusted_policy_origin.protected_files",
        before: p,
        after: msg("(removed)", "(已移除)"),
        message: msg(`Removed protected path rule: ${p}`, `移除了受保护路径规则: ${p}`),
      });
    }
  }

  // 2. Removed L2 high-risk path rules.
  const headL2 = new Set(headRisk.path_rules.L2);
  for (const p of baseRisk.path_rules.L2) {
    if (!headL2.has(p)) {
      items.push({
        field: "path_rules.L2",
        before: p,
        after: msg("(removed)", "(已移除)"),
        message: msg(`Removed L2 high-risk path rule: ${p}`, `移除了 L2 高风险路径规则: ${p}`),
      });
    }
  }

  // 3. Downgraded gate modes.
  for (const key of Object.keys(baseRisk.gate_modes) as Array<keyof RiskPolicyConfig["gate_modes"]>) {
    const b = baseRisk.gate_modes[key];
    const h = headRisk.gate_modes[key];
    if (GATE_RANK[h] < GATE_RANK[b]) {
      items.push({
        field: `gate_modes.${key}`,
        before: b,
        after: h,
        message: msg(`Gate ${key} downgraded from ${b} to ${h}`, `门禁 ${key} 从 ${b} 降级为 ${h}`),
      });
    }
  }

  // 4. Relaxed risk-level thresholds.
  for (const lvl of ["L0", "L1", "L2"] as const) {
    const b = baseRisk.levels[lvl];
    const h = headRisk.levels[lvl];
    if (h.required_human_approvals < b.required_human_approvals) {
      items.push({
        field: `levels.${lvl}.required_human_approvals`,
        before: String(b.required_human_approvals),
        after: String(h.required_human_approvals),
        message: msg(
          `${lvl} required approvals reduced from ${b.required_human_approvals} to ${h.required_human_approvals}`,
          `${lvl} 审批人数从 ${b.required_human_approvals} 减少到 ${h.required_human_approvals}`
        ),
      });
    }
    if (b.require_heterogeneous_security_review && !h.require_heterogeneous_security_review) {
      items.push({
        field: `levels.${lvl}.require_heterogeneous_security_review`,
        before: "true",
        after: "false",
        message: msg(
          `${lvl} disabled heterogeneous security review`,
          `${lvl} 关闭了异构安全评审要求`
        ),
      });
    }
    if (b.require_trusted_author && !h.require_trusted_author) {
      items.push({
        field: `levels.${lvl}.require_trusted_author`,
        before: "true",
        after: "false",
        message: msg(
          `${lvl} disabled trusted-author requirement`,
          `${lvl} 关闭了可信作者要求`
        ),
      });
    }
  }

  // 5. Anti-tamper relaxations.
  if (baseRisk.anti_tamper.block_test_file_deletion && !headRisk.anti_tamper.block_test_file_deletion) {
    items.push({
      field: "anti_tamper.block_test_file_deletion",
      before: "true",
      after: "false",
      message: msg(
        "Disabled protection against test file deletion",
        "关闭了禁止删除测试文件防线"
      ),
    });
  }
  if (headRisk.anti_tamper.max_coverage_drop_percent > baseRisk.anti_tamper.max_coverage_drop_percent) {
    items.push({
      field: "anti_tamper.max_coverage_drop_percent",
      before: String(baseRisk.anti_tamper.max_coverage_drop_percent),
      after: String(headRisk.anti_tamper.max_coverage_drop_percent),
      message: msg(
        `Max coverage-drop tolerance relaxed from ${baseRisk.anti_tamper.max_coverage_drop_percent}% to ${headRisk.anti_tamper.max_coverage_drop_percent}%`,
        `覆盖率骤降容忍阈值从 ${baseRisk.anti_tamper.max_coverage_drop_percent}% 放宽至 ${headRisk.anti_tamper.max_coverage_drop_percent}%`
      ),
    });
  }

  // 5b. Expanded trusted author allowlists (users / teams / allow_bots).
  const baseUsers = new Set(baseRisk.trusted_authors.users ?? []);
  for (const u of headRisk.trusted_authors.users ?? []) {
    if (!baseUsers.has(u)) {
      items.push({
        field: "trusted_authors.users",
        before: msg("(absent)", "(未包含)"),
        after: u,
        message: msg(`Added trusted author user: ${u}`, `新增可信作者账号: ${u}`),
      });
    }
  }
  const baseTeams = new Set(baseRisk.trusted_authors.teams ?? []);
  for (const t of headRisk.trusted_authors.teams ?? []) {
    if (!baseTeams.has(t)) {
      items.push({
        field: "trusted_authors.teams",
        before: msg("(absent)", "(未包含)"),
        after: t,
        message: msg(`Added trusted author team: ${t}`, `新增可信作者团队: ${t}`),
      });
    }
  }
  const baseBots = new Set(baseRisk.trusted_authors.allow_bots ?? []);
  for (const b of headRisk.trusted_authors.allow_bots ?? []) {
    if (!baseBots.has(b)) {
      items.push({
        field: "trusted_authors.allow_bots",
        before: msg("(absent)", "(未包含)"),
        after: b,
        message: msg(`Added trusted bot account (high risk): ${b}`, `新增可信 Bot 账号（高危）: ${b}`),
      });
    }
  }

  // 6. Data residency and model policy relaxations.
  if (baseSecurity.data_residency.enforce_no_cross_border && !headSecurity.data_residency.enforce_no_cross_border) {
    items.push({
      field: "data_residency.enforce_no_cross_border",
      before: "true",
      after: "false",
      message: msg(
        "Disabled mandatory no-cross-border data residency constraint",
        "关闭了强制数据不出境约束"
      ),
    });
  }
  const baseMode: ModelPolicyMode = baseSecurity.model_policy?.mode ?? "strict_id";
  const headMode: ModelPolicyMode = headSecurity.model_policy?.mode ?? "strict_id";
  if (baseMode === "loopback_only" && headMode !== "loopback_only") {
    items.push({
      field: "model_policy.mode",
      before: baseMode,
      after: headMode,
      message: msg(
        `Model policy relaxed away from loopback_only to ${headMode}`,
        `模型策略从本机回环 loopback_only 放宽/切离至 ${headMode}`
      ),
    });
  } else if (baseMode === "strict_id" && headMode !== "strict_id") {
    items.push({
      field: "model_policy.mode",
      before: baseMode,
      after: headMode,
      message: msg(
        `Model policy downgraded from strict_id to ${headMode}`,
        `模型策略从逐 ID 锁死 strict_id 降级为 ${headMode}`
      ),
    });
  }

  // 6b. Added allowed egress endpoint hosts or loopback hosts.
  const baseEndpointHosts = normalizeHostList(baseSecurity.model_policy?.allowed_endpoint_hosts);
  for (const host of normalizeHostList(headSecurity.model_policy?.allowed_endpoint_hosts)) {
    if (!baseEndpointHosts.has(host)) {
      items.push({
        field: "model_policy.allowed_endpoint_hosts",
        before: msg("(absent)", "(未包含)"),
        after: host,
        message: msg(`Added allowed model egress host: ${host}`, `新增允许的模型出口域名: ${host}`),
      });
    }
  }
  const baseLoopbackHosts = normalizeHostList(baseSecurity.model_policy?.loopback_hosts);
  for (const host of normalizeHostList(headSecurity.model_policy?.loopback_hosts)) {
    if (!baseLoopbackHosts.has(host)) {
      items.push({
        field: "model_policy.loopback_hosts",
        before: msg("(absent)", "(未包含)"),
        after: host,
        message: msg(`Added allowed loopback host: ${host}`, `新增允许的回环主机: ${host}`),
      });
    }
  }

  // 6c. Expanded trigger author associations.
  const baseAssoc = new Set(baseSecurity.trigger_auth?.allowed_author_associations ?? []);
  for (const assoc of headSecurity.trigger_auth?.allowed_author_associations ?? []) {
    if (!baseAssoc.has(assoc)) {
      items.push({
        field: "trigger_auth.allowed_author_associations",
        before: msg("(absent)", "(未包含)"),
        after: assoc,
        message: msg(
          `Expanded allowed trigger author association: ${assoc}`,
          `扩大了可信触发者/作者关联权限: ${assoc}`
        ),
      });
    }
  }

  // 6d. Added global_zdr models, relaxed residency tiers, or removed zero_data_retention: true.
  const baseModelMap = new Map(baseSecurity.allowed_models.map((m) => [m.id, m]));
  for (const m of headSecurity.allowed_models) {
    const prev = baseModelMap.get(m.id);
    if (!prev && m.residency === "global_zdr") {
      items.push({
        field: `allowed_models.${m.id}`,
        before: msg("(absent)", "(不存在)"),
        after: `global_zdr (zdr=${String(Boolean(m.zero_data_retention))})`,
        message: msg(`Added cross-border global_zdr model: ${m.id}`, `新增跨境 global_zdr 模型: ${m.id}`),
      });
    } else if (prev) {
      if (prev.residency !== "global_zdr" && m.residency === "global_zdr") {
        items.push({
          field: `allowed_models.${m.id}.residency`,
          before: prev.residency,
          after: m.residency,
          message: msg(
            `Model ${m.id} residency relaxed from ${prev.residency} to global_zdr`,
            `模型 ${m.id} 数据驻留从 ${prev.residency} 放宽为 global_zdr`
          ),
        });
      }
      if (prev.zero_data_retention === true && m.zero_data_retention !== true) {
        items.push({
          field: `allowed_models.${m.id}.zero_data_retention`,
          before: "true",
          after: String(m.zero_data_retention ?? false),
          message: msg(
            `Model ${m.id} removed zero_data_retention: true`,
            `模型 ${m.id} 移除了零数据留存声明 zero_data_retention: true`
          ),
        });
      }
    }
  }

  return items;
}

/** Renders the pinned Policy Diff Guard warning block for Check Runs and PR summaries. */
export function formatPolicyWeakeningMarkdown(items: PolicyWeakeningItem[]): string {
  if (items.length === 0) return "";
  return [
    msg(
      "> **[Policy Diff Guard]** This PR relaxes the following security guardrails. Reviewers must confirm each item:",
      "> **[策略放宽警告 / Policy Diff Guard]** 检测到本 PR 放宽了以下安全防线，请审批人逐条确认："
    ),
    ...items.map((item) => `> - \`${item.field}\`: ${item.message} (\`${item.before}\` → \`${item.after}\`)`),
  ].join("\n");
}
