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
 * Policy Diff Guard：
 * 当 PR 涉及 .reddragon/** 或 policies/** 时，对比 base 与 head 两份生效配置，
 * 显式列出任何“放宽/降级”的安全项，强制审批人在合并前看到风险清单。
 */
export function detectPolicyWeakening(params: {
  baseRisk: RiskPolicyConfig;
  headRisk: RiskPolicyConfig;
  baseSecurity: SecurityPolicyConfig;
  headSecurity: SecurityPolicyConfig;
}): PolicyWeakeningItem[] {
  const { baseRisk, headRisk, baseSecurity, headSecurity } = params;
  const items: PolicyWeakeningItem[] = [];

  // 1. 删除受保护路径
  const headProtected = new Set(headRisk.trusted_policy_origin.protected_files);
  for (const p of baseRisk.trusted_policy_origin.protected_files) {
    if (!headProtected.has(p)) {
      items.push({
        field: "trusted_policy_origin.protected_files",
        before: p,
        after: "(已移除)",
        message: `移除了受保护路径规则: ${p}`,
      });
    }
  }

  // 2. 删除 L2 风险路径
  const headL2 = new Set(headRisk.path_rules.L2);
  for (const p of baseRisk.path_rules.L2) {
    if (!headL2.has(p)) {
      items.push({
        field: "path_rules.L2",
        before: p,
        after: "(已移除)",
        message: `移除了 L2 高风险路径规则: ${p}`,
      });
    }
  }

  // 3. 门禁三态开关降级
  for (const key of Object.keys(baseRisk.gate_modes) as Array<keyof RiskPolicyConfig["gate_modes"]>) {
    const b = baseRisk.gate_modes[key];
    const h = headRisk.gate_modes[key];
    if (GATE_RANK[h] < GATE_RANK[b]) {
      items.push({
        field: `gate_modes.${key}`,
        before: b,
        after: h,
        message: `门禁 ${key} 从 ${b} 降级为 ${h}`,
      });
    }
  }

  // 4. 风险等级阈值放宽
  for (const lvl of ["L0", "L1", "L2"] as const) {
    const b = baseRisk.levels[lvl];
    const h = headRisk.levels[lvl];
    if (h.required_human_approvals < b.required_human_approvals) {
      items.push({
        field: `levels.${lvl}.required_human_approvals`,
        before: String(b.required_human_approvals),
        after: String(h.required_human_approvals),
        message: `${lvl} 审批人数从 ${b.required_human_approvals} 减少到 ${h.required_human_approvals}`,
      });
    }
    if (b.require_heterogeneous_security_review && !h.require_heterogeneous_security_review) {
      items.push({
        field: `levels.${lvl}.require_heterogeneous_security_review`,
        before: "true",
        after: "false",
        message: `${lvl} 关闭了异构安全评审要求`,
      });
    }
    if (b.require_trusted_author && !h.require_trusted_author) {
      items.push({
        field: `levels.${lvl}.require_trusted_author`,
        before: "true",
        after: "false",
        message: `${lvl} 关闭了可信作者要求`,
      });
    }
  }

  // 5. 防作弊放宽
  if (baseRisk.anti_tamper.block_test_file_deletion && !headRisk.anti_tamper.block_test_file_deletion) {
    items.push({
      field: "anti_tamper.block_test_file_deletion",
      before: "true",
      after: "false",
      message: "关闭了禁止删除测试文件防线",
    });
  }
  if (headRisk.anti_tamper.max_coverage_drop_percent > baseRisk.anti_tamper.max_coverage_drop_percent) {
    items.push({
      field: "anti_tamper.max_coverage_drop_percent",
      before: String(baseRisk.anti_tamper.max_coverage_drop_percent),
      after: String(headRisk.anti_tamper.max_coverage_drop_percent),
      message: `覆盖率骤降容忍阈值从 ${baseRisk.anti_tamper.max_coverage_drop_percent}% 放宽至 ${headRisk.anti_tamper.max_coverage_drop_percent}%`,
    });
  }

  // 5b. 扩大可信作者名单（users / teams / allow_bots）
  const baseUsers = new Set(baseRisk.trusted_authors.users ?? []);
  for (const u of headRisk.trusted_authors.users ?? []) {
    if (!baseUsers.has(u)) {
      items.push({
        field: "trusted_authors.users",
        before: "(未包含)",
        after: u,
        message: `新增可信作者账号: ${u}`,
      });
    }
  }
  const baseTeams = new Set(baseRisk.trusted_authors.teams ?? []);
  for (const t of headRisk.trusted_authors.teams ?? []) {
    if (!baseTeams.has(t)) {
      items.push({
        field: "trusted_authors.teams",
        before: "(未包含)",
        after: t,
        message: `新增可信作者团队: ${t}`,
      });
    }
  }
  const baseBots = new Set(baseRisk.trusted_authors.allow_bots ?? []);
  for (const b of headRisk.trusted_authors.allow_bots ?? []) {
    if (!baseBots.has(b)) {
      items.push({
        field: "trusted_authors.allow_bots",
        before: "(未包含)",
        after: b,
        message: `新增可信 Bot 账号（高危）: ${b}`,
      });
    }
  }

  // 6. 数据驻留与模型策略降级
  if (baseSecurity.data_residency.enforce_no_cross_border && !headSecurity.data_residency.enforce_no_cross_border) {
    items.push({
      field: "data_residency.enforce_no_cross_border",
      before: "true",
      after: "false",
      message: "关闭了强制数据不出境约束",
    });
  }
  const baseMode: ModelPolicyMode = baseSecurity.model_policy?.mode ?? "strict_id";
  const headMode: ModelPolicyMode = headSecurity.model_policy?.mode ?? "strict_id";
  if (baseMode === "loopback_only" && headMode !== "loopback_only") {
    items.push({
      field: "model_policy.mode",
      before: baseMode,
      after: headMode,
      message: `模型策略从本机回环 loopback_only 放宽/切离至 ${headMode}`,
    });
  } else if (baseMode === "strict_id" && headMode !== "strict_id") {
    items.push({
      field: "model_policy.mode",
      before: baseMode,
      after: headMode,
      message: `模型策略从逐 ID 锁死 strict_id 降级为 ${headMode}`,
    });
  }

  // 6b. 新增允许的出口域名或回环主机
  const baseEndpointHosts = normalizeHostList(baseSecurity.model_policy?.allowed_endpoint_hosts);
  for (const host of normalizeHostList(headSecurity.model_policy?.allowed_endpoint_hosts)) {
    if (!baseEndpointHosts.has(host)) {
      items.push({
        field: "model_policy.allowed_endpoint_hosts",
        before: "(未包含)",
        after: host,
        message: `新增允许的模型出口域名: ${host}`,
      });
    }
  }
  const baseLoopbackHosts = normalizeHostList(baseSecurity.model_policy?.loopback_hosts);
  for (const host of normalizeHostList(headSecurity.model_policy?.loopback_hosts)) {
    if (!baseLoopbackHosts.has(host)) {
      items.push({
        field: "model_policy.loopback_hosts",
        before: "(未包含)",
        after: host,
        message: `新增允许的回环主机: ${host}`,
      });
    }
  }

  // 6c. 触发器授权范围扩大
  const baseAssoc = new Set(baseSecurity.trigger_auth?.allowed_author_associations ?? []);
  for (const assoc of headSecurity.trigger_auth?.allowed_author_associations ?? []) {
    if (!baseAssoc.has(assoc)) {
      items.push({
        field: "trigger_auth.allowed_author_associations",
        before: "(未包含)",
        after: assoc,
        message: `扩大了可信触发者/作者关联权限: ${assoc}`,
      });
    }
  }

  // 6d. allowed_models 新增 global_zdr、放宽驻留层级或去除 zero_data_retention: true
  const baseModelMap = new Map(baseSecurity.allowed_models.map((m) => [m.id, m]));
  for (const m of headSecurity.allowed_models) {
    const prev = baseModelMap.get(m.id);
    if (!prev && m.residency === "global_zdr") {
      items.push({
        field: `allowed_models.${m.id}`,
        before: "(不存在)",
        after: `global_zdr (zdr=${String(Boolean(m.zero_data_retention))})`,
        message: `新增跨境 global_zdr 模型: ${m.id}`,
      });
    } else if (prev) {
      if (prev.residency !== "global_zdr" && m.residency === "global_zdr") {
        items.push({
          field: `allowed_models.${m.id}.residency`,
          before: prev.residency,
          after: m.residency,
          message: `模型 ${m.id} 数据驻留从 ${prev.residency} 放宽为 global_zdr`,
        });
      }
      if (prev.zero_data_retention === true && m.zero_data_retention !== true) {
        items.push({
          field: `allowed_models.${m.id}.zero_data_retention`,
          before: "true",
          after: String(m.zero_data_retention ?? false),
          message: `模型 ${m.id} 移除了零数据留存声明 zero_data_retention: true`,
        });
      }
    }
  }

  return items;
}

/** 渲染用于在 Check Run 与 PR 摘要顶部置顶显示的中文策略放宽告警块 */
export function formatPolicyWeakeningMarkdown(items: PolicyWeakeningItem[]): string {
  if (items.length === 0) return "";
  return [
    "> **[策略放宽警告 / Policy Diff Guard]** 检测到本 PR 放宽了以下安全防线，请审批人逐条确认：",
    ...items.map((item) => `> - \`${item.field}\`：${item.message}（\`${item.before}\` → \`${item.after}\`）`),
  ].join("\n");
}
