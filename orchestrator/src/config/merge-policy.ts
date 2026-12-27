import type {
  GateMode,
  ModelPolicyMode,
  RiskPolicyConfig,
  SecurityPolicyConfig,
} from "../types.js";

/** Layer 0 引擎硬不变量：无论任何 Preset 或业务配置都绝不允许移除的基础受保护路径 */
export const LAYER0_PROTECTED_FILES = [
  "CODEOWNERS",
  ".github/workflows/**",
  ".reddragon/**",
  "policies/**",
  "skills/verify/**",
  "AGENTS.md",
  "REVIEW.md",
] as const;

export interface SecurityFloor {
  model_policy_mode?: ModelPolicyMode;
  enforce_no_cross_border?: boolean;
  require_heterogeneous_security_review?: boolean;
  require_trusted_author_for_l0?: boolean;
  block_test_file_deletion?: boolean;
  protected_files?: string[];
  block_test_skip_patterns?: string[];
  blocked_domains?: string[];
  required_human_approvals?: { L0?: number; L1?: number; L2?: number };
  max_changed_files?: { L0?: number; L1?: number; L2?: number };
  max_changed_lines?: { L0?: number; L1?: number; L2?: number };
  max_coverage_drop_percent?: number;
  gate_modes?: Partial<RiskPolicyConfig["gate_modes"]>;
  allowed_endpoint_hosts?: string[];
  loopback_hosts?: string[];
}

const GATE_MODE_RANK: Record<GateMode, number> = {
  off: 0,
  observe: 1,
  enforce: 2,
};

/** model_policy_mode 单调强度序关系：loopback_only / endpoint_and_prefix < strict_id */
const MODEL_POLICY_RANK: Record<ModelPolicyMode, number> = {
  loopback_only: 1,
  endpoint_and_prefix: 1,
  strict_id: 2,
};

function maxGateMode(a: GateMode, b?: GateMode): GateMode {
  if (!b) return a;
  return GATE_MODE_RANK[a] >= GATE_MODE_RANK[b] ? a : b;
}

function maxModelPolicyMode(a: ModelPolicyMode, b?: ModelPolicyMode): ModelPolicyMode {
  if (!b) return a;
  return MODEL_POLICY_RANK[a] >= MODEL_POLICY_RANK[b] ? a : b;
}

function unionStrings(...lists: Array<readonly string[] | undefined>): string[] {
  return Array.from(new Set(lists.flatMap((list) => list ?? [])));
}

function minNullable(a: number | null, b?: number): number | null {
  if (b === undefined) return a;
  if (a === null) return b;
  return Math.min(a, b);
}

/**
 * 单调不可降级风险策略合并算子：
 * 顺序为 Layer 0 → Locked Floor → Preset 底线 → 仓库主干策略。
 * 为什么不用普通 deepMerge：安全字段必须满足单调性（只能收紧不能放宽），
 * 防止下游配置意外删掉 protected_files、把 enforce 降成 off 或调高覆盖率容忍度。
 */
export function mergeRiskPolicyMonotonic(
  repoPolicy: RiskPolicyConfig,
  floors: SecurityFloor[]
): { policy: RiskPolicyConfig; clampedWarnings: string[] } {
  const clampedWarnings: string[] = [];
  const merged: RiskPolicyConfig = structuredClone(repoPolicy);

  // Layer 0 强制并入受保护路径
  merged.trusted_policy_origin.protected_files = unionStrings(
    LAYER0_PROTECTED_FILES,
    merged.trusted_policy_origin.protected_files
  );

  for (const floor of floors) {
    // 1. 保护名单与拦截模式：并集（∪）
    merged.trusted_policy_origin.protected_files = unionStrings(
      merged.trusted_policy_origin.protected_files,
      floor.protected_files
    );
    merged.anti_tamper.block_test_skip_patterns = unionStrings(
      merged.anti_tamper.block_test_skip_patterns,
      floor.block_test_skip_patterns
    );

    // 2. 三态门禁开关：max()（off < observe < enforce）
    if (floor.gate_modes) {
      for (const key of Object.keys(floor.gate_modes) as Array<keyof RiskPolicyConfig["gate_modes"]>) {
        const floorVal = floor.gate_modes[key];
        const curVal = merged.gate_modes[key];
        const nextVal = maxGateMode(curVal, floorVal);
        if (nextVal !== curVal) {
          clampedWarnings.push(`gate_modes.${key} 被底线策略收紧：${curVal} -> ${nextVal}`);
        }
        merged.gate_modes[key] = nextVal;
      }
    }

    // 3. 布尔开关：逻辑或（||）
    if (floor.block_test_file_deletion && !merged.anti_tamper.block_test_file_deletion) {
      clampedWarnings.push("anti_tamper.block_test_file_deletion 被底线策略强制开启");
      merged.anti_tamper.block_test_file_deletion = true;
    }
    if (floor.require_trusted_author_for_l0 && !merged.levels.L0.require_trusted_author) {
      clampedWarnings.push("levels.L0.require_trusted_author 被底线策略强制开启");
      merged.levels.L0.require_trusted_author = true;
    }
    if (floor.require_heterogeneous_security_review) {
      for (const lvl of ["L1", "L2"] as const) {
        if (!merged.levels[lvl].require_heterogeneous_security_review) {
          clampedWarnings.push(`levels.${lvl}.require_heterogeneous_security_review 被底线策略强制开启`);
          merged.levels[lvl].require_heterogeneous_security_review = true;
        }
      }
    }

    // 4. 数值阈值：审批人数 max()，规模与覆盖率容忍度 min()
    for (const lvl of ["L0", "L1", "L2"] as const) {
      const reqMin = floor.required_human_approvals?.[lvl];
      if (reqMin !== undefined && merged.levels[lvl].required_human_approvals < reqMin) {
        clampedWarnings.push(
          `levels.${lvl}.required_human_approvals 被底线策略收紧：${merged.levels[lvl].required_human_approvals} -> ${reqMin}`
        );
        merged.levels[lvl].required_human_approvals = reqMin;
      }
      const maxFiles = minNullable(merged.levels[lvl].max_changed_files, floor.max_changed_files?.[lvl]);
      if (maxFiles !== merged.levels[lvl].max_changed_files) {
        clampedWarnings.push(
          `levels.${lvl}.max_changed_files 被底线策略收紧：${String(merged.levels[lvl].max_changed_files)} -> ${String(maxFiles)}`
        );
        merged.levels[lvl].max_changed_files = maxFiles;
      }
      const maxLines = minNullable(merged.levels[lvl].max_changed_lines, floor.max_changed_lines?.[lvl]);
      if (maxLines !== merged.levels[lvl].max_changed_lines) {
        clampedWarnings.push(
          `levels.${lvl}.max_changed_lines 被底线策略收紧：${String(merged.levels[lvl].max_changed_lines)} -> ${String(maxLines)}`
        );
        merged.levels[lvl].max_changed_lines = maxLines;
      }
    }

    if (
      floor.max_coverage_drop_percent !== undefined &&
      merged.anti_tamper.max_coverage_drop_percent > floor.max_coverage_drop_percent
    ) {
      clampedWarnings.push(
        `anti_tamper.max_coverage_drop_percent 被底线策略收紧：${merged.anti_tamper.max_coverage_drop_percent} -> ${floor.max_coverage_drop_percent}`
      );
      merged.anti_tamper.max_coverage_drop_percent = floor.max_coverage_drop_percent;
    }
  }

  return { policy: merged, clampedWarnings };
}

/**
 * 单调不可降级安全策略合并算子：
 * 保护 enforce_no_cross_border 与 model_policy.mode 不被业务配置悄悄降级。
 */
export function mergeSecurityPolicyMonotonic(
  repoPolicy: SecurityPolicyConfig,
  floors: SecurityFloor[]
): { policy: SecurityPolicyConfig; clampedWarnings: string[] } {
  const clampedWarnings: string[] = [];
  const merged: SecurityPolicyConfig = structuredClone(repoPolicy);

  for (const floor of floors) {
    if (floor.enforce_no_cross_border && !merged.data_residency.enforce_no_cross_border) {
      clampedWarnings.push("data_residency.enforce_no_cross_border 被底线策略强制开启");
      merged.data_residency.enforce_no_cross_border = true;
    }

    if (floor.model_policy_mode) {
      const currentMode: ModelPolicyMode = merged.model_policy?.mode ?? "strict_id";
      const nextMode = maxModelPolicyMode(currentMode, floor.model_policy_mode);
      if (nextMode !== currentMode) {
        clampedWarnings.push(`model_policy.mode 被底线策略收紧：${currentMode} -> ${nextMode}`);
      }
      merged.model_policy = {
        mode: nextMode,
        allowed_endpoint_hosts:
          merged.model_policy?.allowed_endpoint_hosts ?? floor.allowed_endpoint_hosts ?? [],
        provider_family_prefixes: merged.model_policy?.provider_family_prefixes ?? {},
        loopback_hosts: merged.model_policy?.loopback_hosts ?? floor.loopback_hosts ?? [
          "127.0.0.1",
          "localhost",
          "host.docker.internal",
        ],
      };
    } else if (merged.model_policy) {
      if (!merged.model_policy.allowed_endpoint_hosts && floor.allowed_endpoint_hosts) {
        merged.model_policy.allowed_endpoint_hosts = [...floor.allowed_endpoint_hosts];
      }
      if (!merged.model_policy.loopback_hosts && floor.loopback_hosts) {
        merged.model_policy.loopback_hosts = [...floor.loopback_hosts];
      }
    }
  }

  return { policy: merged, clampedWarnings };
}
