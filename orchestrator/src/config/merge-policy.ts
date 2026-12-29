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

/**
 * model_policy.mode 不可比较偏序合并（3×3 矩阵）：
 * - strict_id 底线：保持逐模型精确白名单与驻留约束，拒绝任何降级；
 * - loopback_only 底线：锁死本机回环，绝不允许切往外部网络模式；
 * - endpoint_and_prefix 底线：允许下层收紧为 strict_id 或 loopback_only。
 */
export function mergeModelPolicyMode(
  floor: ModelPolicyMode,
  candidate: ModelPolicyMode
): ModelPolicyMode {
  if (floor === "strict_id") return "strict_id";
  if (floor === "loopback_only") return "loopback_only";
  // floor === "endpoint_and_prefix"
  return candidate;
}

/** 归一化主机名集合（trim + 小写，避免大小写差异误判为空交集） */
function normalizeHosts(hosts: readonly string[]): string[] {
  return Array.from(new Set(hosts.map((h) => h.trim().toLowerCase()).filter(Boolean)));
}

/** 域名放行集合单调交集：Floor 非空且下层未定义时继承 Floor；下层已定义时取交集（空交集保持 [] Fail-Closed） */
function intersectHosts(
  current: readonly string[] | undefined,
  floor: readonly string[] | undefined
): string[] | undefined {
  if (!floor || floor.length === 0) {
    return current ? normalizeHosts(current) : undefined;
  }
  const normFloor = normalizeHosts(floor);
  if (current === undefined) {
    return normFloor;
  }
  const floorSet = new Set(normFloor);
  return normalizeHosts(current).filter((h) => floorSet.has(h));
}

function maxGateMode(a: GateMode, b?: GateMode): GateMode {
  if (!b) return a;
  return GATE_MODE_RANK[a] >= GATE_MODE_RANK[b] ? a : b;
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
      const nextMode = mergeModelPolicyMode(floor.model_policy_mode, currentMode);
      if (nextMode !== currentMode) {
        clampedWarnings.push(`model_policy.mode 被底线策略收紧：${currentMode} -> ${nextMode}`);
      }
      const allowedHosts = intersectHosts(
        merged.model_policy?.allowed_endpoint_hosts,
        floor.allowed_endpoint_hosts
      );
      const loopbackHosts = intersectHosts(
        merged.model_policy?.loopback_hosts,
        floor.loopback_hosts
      );
      merged.model_policy = {
        mode: nextMode,
        allowed_endpoint_hosts: allowedHosts ?? [],
        provider_family_prefixes: merged.model_policy?.provider_family_prefixes ?? {},
        loopback_hosts: loopbackHosts ?? [
          "127.0.0.1",
          "localhost",
          "host.docker.internal",
          "::1",
        ],
      };
    } else if (merged.model_policy) {
      const allowedHosts = intersectHosts(
        merged.model_policy.allowed_endpoint_hosts,
        floor.allowed_endpoint_hosts
      );
      if (allowedHosts !== undefined) {
        merged.model_policy.allowed_endpoint_hosts = allowedHosts;
      }
      const loopbackHosts = intersectHosts(
        merged.model_policy.loopback_hosts,
        floor.loopback_hosts
      );
      if (loopbackHosts !== undefined) {
        merged.model_policy.loopback_hosts = loopbackHosts;
      }
    }
  }

  return { policy: merged, clampedWarnings };
}
