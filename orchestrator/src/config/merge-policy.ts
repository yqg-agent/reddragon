import { msg } from "../i18n.js";
import type {
  GateMode,
  ModelPolicyMode,
  RiskPolicyConfig,
  SecurityPolicyConfig,
} from "../types.js";

/** Layer 0 engine invariants: protected paths that no preset or repo config may remove. */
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
 * Incomparable partial-order merge for model_policy.mode (3x3 matrix):
 * - strict_id floor: keeps exact model ID allowlisting and residency rules;
 * - loopback_only floor: locks traffic to loopback and never switches to external networks;
 * - endpoint_and_prefix floor: allows tightening to strict_id or loopback_only.
 */
export function mergeModelPolicyMode(
  floor: ModelPolicyMode,
  candidate: ModelPolicyMode
): ModelPolicyMode {
  if (floor === "strict_id") return "strict_id";
  if (floor === "loopback_only") return "loopback_only";
  return candidate;
}

/** Normalizes host lists (trim + lowercase) so case differences do not create false empty intersections. */
function normalizeHosts(hosts: readonly string[]): string[] {
  return Array.from(new Set(hosts.map((h) => h.trim().toLowerCase()).filter(Boolean)));
}

/** Monotonic host-list intersection: inherits floor when unset; intersects when set (empty stays [] fail-closed). */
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
 * Monotonic non-downgradable risk policy merger.
 * Order: Layer 0 -> Locked Floor -> Preset floor -> repository policy.
 * Plain deepMerge is avoided because security fields must only tighten, never relax.
 */
export function mergeRiskPolicyMonotonic(
  repoPolicy: RiskPolicyConfig,
  floors: SecurityFloor[]
): { policy: RiskPolicyConfig; clampedWarnings: string[] } {
  const clampedWarnings: string[] = [];
  const merged: RiskPolicyConfig = structuredClone(repoPolicy);

  // Layer 0 always unions base protected paths.
  merged.trusted_policy_origin.protected_files = unionStrings(
    LAYER0_PROTECTED_FILES,
    merged.trusted_policy_origin.protected_files
  );

  for (const floor of floors) {
    // 1. Protected paths and block patterns: union.
    merged.trusted_policy_origin.protected_files = unionStrings(
      merged.trusted_policy_origin.protected_files,
      floor.protected_files
    );
    merged.anti_tamper.block_test_skip_patterns = unionStrings(
      merged.anti_tamper.block_test_skip_patterns,
      floor.block_test_skip_patterns
    );

    // 2. Three-state gate switches: max() (off < observe < enforce).
    if (floor.gate_modes) {
      for (const key of Object.keys(floor.gate_modes) as Array<keyof RiskPolicyConfig["gate_modes"]>) {
        const floorVal = floor.gate_modes[key];
        const curVal = merged.gate_modes[key];
        const nextVal = maxGateMode(curVal, floorVal);
        if (nextVal !== curVal) {
          clampedWarnings.push(
            msg(
              `gate_modes.${key} tightened by floor policy: ${curVal} -> ${nextVal}`,
              `gate_modes.${key} 被底线策略收紧：${curVal} -> ${nextVal}`
            )
          );
        }
        merged.gate_modes[key] = nextVal;
      }
    }

    // 3. Boolean flags: logical OR.
    if (floor.block_test_file_deletion && !merged.anti_tamper.block_test_file_deletion) {
      clampedWarnings.push(
        msg(
          "anti_tamper.block_test_file_deletion force-enabled by floor policy",
          "anti_tamper.block_test_file_deletion 被底线策略强制开启"
        )
      );
      merged.anti_tamper.block_test_file_deletion = true;
    }
    if (floor.require_trusted_author_for_l0 && !merged.levels.L0.require_trusted_author) {
      clampedWarnings.push(
        msg(
          "levels.L0.require_trusted_author force-enabled by floor policy",
          "levels.L0.require_trusted_author 被底线策略强制开启"
        )
      );
      merged.levels.L0.require_trusted_author = true;
    }
    if (floor.require_heterogeneous_security_review) {
      for (const lvl of ["L1", "L2"] as const) {
        if (!merged.levels[lvl].require_heterogeneous_security_review) {
          clampedWarnings.push(
            msg(
              `levels.${lvl}.require_heterogeneous_security_review force-enabled by floor policy`,
              `levels.${lvl}.require_heterogeneous_security_review 被底线策略强制开启`
            )
          );
          merged.levels[lvl].require_heterogeneous_security_review = true;
        }
      }
    }

    // 4. Numeric thresholds: max() for required approvals, min() for change-size and coverage-drop caps.
    for (const lvl of ["L0", "L1", "L2"] as const) {
      const reqMin = floor.required_human_approvals?.[lvl];
      if (reqMin !== undefined && merged.levels[lvl].required_human_approvals < reqMin) {
        clampedWarnings.push(
          msg(
            `levels.${lvl}.required_human_approvals tightened by floor policy: ${merged.levels[lvl].required_human_approvals} -> ${reqMin}`,
            `levels.${lvl}.required_human_approvals 被底线策略收紧：${merged.levels[lvl].required_human_approvals} -> ${reqMin}`
          )
        );
        merged.levels[lvl].required_human_approvals = reqMin;
      }
      const maxFiles = minNullable(merged.levels[lvl].max_changed_files, floor.max_changed_files?.[lvl]);
      if (maxFiles !== merged.levels[lvl].max_changed_files) {
        clampedWarnings.push(
          msg(
            `levels.${lvl}.max_changed_files tightened by floor policy: ${String(merged.levels[lvl].max_changed_files)} -> ${String(maxFiles)}`,
            `levels.${lvl}.max_changed_files 被底线策略收紧：${String(merged.levels[lvl].max_changed_files)} -> ${String(maxFiles)}`
          )
        );
        merged.levels[lvl].max_changed_files = maxFiles;
      }
      const maxLines = minNullable(merged.levels[lvl].max_changed_lines, floor.max_changed_lines?.[lvl]);
      if (maxLines !== merged.levels[lvl].max_changed_lines) {
        clampedWarnings.push(
          msg(
            `levels.${lvl}.max_changed_lines tightened by floor policy: ${String(merged.levels[lvl].max_changed_lines)} -> ${String(maxLines)}`,
            `levels.${lvl}.max_changed_lines 被底线策略收紧：${String(merged.levels[lvl].max_changed_lines)} -> ${String(maxLines)}`
          )
        );
        merged.levels[lvl].max_changed_lines = maxLines;
      }
    }

    if (
      floor.max_coverage_drop_percent !== undefined &&
      merged.anti_tamper.max_coverage_drop_percent > floor.max_coverage_drop_percent
    ) {
      clampedWarnings.push(
        msg(
          `anti_tamper.max_coverage_drop_percent tightened by floor policy: ${merged.anti_tamper.max_coverage_drop_percent} -> ${floor.max_coverage_drop_percent}`,
          `anti_tamper.max_coverage_drop_percent 被底线策略收紧：${merged.anti_tamper.max_coverage_drop_percent} -> ${floor.max_coverage_drop_percent}`
        )
      );
      merged.anti_tamper.max_coverage_drop_percent = floor.max_coverage_drop_percent;
    }
  }

  return { policy: merged, clampedWarnings };
}

/**
 * Monotonic non-downgradable security policy merger.
 * Protects enforce_no_cross_border and model_policy.mode from silent relaxation.
 */
export function mergeSecurityPolicyMonotonic(
  repoPolicy: SecurityPolicyConfig,
  floors: SecurityFloor[]
): { policy: SecurityPolicyConfig; clampedWarnings: string[] } {
  const clampedWarnings: string[] = [];
  const merged: SecurityPolicyConfig = structuredClone(repoPolicy);

  for (const floor of floors) {
    if (floor.enforce_no_cross_border && !merged.data_residency.enforce_no_cross_border) {
      clampedWarnings.push(
        msg(
          "data_residency.enforce_no_cross_border force-enabled by floor policy",
          "data_residency.enforce_no_cross_border 被底线策略强制开启"
        )
      );
      merged.data_residency.enforce_no_cross_border = true;
    }

    if (floor.model_policy_mode) {
      const currentMode: ModelPolicyMode = merged.model_policy?.mode ?? "strict_id";
      const nextMode = mergeModelPolicyMode(floor.model_policy_mode, currentMode);
      if (nextMode !== currentMode) {
        clampedWarnings.push(
          msg(
            `model_policy.mode tightened by floor policy: ${currentMode} -> ${nextMode}`,
            `model_policy.mode 被底线策略收紧：${currentMode} -> ${nextMode}`
          )
        );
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
