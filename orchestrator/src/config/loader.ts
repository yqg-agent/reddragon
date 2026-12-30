import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import YAML from "yaml";
import { resolveAssetPath } from "../assets.js";
import { msg } from "../i18n.js";
import { safeGit } from "../policy/trusted-policy.js";
import type {
  ApproversConfig,
  PresetName,
  RedDragonConfig,
  RiskPolicyConfig,
  SecurityPolicyConfig,
} from "../types.js";
import {
  mergeRiskPolicyMonotonic,
  mergeSecurityPolicyMonotonic,
  type SecurityFloor,
} from "./merge-policy.js";

export interface PresetConfig {
  schema_version: string;
  name: PresetName;
  runner_mode: "github_hosted" | "local" | "self_hosted";
  runs_on: string[];
  hitl_provider: "github-pr" | "feishu";
  require_squid_proxy: boolean;
  floor: SecurityFloor;
}

export interface EffectiveConfigBundle {
  preset: PresetConfig;
  config: RedDragonConfig;
  riskPolicy: RiskPolicyConfig;
  securityPolicy: SecurityPolicyConfig;
  approvers?: ApproversConfig;
  clampedWarnings: string[];
}

/** Reads a built-in preset YAML via the asset resolver or an explicit directory (never depends on process.cwd()). */
export function loadPreset(
  presetName: PresetName,
  presetsDir?: string
): PresetConfig {
  const filePath = presetsDir
    ? resolve(presetsDir, `${presetName}.yaml`)
    : resolveAssetPath(`presets/${presetName}.yaml`);
  if (!existsSync(filePath)) {
    throw new Error(
      msg(
        `RedDragon preset file not found: ${filePath}`,
        `未找到 RedDragon 预设文件: ${filePath}`
      )
    );
  }
  return YAML.parse(readFileSync(filePath, "utf-8")) as PresetConfig;
}

function tryReadFromGit(repoDir: string, ref: string, relPath: string): string | null {
  try {
    return safeGit(repoDir, ["show", `${ref}:${relPath}`]);
  } catch {
    return null;
  }
}

/**
 * Loads the 5-layer orthogonal configuration from the protected base branch and
 * applies monotonic non-downgradable merging:
 * Layer 0 -> Locked Floor (optional env file) -> Preset -> repository policy files.
 */
export function loadEffectiveConfigBundle(params: {
  repoDir: string;
  trustedRef: string;
  presetsDir?: string;
  lockedFloorFile?: string;
}): EffectiveConfigBundle {
  const { repoDir, trustedRef, presetsDir } = params;
  const rawConfig = tryReadFromGit(repoDir, trustedRef, ".reddragon/config.yaml");
  const config: RedDragonConfig = rawConfig
    ? (YAML.parse(rawConfig) as RedDragonConfig)
    : {
        schema_version: "1.0",
        preset: "public-cloud",
        hitl: { provider: "github-pr", approvers_file: ".reddragon/approvers.yaml" },
        models: {},
        gateway: {},
      };

  const preset = loadPreset(config.preset ?? "public-cloud", presetsDir);

  const floors: SecurityFloor[] = [preset.floor];
  const floorFile = params.lockedFloorFile ?? process.env.REDDRAGON_LOCKED_FLOOR_FILE;
  if (floorFile && existsSync(floorFile)) {
    const locked = YAML.parse(readFileSync(floorFile, "utf-8")) as SecurityFloor;
    floors.push(locked);
  }

  const rawRisk = tryReadFromGit(repoDir, trustedRef, "policies/risk-policy.yaml");
  if (!rawRisk) {
    throw new Error(
      msg(
        `Protected ref ${trustedRef} is missing policies/risk-policy.yaml`,
        `受保护引用 ${trustedRef} 缺少 policies/risk-policy.yaml`
      )
    );
  }
  const rawSec = tryReadFromGit(repoDir, trustedRef, "policies/security-policy.yaml");
  if (!rawSec) {
    throw new Error(
      msg(
        `Protected ref ${trustedRef} is missing policies/security-policy.yaml`,
        `受保护引用 ${trustedRef} 缺少 policies/security-policy.yaml`
      )
    );
  }

  const riskMerged = mergeRiskPolicyMonotonic(YAML.parse(rawRisk) as RiskPolicyConfig, floors);
  const secMerged = mergeSecurityPolicyMonotonic(YAML.parse(rawSec) as SecurityPolicyConfig, floors);

  const approversPath = config.hitl?.approvers_file ?? ".reddragon/approvers.yaml";
  const rawApprovers = tryReadFromGit(repoDir, trustedRef, approversPath);
  const approvers = rawApprovers ? (YAML.parse(rawApprovers) as ApproversConfig) : undefined;

  return {
    preset,
    config,
    riskPolicy: riskMerged.policy,
    securityPolicy: secMerged.policy,
    approvers,
    clampedWarnings: [...riskMerged.clampedWarnings, ...secMerged.clampedWarnings],
  };
}
