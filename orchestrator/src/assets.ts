import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const MODULE_DIR = dirname(fileURLToPath(import.meta.url));
// 无论在 src/ 还是 dist/ 下运行，包根目录都是上一级（orchestrator/）
const PACKAGE_ROOT = resolve(MODULE_DIR, "..");

export interface AssetManifest {
  generated_at: string;
  files: Record<string, string>;
}

/** 返回按确定性优先级排列的 3 个资产候选根目录（严禁依赖 process.cwd()） */
export function getAssetRootCandidates(): string[] {
  const candidates: string[] = [];
  if (process.env.REDDRAGON_ASSETS_DIR) {
    candidates.push(resolve(process.env.REDDRAGON_ASSETS_DIR));
  }
  candidates.push(resolve(PACKAGE_ROOT, "bundled-assets"));
  candidates.push(resolve(PACKAGE_ROOT, ".."));
  return candidates;
}

/**
 * 三级确定性资产定位器：
 * 1. REDDRAGON_ASSETS_DIR（Docker 门禁镜像固定为 /opt/reddragon/assets）
 * 2. orchestrator/bundled-assets（npx @yqg-agent/reddragon 安装态）
 * 3. 仓库根目录（开发态与 node:test 单测运行态）
 */
export function resolveAssetPath(relPath: string): string {
  const normalized = relPath.replace(/^\/+/, "");
  const candidates = getAssetRootCandidates();
  for (const root of candidates) {
    const full = resolve(root, normalized);
    if (existsSync(full)) return full;
  }
  throw new Error(
    `未找到关键资产 "${normalized}" (Fail-Fast)，已依次尝试: ${candidates.join(", ")}`
  );
}

/** 若存在 bundled-assets/manifest.json，校验每个打包资产的 SHA-256 完整性 */
export function verifyAssetManifest(assetsRoot?: string): {
  checked: number;
  ok: boolean;
  mismatches: string[];
} {
  const root = assetsRoot ?? getAssetRootCandidates().find((c) => existsSync(resolve(c, "manifest.json")));
  if (!root) {
    return { checked: 0, ok: true, mismatches: [] };
  }
  const manifestPath = resolve(root, "manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf-8")) as AssetManifest;
  const mismatches: string[] = [];
  let checked = 0;

  for (const [rel, expectedHash] of Object.entries(manifest.files)) {
    checked += 1;
    const filePath = resolve(root, rel);
    if (!existsSync(filePath)) {
      mismatches.push(`缺失文件: ${rel}`);
      continue;
    }
    const actualHash = createHash("sha256").update(readFileSync(filePath)).digest("hex");
    if (actualHash !== expectedHash) {
      mismatches.push(`摘要不匹配: ${rel}`);
    }
  }
  return { checked, ok: mismatches.length === 0, mismatches };
}
