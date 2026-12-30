import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { msg } from "./i18n.js";

const MODULE_DIR = dirname(fileURLToPath(import.meta.url));
// Regardless of running from src/ or dist/, the package root is one level up (orchestrator/).
const PACKAGE_ROOT = resolve(MODULE_DIR, "..");

export interface AssetManifest {
  generated_at: string;
  files: Record<string, string>;
}

/** Returns 3 deterministic candidate asset roots (never depends on process.cwd()). */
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
 * Three-tier deterministic asset resolver:
 * 1. REDDRAGON_ASSETS_DIR (fixed to /opt/reddragon/assets inside the Docker gate image)
 * 2. orchestrator/bundled-assets (installed via npx @yqg-agent/reddragon)
 * 3. Repository root (local development and node:test runs)
 */
export function resolveAssetPath(relPath: string): string {
  const normalized = relPath.replace(/^\/+/, "");
  const candidates = getAssetRootCandidates();
  for (const root of candidates) {
    const full = resolve(root, normalized);
    if (existsSync(full)) return full;
  }
  throw new Error(
    msg(
      `Required asset "${normalized}" not found (Fail-Fast). Tried: ${candidates.join(", ")}`,
      `未找到关键资产 "${normalized}" (Fail-Fast)，已依次尝试: ${candidates.join(", ")}`
    )
  );
}

/** Verifies SHA-256 integrity of every bundled asset if bundled-assets/manifest.json exists. */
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
      mismatches.push(msg(`Missing file: ${rel}`, `缺失文件: ${rel}`));
      continue;
    }
    const actualHash = createHash("sha256").update(readFileSync(filePath)).digest("hex");
    if (actualHash !== expectedHash) {
      mismatches.push(msg(`Digest mismatch: ${rel}`, `摘要不匹配: ${rel}`));
    }
  }
  return { checked, ok: mismatches.length === 0, mismatches };
}
