#!/usr/bin/env node
/**
 * RedDragon npm 打包前资产白名单收集脚本（prepack）。
 * 只打包运行时必需的 Preset、策略模板、离线 Semgrep 规则、验证脚本与指令审计器，
 * 并生成 SHA-256 manifest.json 供运行期完整性校验。
 */
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const ORCH_DIR = resolve(REPO_ROOT, "orchestrator");
const OUT_DIR = resolve(ORCH_DIR, "bundled-assets");

const ASSET_ALLOWLIST = [
  "presets/public-cloud.yaml",
  "presets/local-solo.yaml",
  "presets/airgapped-enterprise.yaml",
  "policies/risk-policy.yaml",
  "policies/security-policy.yaml",
  "policies/reliability-checklist.yaml",
  "policies/semgrep/baseline.yml",
  "skills/verify/run.sh",
  "AGENTS.md",
  "REVIEW.md",
  "harness/prompt-audit/lint-agents.mjs",
];

rmSync(OUT_DIR, { recursive: true, force: true });
mkdirSync(OUT_DIR, { recursive: true });

const manifestFiles = {};
for (const rel of ASSET_ALLOWLIST) {
  const src = resolve(REPO_ROOT, rel);
  if (!existsSync(src)) {
    throw new Error(`打包资产缺失 (Fail-Fast): ${rel}`);
  }
  const dest = resolve(OUT_DIR, rel);
  mkdirSync(dirname(dest), { recursive: true });
  copyFileSync(src, dest);
  manifestFiles[rel] = createHash("sha256").update(readFileSync(src)).digest("hex");
}

writeFileSync(
  resolve(OUT_DIR, "manifest.json"),
  JSON.stringify(
    {
      generated_at: new Date().toISOString(),
      files: manifestFiles,
    },
    null,
    2
  ) + "\n",
  "utf-8"
);

// 同步根目录 README.md 与 LICENSE（若已存在）到 orchestrator/ 供 npm pack 携带
for (const rootFile of ["README.md", "LICENSE"]) {
  const src = resolve(REPO_ROOT, rootFile);
  if (existsSync(src)) {
    copyFileSync(src, resolve(ORCH_DIR, rootFile));
  }
}

console.log(`[bundle-assets] 已打包 ${Object.keys(manifestFiles).length} 项白名单资产至 orchestrator/bundled-assets/`);
