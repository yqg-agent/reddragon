#!/usr/bin/env node
/**
 * Prepack allowlisted asset bundler for RedDragon npm packaging.
 * Collects runtime-required presets, policy templates, offline Semgrep rules,
 * verification script, and instruction linter, generating SHA-256 manifest.json.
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
    throw new Error(`Missing required bundle asset (Fail-Fast): ${rel}`);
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

// Sync root README.md (English primary) and LICENSE into orchestrator/ for npm pack.
for (const rootFile of ["README.md", "LICENSE"]) {
  const src = resolve(REPO_ROOT, rootFile);
  if (existsSync(src)) {
    copyFileSync(src, resolve(ORCH_DIR, rootFile));
  }
}

console.log(`[bundle-assets] Bundled ${Object.keys(manifestFiles).length} allowlisted assets into orchestrator/bundled-assets/`);
