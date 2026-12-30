import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import YAML from "yaml";
import { resolveAssetPath, verifyAssetManifest } from "../src/assets.js";
import { checkMinimumNodeVersion, checkSqliteRuntime, runCli } from "../src/cli.js";

describe("CLI version guard, asset locator, and init template generation", () => {
  let tmpDir: string;
  const origAssetsDir = process.env.REDDRAGON_ASSETS_DIR;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "rd-cli-"));
  });

  afterEach(() => {
    if (origAssetsDir === undefined) delete process.env.REDDRAGON_ASSETS_DIR;
    else process.env.REDDRAGON_ASSETS_DIR = origAssetsDir;
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("distinguishes init/gate from commands requiring node:sqlite", () => {
    assert.equal(checkMinimumNodeVersion("18.20.0").ok, false);
    assert.equal(checkMinimumNodeVersion("20.11.0").ok, true);
    assert.equal(checkMinimumNodeVersion("22.5.0").ok, true);

    assert.equal(checkSqliteRuntime("20.18.0").ok, false);
    assert.equal(checkSqliteRuntime("22.4.0").ok, false);
    assert.match(checkSqliteRuntime("22.4.0").message ?? "", /22\.5\.0/);
    assert.equal(checkSqliteRuntime("22.5.0").ok, true);
    assert.equal(checkSqliteRuntime("24.0.0").ok, true);
  });

  it("prioritizes REDDRAGON_ASSETS_DIR and verifies SHA-256 manifest", () => {
    // Dev mode resolves offline Semgrep baseline rules.
    const devRule = resolveAssetPath("policies/semgrep/baseline.yml");
    assert.equal(existsSync(devRule), true);

    // Simulate bundled image assets directory and integrity check.
    const assetsDir = join(tmpDir, "assets");
    mkdirSync(join(assetsDir, "presets"), { recursive: true });
    const content = "name: custom\n";
    writeFileSync(join(assetsDir, "presets/public-cloud.yaml"), content, "utf-8");
    const hash = createHash("sha256").update(content).digest("hex");
    writeFileSync(
      join(assetsDir, "manifest.json"),
      JSON.stringify({ generated_at: new Date().toISOString(), files: { "presets/public-cloud.yaml": hash } }),
      "utf-8"
    );
    process.env.REDDRAGON_ASSETS_DIR = assetsDir;

    assert.equal(resolveAssetPath("presets/public-cloud.yaml"), join(assetsDir, "presets/public-cloud.yaml"));
    assert.equal(verifyAssetManifest(assetsDir).ok, true);

    // Integrity check must fail after tampering.
    writeFileSync(join(assetsDir, "presets/public-cloud.yaml"), "tampered\n", "utf-8");
    const tampered = verifyAssetManifest(assetsDir);
    assert.equal(tampered.ok, false);
    assert.equal(tampered.mismatches.length, 1);
  });

  it("reddragon init generates complete policies and a minimal gate workflow in an empty repo", async () => {
    const repo = join(tmpDir, "target-repo");
    mkdirSync(repo, { recursive: true });
    writeFileSync(join(repo, "package.json"), "{}\n", "utf-8");

    await runCli(["init", "--dir", repo, "--preset", "public-cloud"]);
    assert.equal(existsSync(join(repo, ".reddragon/config.yaml")), true);
    assert.equal(existsSync(join(repo, ".reddragon/approvers.yaml")), true);
    assert.equal(existsSync(join(repo, "policies/semgrep/baseline.yml")), true);
    assert.equal(existsSync(join(repo, "skills/verify/run.sh")), true);
    assert.equal(existsSync(join(repo, ".github/workflows/reddragon-gate.yml")), true);
    const wf = readFileSync(join(repo, ".github/workflows/reddragon-gate.yml"), "utf-8");
    assert.ok(wf.includes("reusable-gate.yml"));

    // Cross-check reusable-gate.yml and reusable-confirm-l2.yml required inputs and permissions
    // to catch cmdInit drift while keeping the PR gate job at minimal permissions (actions: read).
    const generatedDoc = YAML.parse(wf) as {
      jobs?: Record<
        string,
        {
          uses?: string;
          with?: Record<string, unknown>;
          permissions?: Record<string, string>;
        }
      >;
    };
    const pairs = [
      { jobName: "gate", file: ".github/workflows/reusable-gate.yml" },
      { jobName: "confirm-l2", file: ".github/workflows/reusable-confirm-l2.yml" },
    ] as const;
    const permRank: Record<string, number> = { none: 0, read: 1, write: 2 };
    for (const { jobName, file } of pairs) {
      const targetRaw = readFileSync(resolveAssetPath(file), "utf-8");
      const targetDoc = YAML.parse(targetRaw) as {
        on?: { workflow_call?: { inputs?: Record<string, { required?: boolean }> } };
        jobs?: Record<string, { permissions?: Record<string, string> }>;
      };
      const job = generatedDoc.jobs?.[jobName];
      assert.ok(job, `Generated workflow must include ${jobName} job`);
      assert.ok(String(job.uses ?? "").includes(file), `${jobName} job must reference ${file}`);

      const requiredInputs = Object.entries(targetDoc.on?.workflow_call?.inputs ?? {})
        .filter(([, meta]) => meta?.required === true)
        .map(([name]) => name);
      for (const req of requiredInputs) {
        assert.ok(
          job.with && req in job.with,
          `${jobName} job is missing required input for ${file}: ${req}`
        );
      }
      // Each caller job must hold the permission union of all nested jobs in the reusable workflow.
      const granted = job.permissions ?? {};
      for (const [nestedName, nestedJob] of Object.entries(targetDoc.jobs ?? {})) {
        for (const [scope, level] of Object.entries(nestedJob.permissions ?? {})) {
          assert.ok(
            (permRank[granted[scope] ?? "none"] ?? 0) >= (permRank[level] ?? 0),
            `${jobName} job is missing permission ${scope} required by ${file}(${nestedName}): need ${level}, got ${granted[scope] ?? "none"}`
          );
        }
      }
    }
    assert.equal(
      generatedDoc.jobs?.gate?.permissions?.actions,
      "read",
      "PR gate job must stay at actions: read minimal permission and never request actions: write"
    );
    assert.match(String(generatedDoc.jobs?.gate?.with?.gate_image), /@sha256:[0-9a-f]{64}$/);
  });
});
