import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import YAML from "yaml";
import { resolveAssetPath, verifyAssetManifest } from "../src/assets.js";
import { checkMinimumNodeVersion, checkSqliteRuntime, runCli } from "../src/cli.js";

describe("CLI 版本守卫、资产定位器与 init 模板生成", () => {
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

  it("Node 版本守卫准确区分 init/gate 与需要 node:sqlite 的命令", () => {
    assert.equal(checkMinimumNodeVersion("18.20.0").ok, false);
    assert.equal(checkMinimumNodeVersion("20.11.0").ok, true);
    assert.equal(checkMinimumNodeVersion("22.5.0").ok, true);

    assert.equal(checkSqliteRuntime("20.18.0").ok, false);
    assert.equal(checkSqliteRuntime("22.4.0").ok, false);
    assert.match(checkSqliteRuntime("22.4.0").message ?? "", /22\.5\.0/);
    assert.equal(checkSqliteRuntime("22.5.0").ok, true);
    assert.equal(checkSqliteRuntime("24.0.0").ok, true);
  });

  it("三级资产定位器优先读取 REDDRAGON_ASSETS_DIR 并校验 SHA-256 manifest", () => {
    // 开发态可解析离线 Semgrep 规则
    const devRule = resolveAssetPath("policies/semgrep/baseline.yml");
    assert.equal(existsSync(devRule), true);

    // 模拟镜像资产目录与完整性校验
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

    // 篡改内容后校验必须失败
    writeFileSync(join(assetsDir, "presets/public-cloud.yaml"), "tampered\n", "utf-8");
    const tampered = verifyAssetManifest(assetsDir);
    assert.equal(tampered.ok, false);
    assert.equal(tampered.mismatches.length, 1);
  });

  it("reddragon init 在空目标仓生成完整策略与 20 行接入工作流", async () => {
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

    // 静态交叉测试：解析真实 reusable-gate.yml 的 required inputs，防止 cmdInit 模板漂移
    const reusableRaw = readFileSync(resolveAssetPath(".github/workflows/reusable-gate.yml"), "utf-8");
    const reusableDoc = YAML.parse(reusableRaw) as {
      on?: { workflow_call?: { inputs?: Record<string, { required?: boolean }> } };
    };
    const requiredInputs = Object.entries(reusableDoc.on?.workflow_call?.inputs ?? {})
      .filter(([, meta]) => meta?.required === true)
      .map(([name]) => name);
    const generatedDoc = YAML.parse(wf) as {
      jobs?: Record<string, { with?: Record<string, unknown> }>;
    };
    assert.ok(generatedDoc.jobs?.gate, "生成的工作流必须包含 gate job");
    assert.ok(generatedDoc.jobs?.["confirm-l2"], "生成的工作流必须包含 confirm-l2 job");
    for (const req of requiredInputs) {
      assert.ok(
        generatedDoc.jobs.gate.with && req in generatedDoc.jobs.gate.with,
        `gate job 缺少 reusable-gate.yml 必填 input: ${req}`
      );
      assert.ok(
        generatedDoc.jobs["confirm-l2"].with && req in generatedDoc.jobs["confirm-l2"].with,
        `confirm-l2 job 缺少 reusable-gate.yml 必填 input: ${req}`
      );
    }
    assert.match(String(generatedDoc.jobs.gate.with?.gate_image), /@sha256:[0-9a-f]{64}$/);
  });
});
