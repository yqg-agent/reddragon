import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import YAML from "yaml";
import type { ToolchainProfile, ToolchainStack } from "../types.js";

/** 仓库级显式工具链配置（位于受保护主干 .reddragon/toolchain.yaml） */
interface ExplicitToolchainFile {
  schema_version?: string;
  profiles?: Array<Partial<ToolchainProfile> & { stack: ToolchainStack; root_dir?: string }>;
}

const DEFAULT_IMAGES: Record<ToolchainStack, string> = {
  node: "rd-sandbox-node:latest",
  python: "rd-sandbox-python:latest",
  go: "rd-sandbox-go:latest",
  jvm: "rd-sandbox-jvm:latest",
  dotnet: "rd-sandbox-dotnet:latest",
  rust: "rd-sandbox-rust:latest",
  custom: "rd-sandbox-base:latest",
};

/**
 * 从受保护主干读取显式 .reddragon/toolchain.yaml（存在则优先使用，避免 PR 篡改验证命令与镜像）。
 */
function loadExplicitProfilesFromRef(
  repoDir: string,
  trustedRef: string
): ToolchainProfile[] | null {
  try {
    const raw = execFileSync(
      "git",
      [
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "show",
        `${trustedRef}:.reddragon/toolchain.yaml`,
      ],
      { cwd: repoDir, encoding: "utf-8", timeout: 15_000, stdio: ["pipe", "pipe", "pipe"] }
    );
    const parsed = YAML.parse(raw) as ExplicitToolchainFile | null;
    if (!parsed?.profiles?.length) return null;
    return parsed.profiles.map((p) => ({
      stack: p.stack,
      root_dir: p.root_dir ?? ".",
      image: p.image ?? DEFAULT_IMAGES[p.stack],
      package_manager: p.package_manager,
      test_command: p.test_command ?? defaultTestCommand(p.stack),
      verify_command: p.verify_command,
      report_format: p.report_format ?? defaultReportFormat(p.stack),
      source: "explicit_config",
    }));
  } catch {
    return null;
  }
}

/**
 * 依据目录内特征文件自动识别单一目录的技术栈 Profile（零 Token 消耗、完全确定性）。
 */
export function detectStackInDirectory(absDir: string, rootDir = "."): ToolchainProfile | null {
  if (!existsSync(absDir)) return null;
  const entries = new Set(readdirSync(absDir));

  // Node.js / TypeScript
  if (entries.has("package.json")) {
    const pkgManager = entries.has("pnpm-lock.yaml")
      ? "pnpm"
      : entries.has("yarn.lock")
        ? "yarn"
        : entries.has("bun.lockb") || entries.has("bun.lock")
          ? "bun"
          : "npm";
    const testCmd = pkgManager === "npm" ? "npm test" : `${pkgManager} test`;
    return {
      stack: "node",
      root_dir: rootDir,
      image: DEFAULT_IMAGES.node,
      package_manager: pkgManager,
      test_command: testCmd,
      report_format: "junit-or-lcov",
      source: "auto_detected",
    };
  }

  // Python
  if (
    entries.has("pyproject.toml") ||
    entries.has("requirements.txt") ||
    entries.has("setup.py")
  ) {
    const pkgManager = entries.has("uv.lock")
      ? "uv"
      : entries.has("poetry.lock")
        ? "poetry"
        : "pip";
    const testCmd =
      pkgManager === "uv"
        ? "uv run pytest"
        : pkgManager === "poetry"
          ? "poetry run pytest"
          : "pytest";
    return {
      stack: "python",
      root_dir: rootDir,
      image: DEFAULT_IMAGES.python,
      package_manager: pkgManager,
      test_command: testCmd,
      report_format: "junit-and-cobertura",
      source: "auto_detected",
    };
  }

  // Go
  if (entries.has("go.mod")) {
    return {
      stack: "go",
      root_dir: rootDir,
      image: DEFAULT_IMAGES.go,
      package_manager: "go",
      test_command: "go test -json -cover ./...",
      report_format: "go-test-json-and-coverprofile",
      source: "auto_detected",
    };
  }

  // Rust
  if (entries.has("Cargo.toml")) {
    return {
      stack: "rust",
      root_dir: rootDir,
      image: DEFAULT_IMAGES.rust,
      package_manager: "cargo",
      test_command: "cargo test",
      report_format: "junit-or-lcov",
      source: "auto_detected",
    };
  }

  // Java / Kotlin (JVM)
  if (
    entries.has("pom.xml") ||
    entries.has("build.gradle") ||
    entries.has("build.gradle.kts")
  ) {
    const isMaven = entries.has("pom.xml");
    return {
      stack: "jvm",
      root_dir: rootDir,
      image: DEFAULT_IMAGES.jvm,
      package_manager: isMaven ? "maven" : "gradle",
      test_command: isMaven ? "mvn test" : "./gradlew test",
      report_format: "surefire-and-jacoco",
      source: "auto_detected",
    };
  }

  // .NET
  const hasDotnet = Array.from(entries).some(
    (name) => name.endsWith(".csproj") || name.endsWith(".sln")
  );
  if (hasDotnet) {
    return {
      stack: "dotnet",
      root_dir: rootDir,
      image: DEFAULT_IMAGES.dotnet,
      package_manager: "dotnet",
      test_command: "dotnet test",
      report_format: "trx-and-cobertura",
      source: "auto_detected",
    };
  }

  return null;
}

/**
 * 探测目标仓库的全部 Toolchain Profile。
 * 规则：
 * 1. 优先读受保护主干 .reddragon/toolchain.yaml；
 * 2. 否则探测根目录；
 * 3. 若根目录未命中（典型 Monorepo），扫描最多一级常见子目录（services/apps/packages 或一级目录）；
 * 4. 仍未命中时返回 custom fallback，提示编排器升级人工补充 toolchain.yaml。
 */
export function detectRepoToolchains(
  repoDir: string,
  options?: { trustedRef?: string; changedFiles?: string[] }
): ToolchainProfile[] {
  const trustedRef = options?.trustedRef ?? "origin/main";

  // 1. 显式配置（受主干保护）
  const explicit = loadExplicitProfilesFromRef(repoDir, trustedRef);
  if (explicit) {
    return filterByChangedFiles(explicit, options?.changedFiles);
  }

  // 2. 尝试读取本地尚未提交或测试仓库内的配置文件（仅非严格回退模式不启用；这里仅自动扫描特征文件）
  const detected: ToolchainProfile[] = [];
  const rootProfile = detectStackInDirectory(repoDir, ".");
  if (rootProfile) {
    detected.push(rootProfile);
  }

  // 3. Monorepo：扫描常见一级/二级工作区目录（跳过隐藏目录、node_modules、doc）
  const skipDirs = new Set([".git", ".github", "node_modules", "doc", "docs", "dist", "build"]);
  const candidateRelDirs: string[] = [];
  for (const entry of readdirSync(repoDir, { withFileTypes: true })) {
    if (!entry.isDirectory() || skipDirs.has(entry.name) || entry.name.startsWith(".")) continue;
    candidateRelDirs.push(entry.name);
    if (["apps", "services", "packages", "libs"].includes(entry.name)) {
      const groupAbs = join(repoDir, entry.name);
      for (const sub of readdirSync(groupAbs, { withFileTypes: true })) {
        if (sub.isDirectory() && !sub.name.startsWith(".") && !skipDirs.has(sub.name)) {
          candidateRelDirs.push(`${entry.name}/${sub.name}`);
        }
      }
    }
  }

  for (const relDir of candidateRelDirs) {
    const profile = detectStackInDirectory(join(repoDir, relDir), relDir);
    if (profile) {
      detected.push(profile);
    }
  }

  if (detected.length > 0) {
    // 根目录已有 Profile 时，若存在子目录 Profile，按改动文件精准裁剪
    const filtered = filterByChangedFiles(detected, options?.changedFiles);
    return filtered.length > 0 ? filtered : detected;
  }

  // 4. 兜底 fallback
  return [
    {
      stack: "custom",
      root_dir: ".",
      image: DEFAULT_IMAGES.custom,
      test_command: "",
      report_format: "unknown",
      source: "fallback",
    },
  ];
}

/** 根据实际改动文件列表过滤 Monorepo 中受影响的 Toolchain Profile */
function filterByChangedFiles(
  profiles: ToolchainProfile[],
  changedFiles?: string[]
): ToolchainProfile[] {
  if (!changedFiles || changedFiles.length === 0) return profiles;
  const subMatches = profiles.filter(
    (p) =>
      p.root_dir !== "." &&
      changedFiles.some((f) => f === p.root_dir || f.startsWith(`${p.root_dir}/`))
  );
  if (subMatches.length > 0) return subMatches;
  const rootProfiles = profiles.filter((p) => p.root_dir === ".");
  return rootProfiles.length > 0 ? rootProfiles : profiles;
}

/** 读取已解析 JSON 文件中的 Toolchain Profile（供适配器与脚本使用） */
export function readToolchainFile(filePath: string): ToolchainProfile | null {
  if (!existsSync(filePath)) return null;
  return JSON.parse(readFileSync(filePath, "utf-8")) as ToolchainProfile;
}

function defaultTestCommand(stack: ToolchainStack): string {
  switch (stack) {
    case "node":
      return "npm test";
    case "python":
      return "pytest";
    case "go":
      return "go test -json -cover ./...";
    case "jvm":
      return "mvn test";
    case "dotnet":
      return "dotnet test";
    case "rust":
      return "cargo test";
    default:
      return "";
  }
}

function defaultReportFormat(stack: ToolchainStack): string {
  switch (stack) {
    case "node":
      return "junit-or-lcov";
    case "python":
    case "dotnet":
      return "junit-and-cobertura";
    case "go":
      return "go-test-json-and-coverprofile";
    case "jvm":
      return "surefire-and-jacoco";
    case "rust":
      return "junit-or-lcov";
    default:
      return "unknown";
  }
}
