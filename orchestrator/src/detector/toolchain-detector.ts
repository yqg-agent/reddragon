import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import YAML from "yaml";
import type { ToolchainProfile, ToolchainStack } from "../types.js";

/** Repository-level explicit toolchain configuration (.reddragon/toolchain.yaml on the protected branch). */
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
 * Reads explicit .reddragon/toolchain.yaml from the protected base branch
 * so PRs cannot tamper with verification commands or images.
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
 * Automatically detects the toolchain profile for a single directory from marker files
 * (zero token cost, fully deterministic).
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
 * Detects all toolchain profiles for the target repository.
 * Order:
 * 1. Explicit .reddragon/toolchain.yaml from the protected base branch;
 * 2. Repository root markers;
 * 3. First-level / common workspace subdirs (apps, services, packages, libs) for monorepos;
 * 4. Custom fallback so the orchestrator can escalate for explicit config.
 */
export function detectRepoToolchains(
  repoDir: string,
  options?: { trustedRef?: string; changedFiles?: string[] }
): ToolchainProfile[] {
  const trustedRef = options?.trustedRef ?? "origin/main";

  // 1. Explicit config from protected branch.
  const explicit = loadExplicitProfilesFromRef(repoDir, trustedRef);
  if (explicit) {
    return filterByChangedFiles(explicit, options?.changedFiles);
  }

  // 2. Auto-detect markers at the repository root.
  const detected: ToolchainProfile[] = [];
  const rootProfile = detectStackInDirectory(repoDir, ".");
  if (rootProfile) {
    detected.push(rootProfile);
  }

  // 3. Monorepo: scan common workspace subdirs (skip hidden dirs, node_modules, doc/docs).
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
    // When root and subdir profiles both exist, narrow by changed files.
    const filtered = filterByChangedFiles(detected, options?.changedFiles);
    return filtered.length > 0 ? filtered : detected;
  }

  // 4. Fallback profile.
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

/** Filters monorepo toolchain profiles affected by the changed file list. */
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

/** Reads a parsed JSON toolchain profile file for adapters and shell scripts. */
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
