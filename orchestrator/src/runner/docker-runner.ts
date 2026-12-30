import { execFileSync, spawn } from "node:child_process";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { msg } from "../i18n.js";
import { safeGit } from "../policy/trusted-policy.js";
import type {
  AgentSandboxRunner,
  SandboxExecutionResult,
  TaskInput,
  ToolchainProfile,
  UntrustedTaskResult,
} from "../types.js";
import { buildSafeLogExcerpt, redactSecrets } from "./redact.js";

export interface DockerRunnerOptions {
  /** Isolated internal network (DENY ALL by default except controlled proxy and compliant LLM gateway). */
  network: string;
  repoWorktreeDir: string;
  archiveRootDir: string;
  trustedRef?: string;
  egressProxyUrl?: string;
  llmGatewayUrl?: string;
  ephemeralTaskToken?: string;
  hostUid?: number;
  hostGid?: number;
  cpus?: string;
  memory?: string;
  pidsLimit?: number;
  /** Optional hook to fetch authoritative LLM gateway audit facts from the host. */
  resolveAuthoritativeFacts?: (
    taskId: string,
    runAttempt: number
  ) => Promise<SandboxExecutionResult["authoritativeFacts"]>;
}

/** Files exported from the protected base branch into the read-only snapshot directory (preserving relative paths). */
const TRUSTED_POLICY_FILES = [
  "AGENTS.md",
  "REVIEW.md",
  "policies/risk-policy.yaml",
  "policies/security-policy.yaml",
  "policies/reliability-checklist.yaml",
  ".reddragon/toolchain.yaml",
  "harness/prompt-audit/lint-agents.mjs",
  "skills/verify/run.sh",
];

/** Text artifact extensions scrubbed for secrets before archiving. */
const REDACTABLE_EXTS = new Set([".log", ".json", ".txt", ".md", ".xml", ".csv", ".yaml", ".yml"]);
/** Per-file archive size cap (10 MB). */
const MAX_ARCHIVE_FILE_BYTES = 10 * 1024 * 1024;
/** Log excerpt read cap (256 KB). */
const MAX_EXCERPT_FILE_BYTES = 256 * 1024;
/** Rolling stderr buffer cap: first 64 KB + last 192 KB = 256 KB. */
const MAX_STDERR_HEAD_BYTES = 64 * 1024;
const MAX_STDERR_TAIL_BYTES = 192 * 1024;

/** Safely reads a regular file (rejects symlinks and caps byte size) for log excerpts. */
export function readRegularFileSafely(filePath: string, maxBytes: number): string | null {
  if (!existsSync(filePath)) return null;
  const stat = lstatSync(filePath);
  if (stat.isSymbolicLink() || !stat.isFile()) return null;
  const buf = readFileSync(filePath);
  if (buf.byteLength <= maxBytes) return buf.toString("utf-8");
  return `${buf.subarray(0, maxBytes).toString("utf-8")}\n...[truncated: file exceeded ${maxBytes} bytes]`;
}

/** Builds a bounded rolling stderr collector (head 64 KB + tail 192 KB) to prevent OOM from runaway containers. */
export function createBoundedStderrCollector(
  maxHeadBytes = MAX_STDERR_HEAD_BYTES,
  maxTailBytes = MAX_STDERR_TAIL_BYTES
): {
  append(chunk: Buffer): void;
  getText(): string;
  isTruncated(): boolean;
  getBufferedBytes(): number;
} {
  let headBuf = Buffer.alloc(0);
  let tailBuf = Buffer.alloc(0);
  let truncated = false;

  const pushTail = (part: Buffer): void => {
    if (part.byteLength === 0) return;
    const combined = Buffer.concat([tailBuf, part]);
    if (combined.byteLength > maxTailBytes) {
      truncated = true;
      tailBuf = Buffer.from(combined.subarray(combined.byteLength - maxTailBytes));
    } else {
      tailBuf = combined;
    }
  };

  return {
    append(chunk: Buffer): void {
      if (headBuf.byteLength < maxHeadBytes) {
        const need = maxHeadBytes - headBuf.byteLength;
        headBuf = Buffer.concat([headBuf, chunk.subarray(0, need)]);
        pushTail(chunk.subarray(need));
        return;
      }
      pushTail(chunk);
    },
    getText(): string {
      if (!truncated) {
        return `${headBuf.toString("utf-8")}${tailBuf.toString("utf-8")}`;
      }
      return `${headBuf.toString("utf-8")}\n...[stderr exceeded ${maxHeadBytes + maxTailBytes} bytes; middle content truncated]...\n${tailBuf.toString("utf-8")}`;
    },
    isTruncated: () => truncated,
    getBufferedBytes: () => headBuf.byteLength + tailBuf.byteLength,
  };
}

/**
 * Zero-credential Docker sandbox runner:
 * 1. Exports the protected base-branch policy snapshot (:ro) preserving relative paths;
 * 2. Injects NO_PROXY and telemetry opt-out variables;
 * 3. Force-kills timed-out containers and returns exit code 30;
 * 4. Redacts and archives artifacts before removing the temporary workspace.
 */
export class DockerSandboxRunner implements AgentSandboxRunner {
  private readonly trustedRef: string;

  constructor(private readonly opts: DockerRunnerOptions) {
    this.trustedRef = opts.trustedRef ?? "origin/main";
  }

  async run(
    adapterName: string,
    toolchain: ToolchainProfile,
    task: TaskInput
  ): Promise<SandboxExecutionResult> {
    const runRoot = mkdtempSync(join(tmpdir(), `rd-${task.task_id}-`));
    const ioDir = join(runRoot, "io");
    const policyDir = join(runRoot, "policy");
    const artifactsDir = join(ioDir, "artifacts");
    mkdirSync(artifactsDir, { recursive: true });
    mkdirSync(policyDir, { recursive: true });

    writeFileSync(join(ioDir, "task.json"), JSON.stringify(task, null, 2), "utf-8");
    writeFileSync(join(ioDir, "toolchain.json"), JSON.stringify(toolchain, null, 2), "utf-8");
    this.exportTrustedPolicySnapshot(policyDir);

    const safeId = task.task_id.toLowerCase().replace(/[^a-z0-9-]/g, "");
    const containerName = `rd-${safeId}-${task.run_attempt}-${Date.now()}`;
    const args = this.buildDockerArgs(
      containerName,
      adapterName,
      toolchain.image,
      ioDir,
      policyDir,
      toolchain.stack,
      task.task_id
    );

    try {
      const { exitCode, stderr, timedOut } = await this.spawnWithTimeout(
        "docker",
        args,
        containerName,
        task.budgets.max_wall_time_sec * 1000
      );

      // Archive redacted artifacts before removing temp dirs regardless of exit code.
      const archivedDir = this.archiveArtifacts(task, artifactsDir, stderr);
      const logExcerpt = this.buildExcerpt(archivedDir, stderr);

      if (timedOut) {
        return {
          exitCode: 30,
          untrustedResult: null,
          stderr: redactSecrets(
            msg(
              `Container exceeded wall-time budget (${task.budgets.max_wall_time_sec}s) and was forcefully terminated.\n${stderr}`,
              `容器执行超过预算时间 (${task.budgets.max_wall_time_sec}s)，已强制终止。\n${stderr}`
            )
          ),
          archivedArtifactsDir: archivedDir,
          logExcerpt,
        };
      }

      const resultPath = join(ioDir, "result.json");
      let parsed: UntrustedTaskResult | null = null;
      if (existsSync(resultPath)) {
        try {
          parsed = JSON.parse(readFileSync(resultPath, "utf-8")) as UntrustedTaskResult;
        } catch {
          parsed = null;
        }
      }

      const authoritativeFacts = this.opts.resolveAuthoritativeFacts
        ? await this.opts.resolveAuthoritativeFacts(task.task_id, task.run_attempt)
        : undefined;

      return {
        exitCode,
        untrustedResult: parsed,
        stderr: redactSecrets(stderr),
        archivedArtifactsDir: archivedDir,
        logExcerpt,
        authoritativeFacts,
      };
    } finally {
      rmSync(runRoot, { recursive: true, force: true });
    }
  }

  /** Exports protected-branch policy files preserving paths and marks .sh scripts executable. */
  private exportTrustedPolicySnapshot(policyDir: string): void {
    for (const relPath of TRUSTED_POLICY_FILES) {
      try {
        const content = safeGit(
          this.opts.repoWorktreeDir,
          ["show", `${this.trustedRef}:${relPath}`],
          15_000
        );
        const dest = join(policyDir, relPath);
        mkdirSync(dirname(dest), { recursive: true });
        writeFileSync(dest, content, "utf-8");
        if (relPath.endsWith(".sh")) {
          chmodSync(dest, 0o755);
        }
      } catch {
        // Optional policy files may be absent; missing verify_command scripts fail closed in _common.sh.
      }
    }
  }

  /** Builds hardened Docker CLI args (pure helper for unit testing). */
  buildDockerArgs(
    containerName: string,
    adapterName: string,
    image: string,
    ioDir: string,
    policyDir: string,
    stack?: ToolchainProfile["stack"],
    taskId?: string
  ): string[] {
    const uid = this.opts.hostUid ?? process.getuid?.() ?? 1000;
    const gid = this.opts.hostGid ?? process.getgid?.() ?? 1000;
    const safeTaskLabel = (taskId ?? containerName).replace(/[^a-zA-Z0-9._-]/g, "");

    // Go test compiles and executes temp binaries under /tmp; drop noexec only for Go sandboxes.
    const needsExecTmp = stack === "go" || image.includes("rd-sandbox-go");
    const tmpMount = needsExecTmp ? "/tmp:rw,nosuid,size=1g" : "/tmp:rw,noexec,nosuid,size=1g";

    const noProxyHosts = new Set(["localhost", "127.0.0.1", "reddragon-llm-gateway"]);
    if (this.opts.llmGatewayUrl) {
      try {
        const host = new URL(this.opts.llmGatewayUrl).hostname;
        if (host) noProxyHosts.add(host);
      } catch {
        // Ignore invalid URL and keep default NO_PROXY list.
      }
    }

    const args = [
      "run",
      "--rm",
      "--name",
      containerName,
      "--label",
      "reddragon.managed=true",
      "--label",
      `reddragon.task_id=${safeTaskLabel}`,
      "--user",
      `${uid}:${gid}`,
      "--cap-drop=ALL",
      "--security-opt=no-new-privileges",
      "--read-only",
      "--tmpfs",
      tmpMount,
      // Provide disposable in-memory HOME under a read-only rootfs for git config and CLI caches.
      "-e",
      "HOME=/tmp",
      `--cpus=${this.opts.cpus ?? "4"}`,
      `--memory=${this.opts.memory ?? "8g"}`,
      `--pids-limit=${this.opts.pidsLimit ?? 256}`,
      `--network=${this.opts.network}`,
      "-e",
      `ADAPTER_NAME=${adapterName}`,
      // Disable CLI telemetry and non-essential outbound traffic.
      "-e",
      "DO_NOT_TRACK=1",
      "-e",
      "DISABLE_TELEMETRY=1",
      "-e",
      "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
      // Bypass forward proxy for internal LLM gateway endpoints.
      "-e",
      `NO_PROXY=${Array.from(noProxyHosts).join(",")}`,
      "-v",
      `${this.opts.repoWorktreeDir}:/workspace/repo:rw`,
      "-v",
      `${policyDir}:/workspace/policy:ro`,
      "-v",
      `${ioDir}:/workspace/io:rw`,
    ];

    if (this.opts.egressProxyUrl) {
      args.push(
        "-e",
        `HTTP_PROXY=${this.opts.egressProxyUrl}`,
        "-e",
        `HTTPS_PROXY=${this.opts.egressProxyUrl}`
      );
    }
    if (this.opts.llmGatewayUrl) {
      args.push("-e", `LLM_GATEWAY_URL=${this.opts.llmGatewayUrl}`);
    }
    if (this.opts.ephemeralTaskToken) {
      args.push("-e", `LLM_TASK_TOKEN=${this.opts.ephemeralTaskToken}`);
    }
    if (process.env.LLM_MODEL_NAME) {
      args.push("-e", `LLM_MODEL_NAME=${process.env.LLM_MODEL_NAME}`);
    }
    args.push(image);
    return args;
  }

  /** Archives sandbox artifacts safely: skips symlinks and redacts text/JSON logs. */
  archiveArtifacts(task: TaskInput, artifactsDir: string, stderr: string): string {
    const destDir = join(
      this.opts.archiveRootDir,
      task.task_id,
      `attempt-${task.run_attempt}`
    );
    mkdirSync(destDir, { recursive: true });

    const skippedSymlinks: string[] = [];
    if (existsSync(artifactsDir)) {
      this.copyArtifactsSafely(artifactsDir, destDir, skippedSymlinks);
    }

    const extraWarn =
      skippedSymlinks.length > 0
        ? `\n[security] Blocked and skipped symlink(s) in sandbox artifacts: ${skippedSymlinks.join(", ")}`
        : "";
    writeFileSync(
      join(destDir, "runner-stderr.log"),
      redactSecrets(`${stderr}${extraWarn}`),
      "utf-8"
    );
    return destDir;
  }

  private copyArtifactsSafely(srcDir: string, destDir: string, skippedSymlinks: string[]): void {
    mkdirSync(destDir, { recursive: true });
    for (const entry of readdirSync(srcDir)) {
      const srcPath = join(srcDir, entry);
      const destPath = join(destDir, entry);
      const stat = lstatSync(srcPath);

      // Never follow symlinks created inside the container to avoid leaking host files.
      if (stat.isSymbolicLink()) {
        skippedSymlinks.push(entry);
        continue;
      }
      if (stat.isDirectory()) {
        this.copyArtifactsSafely(srcPath, destPath, skippedSymlinks);
        continue;
      }
      if (!stat.isFile() || stat.size > MAX_ARCHIVE_FILE_BYTES) {
        continue;
      }

      const lower = entry.toLowerCase();
      const dotIdx = lower.lastIndexOf(".");
      const ext = dotIdx >= 0 ? lower.slice(dotIdx) : "";
      if (REDACTABLE_EXTS.has(ext)) {
        const clean = redactSecrets(readFileSync(srcPath, "utf-8"));
        writeFileSync(destPath, clean, "utf-8");
      } else {
        writeFileSync(destPath, readFileSync(srcPath));
      }
    }
  }

  private buildExcerpt(archivedDir: string, stderr: string): string {
    const verifyLog = join(archivedDir, "verify.log");
    const safeContent = readRegularFileSafely(verifyLog, MAX_EXCERPT_FILE_BYTES);
    const raw = safeContent !== null ? `${safeContent}\n${stderr}` : stderr;
    return buildSafeLogExcerpt(raw);
  }

  private spawnWithTimeout(
    cmd: string,
    args: string[],
    containerName: string,
    timeoutMs: number
  ): Promise<{ exitCode: number; stderr: string; timedOut: boolean }> {
    return new Promise((resolve) => {
      // Ignore stdout to prevent pipe-buffer deadlocks (64 KB default on Linux).
      const child = spawn(cmd, args, { stdio: ["ignore", "ignore", "pipe"] });
      const stderrCollector = createBoundedStderrCollector();
      let timedOut = false;

      // Continuously drain stderr while capping retained memory at 256 KB (head 64 KB + tail 192 KB).
      child.stderr.on("data", (chunk: Buffer) => {
        stderrCollector.append(chunk);
      });

      const timer = setTimeout(() => {
        timedOut = true;
        try {
          execFileSync("docker", ["rm", "-f", containerName], {
            stdio: "ignore",
            timeout: 15_000,
          });
        } catch {
          child.kill("SIGKILL");
        }
      }, timeoutMs);

      const finish = (code: number | null, extraMsg?: string): void => {
        clearTimeout(timer);
        resolve({
          exitCode: code ?? 40,
          stderr: extraMsg ?? stderrCollector.getText(),
          timedOut,
        });
      };

      child.on("close", (code) => finish(code));
      child.on("error", (err) => finish(40, err.message));
    });
  }
}

/**
 * Finds and forcefully removes orphaned sandbox containers tagged with reddragon.managed=true.
 * Uses explicit timeouts so unresponsive Docker daemons cannot hang doctor --gc.
 */
export function gcOrphanContainers(
  execFn: (cmd: string, args: string[], opts: { encoding: "utf-8"; timeout: number }) => string = (
    cmd,
    args,
    opts
  ) => execFileSync(cmd, args, { ...opts, stdio: ["ignore", "pipe", "pipe"] })
): { removed: string[]; errors: string[] } {
  const removed: string[] = [];
  const errors: string[] = [];
  let rawIds = "";
  try {
    rawIds = execFn("docker", ["ps", "-aq", "--filter", "label=reddragon.managed=true"], {
      encoding: "utf-8",
      timeout: 15_000,
    });
  } catch (err) {
    errors.push(err instanceof Error ? err.message : String(err));
    return { removed, errors };
  }

  const ids = rawIds
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
  for (const id of ids) {
    try {
      execFn("docker", ["rm", "-f", id], { encoding: "utf-8", timeout: 15_000 });
      removed.push(id);
    } catch (err) {
      errors.push(`${id}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return { removed, errors };
}
