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
  /** 隔离内部网络（默认 DENY ALL，仅可访问受控正向代理与私有化 LLM 网关） */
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
  /** 可选：向宿主机查询当前 LLM 网关真实审计信息的钩子 */
  resolveAuthoritativeFacts?: (
    taskId: string,
    runAttempt: number
  ) => Promise<SandboxExecutionResult["authoritativeFacts"]>;
}

/** 从受保护主干导出到只读快照目录的文件（保留原始相对目录层级） */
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

/** 需要进行凭据脱敏的文本产物扩展名 */
const REDACTABLE_EXTS = new Set([".log", ".json", ".txt", ".md", ".xml", ".csv", ".yaml", ".yml"]);
/** 单个归档文件大小上限（10MB） */
const MAX_ARCHIVE_FILE_BYTES = 10 * 1024 * 1024;
/** 日志摘要读取上限（256KB） */
const MAX_EXCERPT_FILE_BYTES = 256 * 1024;
/** stderr 内存滚动缓冲上限：保留前 64KB + 尾 192KB = 256KB */
const MAX_STDERR_HEAD_BYTES = 64 * 1024;
const MAX_STDERR_TAIL_BYTES = 192 * 1024;

/** 安全读取普通文件（拒绝符号链接并限制最大字节数），供日志摘要复用 */
export function readRegularFileSafely(filePath: string, maxBytes: number): string | null {
  if (!existsSync(filePath)) return null;
  const stat = lstatSync(filePath);
  if (stat.isSymbolicLink() || !stat.isFile()) return null;
  const buf = readFileSync(filePath);
  if (buf.byteLength <= maxBytes) return buf.toString("utf-8");
  return `${buf.subarray(0, maxBytes).toString("utf-8")}\n...[文件内容超出 ${maxBytes} 字节上限，已截断]`;
}

/** 构造有界 stderr 滚动收集器：按字节硬限前 64KB + 尾 192KB = 256KB，防止失控容器打爆宿主机内存 */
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
      return `${headBuf.toString("utf-8")}\n...[stderr 超出 ${maxHeadBytes + maxTailBytes} 字节上限，中间内容已截断]...\n${tailBuf.toString("utf-8")}`;
    },
    isTruncated: () => truncated,
    getBufferedBytes: () => headBuf.byteLength + tailBuf.byteLength,
  };
}

/**
 * 零凭据 Docker 沙箱运行器：
 * 1. 保留目录层级导出受保护主干快照（:ro）；
 * 2. 注入 NO_PROXY 与禁遥测变量，确保数据不出境且不绕过内部网关；
 * 3. 超时后强杀容器并返回标准退出码 30；
 * 4. 清理临时目录前先脱敏归档 artifacts/，供下轮自愈与飞书卡片引用。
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
      toolchain.stack
    );

    try {
      const { exitCode, stderr, timedOut } = await this.spawnWithTimeout(
        "docker",
        args,
        containerName,
        task.budgets.max_wall_time_sec * 1000
      );

      // 无论退出码为何值，先脱敏归档产物再清理临时目录；摘要优先读取安全归档后的 verify.log
      const archivedDir = this.archiveArtifacts(task, artifactsDir, stderr);
      const logExcerpt = this.buildExcerpt(archivedDir, stderr);

      if (timedOut) {
        return {
          exitCode: 30,
          untrustedResult: null,
          stderr: redactSecrets(`容器执行超过预算时间 (${task.budgets.max_wall_time_sec}s)，已强制终止。\n${stderr}`),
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

  /** 按原始相对目录层级导出受保护主干策略文件，并为 .sh 验证脚本赋予可执行权限 */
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
        // 可选策略文件允许跳过；若任务配置了 verify_command 但未导出，将由 _common.sh Fail-Closed 拦截
      }
    }
  }

  /** 构造受限 Docker 启动参数（纯函数便于单测验证） */
  buildDockerArgs(
    containerName: string,
    adapterName: string,
    image: string,
    ioDir: string,
    policyDir: string,
    stack?: ToolchainProfile["stack"]
  ): string[] {
    const uid = this.opts.hostUid ?? process.getuid?.() ?? 1000;
    const gid = this.opts.hostGid ?? process.getgid?.() ?? 1000;

    // Go 的 go test 会在 /tmp 下编译并执行临时二进制，需移除 noexec；其他栈保持默认最小权限
    const needsExecTmp = stack === "go" || image.includes("rd-sandbox-go");
    const tmpMount = needsExecTmp ? "/tmp:rw,nosuid,size=1g" : "/tmp:rw,noexec,nosuid,size=1g";

    const noProxyHosts = new Set(["localhost", "127.0.0.1", "reddragon-llm-gateway"]);
    if (this.opts.llmGatewayUrl) {
      try {
        const host = new URL(this.opts.llmGatewayUrl).hostname;
        if (host) noProxyHosts.add(host);
      } catch {
        // 忽略非法 URL，保留默认 NO_PROXY 列表
      }
    }

    const args = [
      "run",
      "--rm",
      "--name",
      containerName,
      "--user",
      `${uid}:${gid}`,
      "--cap-drop=ALL",
      "--security-opt=no-new-privileges",
      "--read-only",
      "--tmpfs",
      tmpMount,
      // 为只读根文件系统下的 git config --global 与 Agent CLI 缓存提供一次性内存 HOME，容器销毁即清空
      "-e",
      "HOME=/tmp",
      `--cpus=${this.opts.cpus ?? "4"}`,
      `--memory=${this.opts.memory ?? "8g"}`,
      `--pids-limit=${this.opts.pidsLimit ?? 256}`,
      `--network=${this.opts.network}`,
      "-e",
      `ADAPTER_NAME=${adapterName}`,
      // 强制关闭各类 CLI 遥测与非必要外连
      "-e",
      "DO_NOT_TRACK=1",
      "-e",
      "DISABLE_TELEMETRY=1",
      "-e",
      "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
      // 强制内部 LLM 网关（含自定义域名/内网 IP）不经过正向代理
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

  /** 安全归档沙箱产物：拒绝符号链接越权，并对所有文本日志/JSON 执行凭据脱敏 */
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
        ? `\n[security] 已拦截并跳过沙箱产物中的符号链接: ${skippedSymlinks.join(", ")}`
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

      // 严禁跟随容器内创建的符号链接，防止读取宿主机敏感文件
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
      // stdout 置为 ignore，避免未消费管道缓冲区写满（Linux 默认 64KB）导致子进程阻塞死锁
      const child = spawn(cmd, args, { stdio: ["ignore", "ignore", "pipe"] });
      const stderrCollector = createBoundedStderrCollector();
      let timedOut = false;

      // 持续消费 stderr 流（防止写管道阻塞），但内存累计硬限 256KB（前 64KB + 尾 192KB）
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
