# RedDragon

面向 `yqg-agent/reddragon` 的 **Agent 无关全自动研发编排系统**：把安全边界与质量门禁下沉到环境、宿主机与受保护 CI 中，复用 GitHub Actions 与现有工程工具链，支持自适应技术栈、多端点白名单模型（含异构安全评审）与飞书交互审批。

> 核心原则：**策略归主干、执行归沙箱、编排归状态机、放行归确定性门禁。**

## 目录导航

* `doc/design/REDDRAGON_DESIGN.md` — 总体架构设计（5 层解耦、信任边界、持久化状态机与路线图）
* `doc/specs/` — 六份工程契约规范：`HARNESS_SPEC`、`RISK_POLICY`、`SECURITY_GATE`、`ESCALATION_PROTOCOL`、`RELEASE_PLAYBOOK`、`METRICS_GUARDRAILS`
* `policies/` — 机器可读策略配置（`risk-policy.yaml`、`security-policy.yaml`、`reliability-checklist.yaml`、`semgrep/baseline.yml` 离线规则集）
* `harness/` — 零凭据沙箱镜像（`sandbox/`）、多 Agent 适配器（`adapters/`）、中英文指令静态检查（`prompt-audit/`）
* `skills/verify/run.sh` — 受保护端到端自检脚本（`prompt-audit` + 类型检查 + 全量单测/红队测试）
* `orchestrator/` — TypeScript（Node.js 22+）编排器，内置 `node:sqlite`（WAL）持久化、无第三方漏洞依赖
* `evals/` — 评审器历史事故 Eval 基准集目录（`tuning/`、`holdout/`、`pending/`）
* `.github/workflows/` — 双工作区隔离门禁与定时指令审计流水线（`actions/checkout` 已固定完整 Commit SHA）
* `scripts/pilot-run.sh` — 本地安全试跑脚本（独立克隆隔离 `.git`，不修改 `main`、不自动 push）

## 本地快速试跑

前提：本机已启动 Docker Desktop，且本地 oMLX（默认 `http://127.0.0.1:8008`）在线。

```bash
# 1. 构建沙箱镜像（直连 Docker Hub 慢时可指定境内镜像源）
docker build --build-arg NODE_BASE_IMAGE=docker.m.daocloud.io/library/node:22-slim \
  -f harness/sandbox/Dockerfile.base -t rd-sandbox-base:latest .
docker build -f harness/sandbox/Dockerfile.node -t rd-sandbox-node:latest .

# 2. 配置环境变量（.env 已被 .gitignore 忽略，严禁提交真实密钥）
cp .env.example .env
# 编辑 .env，填入 ZHIPU_API_KEY 与 OMLX_API_KEY

# 3. 运行本地端到端试跑（默认配对：glm-5.3-flash 编码/评审 + qwen4-free 异构安全评审）
./scripts/pilot-run.sh
```

## 常用验证命令

```bash
# 端到端自检（指令静态检查 + TypeScript 严格检查 + 全量 54 条单元/红队测试）
./skills/verify/run.sh

# 仅编排器检查
cd orchestrator && npm run build && npm test && npm audit

# 无真实容器/密钥的干跑检查
cd orchestrator && npx tsx src/entries/dispatch.ts --repo-dir "$(cd .. && pwd)" --trusted-ref main --dry-run
```

## 当前进度

* [x] 总体设计与 6 份工程规范（`doc/design/`、`doc/specs/`）
* [x] Phase 0 策略地基：`AGENTS.md`、`REVIEW.md`、`CODEOWNERS`（`@Yqghlx @yqg-agent`）、`policies/*.yaml`、`lint-agents.mjs`
* [x] 编排器核心：`SqliteStateStore`（路径锁/防重放/审计流水）、`ToolchainDetector`、`TrustedPolicy`、`DualReviewEngine`、`CompliantGatewayReviewClient`（多端点路由 + ZDR + 异构厂商校验）、`DockerSandboxRunner`、`FeishuAppNotifier` & 回调 HTTP 服务、`ci-entry`、`ArtifactReleaseController`、`CircuitBreaker`、`test-report-parser`、`eval-runner`
* [x] 沙箱镜像与适配器：`rd-sandbox-base` / `rd-sandbox-node`（预装 `claude 2.1.358`）、`claude-code` / `codex` / `opencode` / `gemini-cli` 适配器与 `squid-egress-proxy.conf`
* [x] GitHub Actions 双工作区隔离流水线（`actions/checkout` 已固定完整 Commit SHA）
* [x] 本地真实沙箱端到端试跑通过：`L0`（`glm-5.3-flash`）与 `L1`（`glm-5.3-flash` + 本地 oMLX `qwen4-free` 异构安全评审）均跑通并安全挂起至 `HUMAN_GATE`
* [x] 安全与运行时 P0 修复完成并固化回归测试（`p0-security-regression` / `p0-runtime-regression`）：
  * 增量复审防绕过（Track B 始终审全量 Diff + `verifyPreviousBlockers` 回归核验）
  * 飞书异常升级卡片禁用 `APPROVE` 按钮、回调强校验可审批态、L2 角色隔离覆盖检查
  * Squid `CONNECT SSL_ports` 隧道放行与 CI Gitleaks/Semgrep 离线规则 Fail-Closed
  * 沙箱导出 `skills/verify/run.sh`（`0o755`）且缺失时 Fail-Closed、`mawk` 兼容的 NUL 暂存解析及子目录 `.env` 过滤
  * 产物归档拦截符号链接越权并对文本日志脱敏
  * 生产发布卡片透传 `headSha` 并强校验 `AWAITING_HUMAN` 防重入
  * `ci-entry` 报告缺失/为空 Fail-Closed 并支持按环境变量自动接线双轨 AI 评审
* [x] 运行时 P1 闭环修复完成：
  * `circuit_breakers` 持久化并在 `dispatch` 入口强制拦截派发、单向收紧 `l0_auto_merge`
  * 发布控制器 `deploy` / `rollback` 异常兜底与脱敏告警，避免卡死 `RUNNING`
  * `DockerSandboxRunner` 动态追加网关主机到 `NO_PROXY`、仅 Go 栈放开 `/tmp` 可执行
  * `dispatch` 默认使用独立克隆隔离工作区并支持透传权威账本回调；`pilot-run.sh` 预装克隆目录依赖并传递 `--isolated`

## 后续待办

* [ ] 使用仓库所有者 `@yqg-agent` 开启 `main` Branch Protection（PR 1 人审批、新提交作废旧审批、CODEOWNERS、会话解决、禁强推/删分支）
* [ ] 选定首个真实业务仓库并接入 `Self-Hosted Runner`（预装 `gitleaks`/`semgrep`）与 Squid 正向出网代理（`sandbox-isolated`，部署前执行 `squid -k parse` 校验）
* [ ] 按需接入飞书自建应用交互回调（`FeishuCallbackHandler` + `open_id ↔ GitHub login` 映射）
* [ ] 积累历史 PR / Revert 案例填入 `evals/`，评估达标后再逐步将门禁从 `observe` 切至 `enforce`
