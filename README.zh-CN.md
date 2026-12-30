# RedDragon

面向中文研发团队的 **Agent 无关全自动研发治理与验证控制面**（Agent-Agnostic Governance & Verification Control Plane）：不取代 Claude Code、Codex CLI、OpenCode、Gemini CLI 等编码执行器，而是把安全边界、防作弊检查、异构安全审查与分级人工门禁下沉到环境、宿主机与受保护 CI 中。

> **English (Primary)**: [README.md](./README.md) · 核心原则：**策略归主干、执行归沙箱、编排归状态机、放行归确定性门禁。**
>
> 自本次国际化改造起，仓库主语言已切换为**英文（默认）**，运行期输出可通过环境变量 `REDDRAGON_LANG=zh-CN` 切换回简体中文。本文档作为中文辅助概览保留。

## 5 分钟零基础设施接入

默认 `public-cloud` 预设不需要部署 Squid 代理、公网回调服务器或飞书自建应用：

```bash
# 1. 初始化任意业务仓库（自动探测技术栈并生成 .reddragon/、policies/、20 行接入工作流）
npx https://github.com/yqg-agent/reddragon/releases/download/v0.1.0/yqg-agent-reddragon-0.1.0.tgz init --preset public-cloud

# 2. 环境自检（Git / Node / Docker / Gitleaks / Semgrep / 离线基线规则完整性）
npx https://github.com/yqg-agent/reddragon/releases/download/v0.1.0/yqg-agent-reddragon-0.1.0.tgz doctor
```

* 业务仓接入工作流仅调用受控 `.github/workflows/reusable-gate.yml`（三区物理隔离：不可变门禁镜像 `:ro` 挂主干策略与 PR 数据，严禁在持有 `LLM_API_KEY` 的 Job 内执行目标仓任何构建/测试脚本）。
* 默认启用零设施 `github-pr` 审批协议（`mode: team` 双人双角色或 `mode: solo` 双方案），遇到 Fork PR / Dependabot / 只读 Token HTTP 403 自动降级至 `GITHUB_STEP_SUMMARY`。
* 企业内网可一键切换 `airgapped-enterprise` 预设（Self-Hosted Runner + Squid 白名单出网 + 逐模型 ID 锁死 + 飞书双向卡片 + 制品探活回滚）；本机个人开发可选 `local-solo`（仅放行回环推理服务）。

## 目录导航

* `doc/design/REDDRAGON_DESIGN.md`（中文辅助：[REDDRAGON_DESIGN.zh-CN.md](./doc/design/REDDRAGON_DESIGN.zh-CN.md)）— 总体架构设计（5 层解耦、信任边界、持久化状态机与路线图）
* `doc/specs/` — 六份工程契约规范（英文为主，均附 `*.zh-CN.md` 中文副本）：`HARNESS_SPEC`、`RISK_POLICY`、`SECURITY_GATE`、`ESCALATION_PROTOCOL`、`RELEASE_PLAYBOOK`、`METRICS_GUARDRAILS`
* `doc/references/`（[README.zh-CN.md](./doc/references/README.zh-CN.md)）— 15 条跨厂商工程参考与开放标准索引及 5 个延伸追踪源（英文为主，附中文镜像）
* `presets/` — 三套环境预设基线（`public-cloud.yaml`、`local-solo.yaml`、`airgapped-enterprise.yaml`）
* `policies/` — 机器可读策略配置（`risk-policy.yaml`、`security-policy.yaml`、`reliability-checklist.yaml`、`semgrep/baseline.yml` 离线规则集）
* `harness/` — 沙箱镜像（含不可变门禁镜像 `Dockerfile.gate`）、多 Agent 适配器（`adapters/`）、中英文指令静态检查（`prompt-audit/`）
* `skills/verify/run.sh` — 受保护端到端自检脚本（`prompt-audit` + 类型检查 + 全量 `node:test`）
* `orchestrator/` — TypeScript 编排器与 `@yqg-agent/reddragon` CLI（`init | doctor | gate | confirm-l2 | dispatch`；无状态命令需 Node `>= 20.11.0`，持久态命令懒加载内置 `node:sqlite` 需 `>= 22.5.0`；`npm audit` 0 漏洞）
* `evals/` — 公开脱敏/合成基准评测集（`tuning/` 8 个、`holdout/` 6 个、`pending/`，关键词采用中英双语精确并集）
* `.github/workflows/` — 双工作区门禁、`reusable-gate.yml` 三区隔离可复用工作流与定时指令审计流水线（`actions/checkout` 已固定完整 Commit SHA）
* `scripts/` — 本地安全试跑（`pilot-run.sh`）与白名单资产打包脚本（`bundle-assets.mjs`）

## 常用验证命令

```bash
# 端到端自检（指令静态检查 + TypeScript 严格检查 + 全量单元/红队测试）
./skills/verify/run.sh

# 编排器构建、打包与安全审计
cd orchestrator && npm run build && npm run build:pkg && npm pack --dry-run && npm test && npm audit

# 构建不可变门禁镜像（直连 Docker Hub 慢时可传 --build-arg NODE_BASE_IMAGE=...）
docker build -f harness/sandbox/Dockerfile.gate -t reddragon-gate:local .

# 无真实容器/密钥的干跑检查
cd orchestrator && npx tsx src/entries/dispatch.ts --repo-dir "$(cd .. && pwd)" --trusted-ref main --dry-run
```

## 当前进度（`v0.1.0` 代码就绪）

* [x] **PR-01**：运行时前置阻塞项收口（`HUMAN_GATE`/`MERGE_QUEUE` 持锁 + `expires_at` TTL、真实费用硬熔断 `BUDGET_EXCEEDED`、空 Diff 拦截、`safeGit` `core.quotepath=false` 与配置隔离、工作流 Fork 隔离与 `sender` 权限校验）
* [x] **PR-02**：正交 5 层配置体系、3 套 Preset、单调不可降级合并算子、`Policy Diff Guard`、`model_policy_mode`（`strict_id` / `endpoint_and_prefix` / `loopback_only`）、去个人/私网硬编码与适配器映射下沉
* [x] **PR-03**：`HitlProvider` 统一接口 + 零设施 `github-pr` 默认实现（6 档退出码 `0/10/11/12/13/40`、Check Run 前缀、Step Summary 兜底、403 自动降级、大 Diff 阻断、真实 REST API 跨轮次防死循环、`mode: solo` 双方案）
* [x] **PR-04**：统一 CLI 入口（`src/cli.ts`）、三级确定性资产定位器（`src/assets.ts`）、`node:sqlite` 懒加载版本守卫、`bundle-assets.mjs` 与 `Dockerfile.gate`
* [x] **PR-05**：三区隔离可复用工作流 `.github/workflows/reusable-gate.yml`（强制校验 `@sha256:` 不可变摘要、UID 对齐、只读硬隔离、环境变量防注入）
* [x] **PR-06**：开源合规清场（`LICENSE` Apache-2.0、`SECURITY.md`、`CONTRIBUTING.md`、`README.en.md`、参考文章外链化、移除原 1.55MB 二进制 PDF、灌入 14 个 `evals/` 公开基准样本）

## `v0.1.0` 正式发版与外部接入待办

* [x] 使用仓库所有者 `@yqg-agent` 为 `main` 开启 Branch Protection（PR 1 人审批 + 作废旧审批 + CODEOWNERS + 必选 `pr-gate` 检查 + 禁强推/删除）
* [x] 在 CI 推送 `Dockerfile.gate` 至 `ghcr.io/yqg-agent/reddragon-gate`（Public，多架构 `linux/amd64, linux/arm64` `v0.1.0`，已附 SLSA Provenance）并锁定不可变摘要 `@sha256:a506e6de6c4bb7f5947a10c99b2dd0c929b3a6352951ab418d6a512af15da7e1`
* [x] 干净测试仓（`Yqghlx/reddragon-e2e-smoke` + Fork `yqg-agent/reddragon-e2e-smoke`）4 场景端到端联调全绿（同仓 PR / 滞后外部 Fork PR / 只读 Token 403 降级 / 独立 `reusable-confirm-l2.yml`）
* [x] 已通过 [GitHub Releases](https://github.com/yqg-agent/reddragon/releases/tag/v0.1.0) 正式发布 `v0.1.0`（`release-github.yml` 产物 `.tgz` + `SHA256SUMS` + SLSA 证明）及 `release-gate-image.yml`（npmjs.com 发包已改为按需手动触发 `release-npm.yml`）
* [ ] 在独立公开 Demo 仓录制 60 秒拦截-自愈-异构评审-审批闭环 GIF 并嵌入本 README

## 协议与安全

* 许可证：[Apache License 2.0](./LICENSE)
* 贡献规范：[CONTRIBUTING.md](./CONTRIBUTING.md)
* 漏洞披露与威胁模型：[SECURITY.md](./SECURITY.md)
