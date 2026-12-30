> **English (Primary)**: [README.md](./README.md) · **最近核验**：`2026-12-30`

# RedDragon 参考文档索引

本索引汇总支撑 RedDragon **Agent 无关全自动研发治理与验证控制面**（Agent-Agnostic Governance & Verification Control Plane）的外部工程参考、开放标准与行业实践。

> **版权说明**：为避免第三方全文转载版权风险，本仓库仅保留原始规范直链与面向 RedDragon 架构/模块的原创要点提炼。

## 维护公约

1. **正式条目硬上限 15 条**：新增条目必须淘汰或合并现有条目，避免膨胀为剪报夹。
2. **必须具备具体映射**：每条正式参考都必须在 `RedDragon 映射` 列中指向仓库内真实存在的规范、策略、工作流或源码模块，否则不予收录。
3. **表格仅收 Permalink**：正式参考条目必须指向具体单篇文章、规范页或带锚点文档，严禁使用公司官网首页或滚动更新的博客列表页。
4. **防腐烂且不阻塞 PR**：记录发布日期（如有）与核心要点（即使远端改版 404，工程依据仍保留）；**不要**把外链巡检放进阻塞 PR 的 CI（`openai.com`、`anthropic.com` 等站点对 CI Runner IP 常触发 WAF `403`/`429` 误报）。
5. **深度对照扩展口**：常规条目统一维护在本表；仅当单一主题确需超过 150 行的架构级深度对照时，允许单独新增无数字前缀、无空格的 kebab-case 成对文档（`<slug>.md` + `<slug>.zh-CN.md`）。

---

## 1. Harness 工程与 Agent 指令规范

| # | 参考资料（直链与日期） | 来源 | 核心要点 | RedDragon 映射 |
| :-: | --- | --- | --- | --- |
| 1 | [AGENTS.md Specification](https://agents.md/) | Open Standard | 跨编码 Agent 通用的仓库级指令开放约定，避免治理规则绑定单一工具。 | `AGENTS.md`、`harness/prompt-audit/lint-agents.mjs` |
| 2 | [Best Practices for Claude Code](https://code.claude.com/docs/en/best-practices) | Anthropic | 给 Agent 可验证的目标与退出条件，保持上下文精简，在独立沙箱/工作树中隔离并发任务并关闭遥测，让人类只介入高杠杆决策点。 | `AGENTS.md`、`skills/verify/run.sh`、`doc/specs/HARNESS_SPEC.md` |
| 3 | [Rethinking Claude Code Best Practices](https://claude.dev/blog/rethinking-claude-code-best-practices/)（2026-12-16） | Anthropic | 将防线从 Prompt 下沉为确定性环境约束（宿主机 Git 校验、容器只读挂载、受保护 CI），定期清理过期指令，并用显式超时、阶段独立预算和费用硬熔断约束长会话。 | `AGENTS.md`、`REVIEW.md`、`.github/workflows/reddragon-prompt-audit.yml` |
| 4 | [Harness Engineering: Leveraging Codex in an Agent-First World](https://openai.com/index/harness-engineering-leveraging-codex-in-an-agent-first-world/) | OpenAI | 将仓库规范、环境反馈与机械校验沉淀为 Agent 可消费的确定性控制面。 | `orchestrator/src/state-machine.ts`、`orchestrator/src/detector/toolchain-detector.ts` |
| 5 | [Managed Agents: Decoupling the Brain from the Hands](https://www.anthropic.com/research/managed-agents)（2026-04-08） | Anthropic | 将编排大脑与受限执行器彻底解耦，使执行环境无状态、可替换、可审计。 | `orchestrator/` 控制面 vs `harness/adapters/` |

## 2. 代码评审、验证与评测（Evals）

| # | 参考资料（直链与日期） | 来源 | 核心要点 | RedDragon 映射 |
| :-: | --- | --- | --- | --- |
| 6 | [Solving Code Review at Anthropic](https://claude.dev/blog/solving-code-review-at-anthropic/)（2026-10-15） | Anthropic | 以“不提高回滚率的前提下最小化人类评审时间”为目标：并发专项评审 + 独立 Voter 投票降噪（硬性保留确定性安全告警与历史未修复阻断项），限制 Nit 数量并按 `fingerprint` 去重。 | `orchestrator/src/reviewers/dual-review.ts`、`REVIEW.md` |
| 7 | [Our PRs Doubled Every 45 Days](https://claude.dev/blog/our-prs-doubled-every-45-days/)（2026-12-08） | Anthropic | 依托可调优的风险分级审批策略、真实事故评测集与压缩修复轮次，在 PR 吞吐量暴增时同步压降回滚率。 | `policies/risk-policy.yaml`、`doc/specs/RISK_POLICY.md`、`doc/specs/METRICS_GUARDRAILS.md` |
| 8 | [How the Claude Code Team Thinks About Verification](https://claude.dev/blog/how-the-claude-code-team-thinks-about-verification/)（2026-11-16） | Anthropic | 通过静态 + 动态双层防作弊保持验证器诚实，并将评审质量拆解为 `rawRecall`、`postVoterRecall`、`finalRecall` 与 `falsePositiveRate`，专门暴露 Voter 误杀真 Bug 的风险。 | `orchestrator/src/entries/eval-runner.ts`、`orchestrator/src/policy/trusted-policy.ts` |
| 9 | [Demystifying Evals for AI Agents](https://www.anthropic.com/research/demystifying-evals-for-ai-agents)（2026-01-09） | Anthropic | 严格拆分调优集（`tuning`）与独立盲测集（`holdout`），以不退步的回归门槛约束提示词、规则与模型变更。 | `evals/tuning/`、`evals/holdout/`、`orchestrator/src/entries/eval-runner.ts` |

## 3. 沙箱隔离、CI/CD 与供应链安全

| # | 参考资料（直链与日期） | 来源 | 核心要点 | RedDragon 映射 |
| :-: | --- | --- | --- | --- |
| 10 | [How We Contain Claude Across Products](https://www.anthropic.com/research/how-we-contain-claude)（2026-05-25） | Anthropic | 零凭据沙箱 + 环境/模型/外部不可信内容三层纵深防御；概率性分类器永远不能替代硬隔离边界。 | `orchestrator/src/runner/docker-runner.ts`、`harness/sandbox/squid-egress-proxy.conf`、`doc/specs/SECURITY_GATE.md` |
| 11 | [Inside the Codex Sandbox](https://openai.com/index/inside-the-codex-sandbox/) | OpenAI | 以 OS/容器级文件系统与网络隔离阻断越权读写与静默外连。 | `harness/sandbox/Dockerfile.*`、`orchestrator/src/runner/docker-runner.ts` |
| 12 | [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/top-10-for-agentic-applications-2026/) | OWASP | 体系化覆盖 `ASI01`–`ASI10`（目标劫持、工具滥用、身份与权限滥用、供应链风险、意外 RCE、级联故障、人机信任利用、失控 Agent 等），并承接 OWASP LLM Top 10 基线。 | `doc/specs/SECURITY_GATE.md`、`orchestrator/src/policy/trusted-policy.ts`、`orchestrator/src/hitl/feishu-callback.ts`、`orchestrator/src/hitl/github-pr-provider.ts` |
| 13 | [Securely Using `pull_request_target`](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)（延伸：[Preventing Pwn Requests](https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/)） | GitHub | 严禁在持有密钥或写权限的高信任触发器中检出并执行 Fork PR 代码，严格分离密钥边界与不可信执行。 | `.github/workflows/reusable-gate.yml`、`.github/workflows/reddragon-prompt-audit.yml` |
| 14 | [SLSA v1.2 — Build & Source Tracks](https://slsa.dev/spec/v1.2/tracks) | OpenSSF / SLSA | 端到端解耦并验证源码轨道（受保护主干、评审强制与历史完整性）与构建轨道（不可变制品溯源）。 | `CODEOWNERS`、Commit SHA 强绑定、`doc/specs/RELEASE_PLAYBOOK.md` |
| 15 | [OpenSSF Scorecard — Pinned-Dependencies](https://github.com/ossf/scorecard/blob/main/docs/checks.md#pinned-dependencies) | OpenSSF | 将 GitHub Actions 锁定到完整 40 位 Commit SHA、容器镜像锁定到 `@sha256:` 摘要，并配合最小 `permissions` 声明防御可变 Tag 供应链投毒。 | `.github/workflows/reusable-gate.yml`、`harness/sandbox/Dockerfile.gate`、`orchestrator/src/cli.ts` |

---

## 延伸追踪源（Upstream Engineering Feeds）

> **说明**：仅用于持续跟踪行业工程演进动态，**不作为** RedDragon 具体架构决策或策略条文的直接引用锚点。

* [claude.dev — Anthropic Developer Blog](https://claude.dev/)
* [Anthropic Engineering](https://www.anthropic.com/engineering)
* [OpenAI Developer Blog](https://developers.openai.com/blog)
* [GitHub Actions Security Reference](https://docs.github.com/en/actions/reference/security)
* [OWASP Agentic Security Initiative](https://genai.owasp.org/initiatives/agentic-security-initiative/)
