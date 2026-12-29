# RedDragon 全自动研发 Agent 架构设计方案（v2.0）

> **版本**：v2.1（已锁定关键环境决策）
> **状态**：设计定稿（可进入 Phase 0/1 实施）
> **适用仓库**：`yqg-agent/reddragon`
> **参考依据**：`doc/references/` 下 4 份工程实践文档
> **已锁定约束**：技术栈**自适应** · **GitHub Actions** · **飞书**自建应用审批 · **暂无** K8s 灰度/Feature Flag/APM 平台 · **白名单模型（含境外官方 ZDR / 境内合规 / 私有化）**
> **定位说明**：本方案在保留原 PDF 草案（未修改）合理分层思路的基础上，系统性修复了其**信任边界倒置、规则可绕过、规范缺失、代码/协议 Bug 及参考经验遗漏**等问题，并按已锁定的 5 项环境约束收敛为可直接落地的架构设计。

---

## 1. 背景、目标与非目标

### 1.1 背景

随着 Coding Agent 能承担越来越多的编码与修复任务，研发瓶颈从“写代码”转移到了**验证、评审、安全门禁、发布回滚与人类注意力分配**。行业实践表明：目前不存在可靠“黑盒全自动包圆”的单一产品；真正可落地的形态是 **Agent 无关的执行沙箱 + 确定性工程门禁 + 基于风险分级的人机协同（HITL）+ 可快速回滚的渐进发布**。

### 1.2 设计目标

1. **Agent 无关与可插拔**：底层执行器可在 Claude Code、Codex CLI、OpenCode、Gemini CLI 等工具间替换，安全边界与质量门禁不绑定任何单一 Agent 的内置特性。
2. **三权分立、不可绕过**：把一个变更拆成三个互不兼任的角色——**执行者**（在零凭据沙箱内写代码）、**审查者**（独立上下文与异构模型找问题）、**裁判者**（从受保护主干读取的确定性规则与人类审批）。
3. **优化“人类总成本”而非仅省审批**：同时跟踪交付效率与回滚/故障率，确保不会把 PR 审查时间转移到线上救火。
4. **先观测、后拦截、可退坡**：所有新门禁均支持 `off → observe → enforce` 三态切换，并在护栏指标恶化时自动收紧自动化权限。
5. **可恢复、可审计、可控成本**：任务状态持久化，每次决策/审批/评审结论严格绑定 `Commit SHA`，具备并发控制与硬费用熔断。

### 1.3 非目标（Non-Goals）

* **不追求高风险变更的 100% 无人值守**：资金、鉴权、加密、Schema 迁移、CI/策略文件永远需要显式人类审批。
* **不重复造代码托管与 CI/CD 底座**：复用 GitHub 的 Branch Protection / Rulesets、CODEOWNERS、Merge Queue、Environments 与 GitHub Actions。
* **不在 MVP 阶段自建全套云端 SaaS**：MVP 优先跑通单仓库受控闭环与可观测性，再扩展多仓库与多执行器。
* **不让 AI 替代团队的架构决策与方向判断**：需求值不值得做、跨系统模式演进仍由人类拍板。

---

## 2. 核心设计原则（吸取参考实践）

| 原则 | 具体含义 | 来源依据 |
| :--- | :--- | :--- |
| **约束在环境，不在 Prompt** | 能用容器边界、Git 权限、Linter、CI 强制执行的规则，一律迁出 Prompt；仅在 `AGENTS.md` 留一句朴素说明供规划器阅读。 | 参考文档 1、2 |
| **可信事实只来自主干与宿主机** | 策略文件、评审规则、验证脚本、真实 `changed_files` 与覆盖率，必须由宿主机/可信 CI 基于 `origin/main` 独立计算，绝不信任沙箱产物 `result.json`。 | 参考文档 2、4 |
| **验证等于真实运行** | 除单测/构建外，必须提供 `verify` 端到端冒烟能力，并按场景投资 E2E、属性测试（Property）与差分测试（Differential）。 | 参考文档 4 |
| **评审必须收敛** | 设定 Nit 数量上限与轮次上限；第 2 轮起只审增量 Diff 并禁止重复报告旧问题；同一类问题合并提示一次修全。 | 参考文档 3 |
| **可信作者 + 风险分级** | 只有受信任作者的 L0 低风险变更可走无人工审批通道；谁发起任务，谁对结果负责；Bot 的 Approve 永不计入人类审批名额。 | 参考文档 3 |
| **新门禁先跑 Observe** | 任何新策略/自动评审上线初期先仅记录“若开启会拦截什么”，用真实数据调优后再切 Enforce。 | 参考文档 4 |
| **用 Eval 评价评审器** | 把历史线上事故与 Revert 沉淀为带标准答案的 Eval 基准集（拆分调优集与测试集），每次改规则/换模型必须重跑评测。 | 参考文档 3、4 |
| **可逆优先、共享上下文** | 小步提交 + Feature Flag + 一键回滚；通过开放协作频道与按需生成的模块 Explainer 保持团队对代码库的理解。 | 参考文档 3 |

---

## 3. 总体架构（5 层解耦与信任边界）

```mermaid
flowchart TB
    subgraph L1["Layer 1: 可信策略与知识源 (Trusted Policy Plane · 仅读 origin/main)"]
        P1["AGENTS.md / REVIEW.md"]
        P2["risk-policy.yaml / reliability-checklist.yaml"]
        P3["可信验证脚本 verify 与策略引擎 (OPA / CI)"]
        P4["CODEOWNERS 与受保护分支规则"]
    end

    subgraph L2["Layer 2: 持久化编排引擎 (Orchestration Plane)"]
        O1["事件入口与鉴权 (Issue/PR/Cron/Alert)"]
        O2["持久化状态机 + 并发锁 + 预算账本 (SQLite/PostgreSQL)"]
        O3["任务调度与重试控制器 (阶段独立预算 + 指数退避)"]
    end

    subgraph L3["Layer 3: 执行与人工双面 (Execution & HITL Plane)"]
        H1["飞书自建应用 (交互卡片 + 验签回调 + 账号映射)"]
        E0["仓库栈探测器 (Toolchain Detector · 自适应匹配)"]
        E1["Agent 无关沙箱执行器 (零凭据容器 + 出网代理 + 禁遥测)"]
        E2["多 Agent 适配器 (Claude / Codex / OpenCode / Gemini)"]
    end

    subgraph L4["Layer 4: 宿主机验证与双轨评审门禁 (Verification & Review Gate)"]
        V1["宿主机独立后置校验 (git diff base...head / 路径 / 规模 / 防作弊)"]
        V2["GitHub Actions 确定性检查 (Build/Unit/E2E/SAST/SCA/Gitleaks/License)"]
        V3["Track A: 并发 Bug 评审 + 按文件触发可靠性检查 + 多票降噪"]
        V4["Track B: 合规私有化异构厂商安全评审 (不经降噪器丢弃)"]
        V5["双轨裁决归并 (DualReviewReport · 阻断 / 放行)"]
    end

    subgraph L5["Layer 5: 交付、观测与自进化 (Delivery & Eval Plane)"]
        D1["GitHub Merge Queue (对最新 main 重跑必选门禁)"]
        D2["可插拔发布器 (MVP: Staging 自动 + 探活 + 人工放行生产 + 一键回滚)"]
        D3["双边账本监控 + 自动熔断降级 + 历史事故 Eval 基准集"]
    end

    L1 -->|"只读挂载 / 双工作区隔离"| L2
    L1 -->|"不可篡改规则源"| L4
    O1 --> O2
    O2 --> O3
    O3 -->|"受限 task.json"| E0
    E0 --> E1 --> E2
    E2 -->|"Git Diff + 日志产物 (不可信)"| V1
    O2 -->|"推送审批/升级卡片"| H1
    H1 -->|"验签回调恢复"| O1
    V1 --> V2
    V2 --> V3
    V2 --> V4
    V2 -->|"确定性安全发现"| V5
    V3 --> V5
    V4 --> V5
    V5 -.->|"阻断项回灌"| O3
    V5 -->|"通过 (绑定 Commit SHA)"| O2
    O2 -->|"L0 可信免审 / 人类已批准"| D1
    D1 --> D2 --> D3
    D3 -.->|"回滚/事故 -> Eval 回归 + 规则草案 PR"| L1
```

### 3.1 关键信任边界（Trust Boundaries）

1. **沙箱内产出物默认不可信**：容器内的 `result.json`、`head_sha`、`changed_files`、`model`、`verification.passed` 仅用于观测与排障，**严禁用于风险定级、防作弊判定、异构模型校验或放行决策**。所有裁决数据由宿主机或可信 CI 直接读取 Git 仓库与受保护配置得出。
2. **双工作区隔离**：CI 执行门禁脚本时，PR 待审代码检出至 `pr-workspace/`（不可信，仅作为数据读取），编排器、策略与静态审计脚本强制从受保护主干检出至 `.reddragon-trusted/` 并从后者运行。
3. **验证脚本隔离**：`verify` 端到端冒烟脚本与测试基线配置文件受 `CODEOWNERS` 与 `protected_files` 双重锁定；CI 阶段以**主干版本**为准重新运行验证，防止 PR 篡改自身检查。
4. **凭据零入箱**：生产密钥、Git Push Token、发布凭证、Webhook URL 绝不进入沙箱容器。容器仅持有由内部 LLM 网关签发的单任务短时代理令牌（绑定模型白名单与费用硬上限）。

---

## 4. 端到端持久化状态机

所有任务状态、重试计数、审批记录与产物索引均写入持久化存储，确保等待人工审批数天或服务重启后可无损恢复；同一仓库/模块路径通过互斥锁避免并发任务互相踩踏。

```mermaid
stateDiagram-v2
    [*] --> INTAKE: 事件触发
    INTAKE --> QUEUED: 准入校验通过 / 计算初始风险与作者信任度
    INTAKE --> REJECTED: 鉴权失败 / 超并发 / 命中禁入规则

    QUEUED --> SANDBOX_CODING: 获取路径锁 + 创建隔离 Worktree 与容器
    SANDBOX_CODING --> HOST_AUDIT: 退出码 0(进入宿主机独立审计)
    SANDBOX_CODING --> SANDBOX_CODING: 退出码 40(基础设施故障，指数退避重试)
    SANDBOX_CODING --> LOCAL_FIX: 退出码 10(自检失败，消耗本地自愈预算，上限 3)
    SANDBOX_CODING --> ESCALATED: 退出码 20/30/未分类 或 重试/自愈预算耗尽

    HOST_AUDIT --> LOCAL_FIX: 独立 verify 失败(自愈≤3)
    HOST_AUDIT --> ESCALATED: 越权路径 / 密钥泄漏 / 疑似作弊 / 空 Diff / 预算耗尽
    HOST_AUDIT --> DUAL_REVIEW: 独立校验通过并重评风险

    LOCAL_FIX --> SANDBOX_CODING: 携带宿主机保留的失败日志摘要

    DUAL_REVIEW --> REVIEW_FIX: 存在 Important 或安全阻断(消耗评审整改预算，上限 3)
    DUAL_REVIEW --> ESCALATED: 评审整改预算耗尽 / 需人工豁免告警
    DUAL_REVIEW --> HUMAN_GATE: 需人工审批(L1/L2、非可信作者或未达自动放行条件)
    DUAL_REVIEW --> MERGE_QUEUE: L0 + 可信作者 + 全绿 + 熔断正常 + l0_auto_merge=enforce

    REVIEW_FIX --> SANDBOX_CODING: 仅回灌结构化问题(下一轮只审增量 Diff)

    HUMAN_GATE --> MERGE_QUEUE: 人类批准(绑定最新 Commit SHA)
    HUMAN_GATE --> REVIEW_FIX: 人类要求按意见返工
    HUMAN_GATE --> CLOSED: 人类关闭 PR / 转人工接管

    MERGE_QUEUE --> STAGING_DEPLOY: 最新 main 预合并重跑 CI 全绿
    STAGING_DEPLOY --> SMOKE_CHECK: 自动部署 Staging + 轻量探活/冒烟
    SMOKE_CHECK --> PROD_APPROVAL: 探活通过(L1/L2 人工放行生产，L0 可自动)
    SMOKE_CHECK --> ROLLED_BACK: Staging 探活失败
    PROD_APPROVAL --> PROD_DEPLOY: GitHub Environment 放行(保留上版 Artifact)
    PROD_DEPLOY --> PROD_VERIFY: 生产轻量探活与烟雾检查(持续窗口)
    PROD_VERIFY --> ROLLED_BACK: 连续探活异常 → 一键回滚 Artifact/Tag
    PROD_VERIFY --> COMPLETED: 观测窗口稳定通过
    MERGE_QUEUE --> REVIEW_FIX: 合并冲突 / 预合并 CI 失败

    ROLLED_BACK --> ESCALATED: 创建事故 Issue + Eval 案例 + 规则草案 PR
    COMPLETED --> [*]
    REJECTED --> [*]
    CLOSED --> [*]
    ESCALATED --> [*]
```

### 4.1 关键状态机约定（修复原方案缺陷）

1. **阶段预算解耦**：
   * `infra_retry_budget`（默认 2 次，指数退避 `10s / 30s`）：仅用于退出码 `40` 的网络/网关抖动。
   * `local_verify_budget`（默认 3 轮）：仅用于沙箱编码后的编译/测试/`verify` 自愈。
   * `review_remediate_budget`（默认 3 轮）：仅用于双轨评审阻断项整改。
   * `total_cost_budget_usd`（按风险级配置，如 L0=$2 / L1=$5 / L2=$10）：全局费用硬上限，同时在容器 CLI（`--max-budget-usd`）和 LLM 网关侧双层强制截断。
2. **语义精确的升级触发器**：区分 `APPROVAL_REQUIRED`（正常风险审批）、`AGENT_REQUESTED_HUMAN`（Agent 主动求助）、`BUDGET_EXCEEDED`、`FORBIDDEN_PATH_TOUCHED`、`TEST_TAMPERING_DETECTED`、`SECRET_LEAK_DETECTED`、`AUTO_REMEDIATE_EXHAUSTED`、`INFRA_FAILURE`、`CANARY_ROLLBACK_TRIGGERED`、`CIRCUIT_BREAKER_TRIPPED` 等，禁止混用。
3. **Commit SHA 强绑定**：任何新 Push 到 PR 的 Commit 自动作废历史评审结论与人类审批；恢复审批回调时必须比对回调携带的 `head_sha` 与仓库当前 `head_sha` 是否完全一致。

---

## 5. 核心工程规范索引（`doc/specs/`）

本方案的完整契约、策略、协议与阈值已拆分为 6 份无截断的独立规范文档：

| 规范文档 | 核心内容 | 解决原 PDF 方案的什么问题 |
| :--- | :--- | :--- |
| [HARNESS_SPEC.md](../specs/HARNESS_SPEC.md) | 沙箱挂载布局、输入/输出契约、退出码映射、`NO_PROXY` 与网关隔离、宿主机独立校验、日志保留策略、适配器规范 | 修复退出码永远映射 40、缺 `--max-budget-usd`、缺 `NO_PROXY`、无 git 身份、`artifacts` 被删、信任 `result.json` |
| [RISK_POLICY.md](../specs/RISK_POLICY.md) | L0/L1/L2 风险矩阵、可信作者名单、变更规模上限、双层防作弊（新增/删除/覆盖率/测试数）、异构模型厂商级规则、Observe → Enforce 过渡 | 修复 `tests/**` 误入无条件 L0、规模阈值未校验、防作弊仅扫 `.skip`、三点 Diff、同厂商伪异构 |
| [SECURITY_GATE.md](../specs/SECURITY_GATE.md) | SAST/SCA/Gitleaks/License 确定性扫描接入、AI 安全语义评审、双工作区与最小权限 CI、Issue 触发鉴权、Prompt Injection 防护、供应链与凭据治理 | **补齐原 PDF 缺失规范**；修复 `static-lint` 写权限与自改脚本漏洞、扫描结果未接入评审 |
| [ESCALATION_PROTOCOL.md](../specs/ESCALATION_PROTOCOL.md) | 强制人工介入条件、飞书交互卡片载荷、业务码校验与超时、`X-Lark-Signature` 验签回调与幂等恢复、账号映射与豁免审计 | **补齐原 PDF 缺失规范**；解决 Webhook 单向无回调、状态无持久化、缺豁免审计链 |
| [RELEASE_PLAYBOOK.md](../specs/RELEASE_PLAYBOOK.md) | Merge Queue 准入、Feature Flag 规范、分阶段持续时间窗口与核心业务指标、L2 可恢复多阶段推进、一键回滚与回滚后自进化 | 修复单次采样误回滚、L2 缺 50% 阶段与 `resumeRelease`、缺核心业务指标与 observe 过渡 |
| [METRICS_GUARDRAILS.md](../specs/METRICS_GUARDRAILS.md) | 双边账本（效率 vs 质量护栏）、评审收敛度、历史事故 Eval 基准集（调优集/测试集分离）、Flaky 治理、自动熔断降级、人类共享上下文 | **补齐原 PDF 缺失规范**；补回 Eval 评测、阶段召回率、Flaky 原则、共享上下文与熔断降级 |

---

## 6. 建议仓库结构（落地参考）

```text
reddragon/
├── AGENTS.md                        # 精简全局隐性上下文（单一事实源，中英文反模式审计）
├── REVIEW.md                        # 受保护主干评审规范（明确 Failure 定义、Nit 上限）
├── CODEOWNERS                       # 锁定策略、CI、verify、安全测试与核心目录
├── doc/
│   ├── references/                  # 已有 4 份参考实践文档
│   ├── design/                      # 设计总案（本文件）
│   └── specs/                       # 6 份工程契约规范（本章索引）
├── policies/
│   ├── risk-policy.yaml             # 风险矩阵、可信作者、规模阈值、防作弊规则
│   ├── reliability-checklist.yaml   # 按文件+Diff 行范围触发的历史故障清单
│   ├── security-policy.yaml         # SAST/SCA/Gitleaks/License 阻断等级与异构模型映射
│   └── opa/                         # 可选确定性策略校验规则
├── harness/
│   ├── sandbox/                     # 分语言工具链的基础沙箱镜像与 egress proxy 配置
│   ├── adapters/                    # 统一接口适配器（claude-code / codex / opencode / gemini）
│   └── prompt-audit/                # 静态 Linter（中英文反模式+Token 预算）与语义审计
├── skills/
│   └── verify/                      # 受保护的端到端冒烟验证脚本（含观察模式戳记）
├── evals/
│   ├── tuning/                      # 评审器调优集（来自历史 PR/Revert）
│   └── holdout/                     # 固定盲测集（防止针对 Eval 过拟合）
└── orchestrator/                    # 推荐 TypeScript (Node 22+) + SQLite/PostgreSQL
    ├── src/
    │   ├── store/                   # 持久化状态机、路径锁、审计日志与审批记录
    │   ├── policy/                  # 主干策略加载、三点 Diff、风险与防作弊引擎
    │   ├── runner/                  # Docker 沙箱执行器、日志归档、退避重试
    │   ├── reviewers/               # 增量双轨评审、多票降噪、确定性安全结果归并
    │   ├── hitl/                    # 飞书自建应用通知、验签回调服务与状态恢复
    │   ├── release/                 # 可恢复金丝雀控制器与持续窗口健康检查
    │   └── entries/                 # ci-entry / dispatch / callback-server / prompt-audit
    └── tests/                       # 单元、属性（Property）与端到端集成测试
```

---

## 7. 已锁定的技术选型与环境约束

### 7.1 已确认架构决策（ADR 摘要）

| 决策项 | 已锁定结论 | 对设计的直接影响 |
| :--- | :--- | :--- |
| **目标业务仓库技术栈** | **自适应（不写死单一语言）** | 新增 `Toolchain Detector` 与多语言沙箱 Profile，自动探测语言/包管理器/测试与覆盖率命令；支持仓库级 `.reddragon/profile.yaml` 显式覆盖（受主干保护） |
| **代码托管与 CI 平台** | **GitHub + GitHub Actions** | 全面对齐 Branch Protection / Rulesets、Merge Queue、Actions 双工作区隔离、Environments 审批保护与 Action 固定 Commit SHA |
| **审批与通知渠道** | **飞书（自建应用）** | 不引入 Discord/Slack 依赖；实现飞书 Interactive Card + `X-Lark-Signature` 验签回调 + `code === 0` 业务码校验 + `open_id ↔ GitHub login` 映射 |
| **灰度 / Flag / 指标平台** | **暂无** | 交付层不依赖 K8s/Argo Rollouts/Prometheus/Feature Flag；MVP 采用 **GitHub Environments + Staging 自动部署 + 轻量 HTTP/CLI 探活 + 人工确认生产发布 + Artifact/Tag 一键回滚**，预留 `ReleaseDriver` 接口供未来平滑接入灰度平台 |
| **数据合规与模型路由** | **白名单 + ZDR + 异构校验** | 允许私有化（`on_prem`）、境内合规（`cn_compliant`）及境外官方零数据留存 API（`global_zdr`，必须显式 `zero_data_retention: true`）；敏感仓可随时将 `enforce_no_cross_border` 设为 `true` 收紧为强制不出境；容器仍禁直连外网与遥测，所有调用经受控网关转发并保留不同厂商家族异构校验 |

### 7.2 推荐编排器选型

* **编排器语言**：TypeScript（Node.js 22+），原生契合 GitHub API、飞书开放平台 SDK 与 MCP 生态。
* **状态存储**：单节点 MVP 用 SQLite（WAL 模式）；多实例/生产部署升级为 PostgreSQL。
* **隔离运行层**：Docker / DevContainer（支持多语言 Profile 镜像分层构建与 Digest 锁定）。
* **策略校验**：初期用确定性 TypeScript 引擎 + YAML Schema 校验；规则复杂化后引入 OPA（Rego）。

### 7.3 剩余需在 Phase 0 对齐的落地参数

1. **合规模型白名单清单**：明确允许接入私有化 LLM 网关的编码模型、Bug 评审/投票模型与**异构安全评审模型**（至少 2 个不同厂商家族）。
2. **飞书自建应用凭证与回调公网/内网入口**：确认回调服务部署位置（内网反代 / 专线 / 网关）及 `open_id ↔ GitHub login` 映射源。
3. **GitHub 组织套餐与 Runner 形态**：确认是否使用 **Self-Hosted Runner**（推荐，因有数据不出境与内部私有化模型网关需求）以及 Merge Queue / Environments 是否已开通。
4. **首批试点业务仓库与探活方式**：选定 1–2 个试点仓库，确认其 Staging/Production 部署脚本与轻量健康检查地址（HTTP `/healthz` 或烟雾命令）。

---

## 8. 分阶段落地路线图（MVP 优先）

> 核心策略：**先收紧边界并跑 Observe，用真实数据验证收益，再放开自动化权限。**（建议总周期按 8–10 周估算，而非原方案过于乐观的 6 周。）

### Phase 0：合规网关与地基（第 1–2 周）
* **范围**：确认 §7.3 落地参数（合规模型白名单、Self-Hosted Runner、飞书自建应用）；落地精简 `AGENTS.md`、`REVIEW.md`、`CODEOWNERS`、GitHub Rulesets、私有化 LLM 网关与中英文 `lint-agents` 静态检查。
* **验收出口**：出网代理验证阻断全部境外域名与遥测；所有规范文件均在受保护主干且受 `CODEOWNERS` 保护。

### Phase 1：自适应沙箱与单仓库闭环（第 3–4 周）
* **范围**：实现持久化状态机（SQLite WAL + 路径锁 + 预算账本）、**`Toolchain Detector`（首批内置 Node/Python/Go/Java/.NET/Rust 探测规则）**、零凭据沙箱 + 单一主力适配器、宿主机独立后置校验与主干 `verify`。
* **模式**：`L0/L1/L2` 全部仍需人工审批合并（门禁先开 `observe`）。
* **验收出口**：不同技术栈的测试仓库均能被自动识别并匹配对应镜像与检查命令；红队用例（越权、`.skip`、删断言、`result.json` 伪造、`verify` 篡改、境外域名直连）100% 被拦截。

### Phase 2：双轨评审与飞书回调闭环（第 5–7 周）
* **范围**：落地 GitHub Actions 双工作区隔离 CI、确定性安全扫描结果归并、增量 Diff 复审 + 可靠性清单 + **合规异构安全语义评审**、**飞书自建应用交互卡片与 `X-Lark-Signature` 回调服务**；收集首批 15–30 个历史 PR/Revert 构造 Eval v1。
* **模式**：门禁从 `observe` 逐步切至 `enforce`；调优 `REVIEW.md` 直到 Eval 有效率 ≥ 75% 且单 PR 平均评审轮次 ≤ 2.0。
* **验收出口**：阻塞项能自动整改且在 3 轮内收敛；飞书卡片审批可验签、防重放、校验 `open_id` 角色并绑定 `Commit SHA` 正确恢复状态机。

### Phase 3：受控自动合并、Artifact 交付与自进化（第 8–10 周）
* **范围**：接入 GitHub Merge Queue、**`ArtifactReleaseDriver`（Staging 自动部署 + 轻量 HTTP/烟雾探活 + GitHub Environment 人工放行生产 + 一键回滚上个 Artifact/Tag）**、自动熔断降级开关、双边账本仪表盘与周期性 Prompt 语义审计。
* **模式**：仅对**可信作者的 L0 变更（纯文档/注释/依赖 Patch）**放开自动合并与 Staging 自动发布，持续观察 2–4 周确认回滚/Revert 率不升。
* **验收出口**：模拟 Staging/生产连续探活失败能自动回滚 Artifact 并产出事故 Issue + Eval 候选案例 + 规则草案 PR；模拟 Revert 率上升可自动熔断收回 L0 自动合并权限。

---

## 9. 相对原 PDF 草案的修订摘要

| 维度 | 原 PDF 草案问题 | 本方案（v2.0）修订 |
| :--- | :--- | :--- |
| 文档形态 | Gemini 网页导出、多处右侧截断、缺 3 份规范 | 完整 Markdown 总案 + 补齐全部 6 份无截断 `doc/specs/` 规范 |
| 信任模型 | 信任沙箱 `result.json` 的 `changed_files`/`model`；`skills/verify/` 未保护 | 宿主机/CI 基于 `git diff base...head` 独立重算；`verify` 与测试基线双锁 |
| 风险与防作弊 | `tests/**` 无条件归 L0；未校验规模上限；仅扫新增 `.skip` | 拆分“纯新增测试”与“改删已有测试”；强校验文件数/行数/覆盖率/测试数；引入可信作者 |
| CI 安全 | `static-lint` 继承写权限且跑 PR 脚本；扫描产物未接入评审；Issue 触发无鉴权 | 双工作区隔离；Job 级最小权限；扫描结果标准 Schema 归并；发起人鉴权与防注入 |
| 沙箱与适配器 | 非零退出全变 `40`；无 `--max-budget-usd`、`NO_PROXY`、git 身份；删 `artifacts` | 准确映射 `0/10/20/30/40`；双层费用熔断；补 `NO_PROXY` 与身份；归档日志供回灌 |
| 评审与评测 | 全量 Diff 复审；同厂商假异构；缺 Eval 集与 `observe` 模式 | 第 2+ 轮只审增量 Diff；按厂商家族判异构；建立 Eval 调优/盲测集；门禁三态过渡 |
| 状态机与发布 | 内存态无锁无持久化；共享重试轮次；单次采样误回滚；无回调与 `resumeRelease` | SQLite/PG 持久化 + 路径锁；阶段独立预算；持续窗口回滚 + 可恢复 L2 阶段 + 验签回调 |
| 工程与路线 | 未定义 Open Questions；6 周全量铺开过度乐观 | 显式列出待决问题；分 4 阶段（MVP 优先、8–10 周）并给出红队与量化验收出口 |
