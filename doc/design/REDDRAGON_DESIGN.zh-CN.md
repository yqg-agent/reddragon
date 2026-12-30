> **English (Primary)**: [REDDRAGON_DESIGN.md](./REDDRAGON_DESIGN.md)

# RedDragon 架构设计总案

> **产品版本**：`v0.1.0`（对齐 `orchestrator/package.json`；策略 `policies/*.yaml` 为 `schema_version: "2.1"`，沙箱契约 JSON 为 `"2.0"`，产品版本与 Schema 版本相互独立）  
> **状态**：代码就绪（对齐 `origin/main` `ee54312`；待外部发布与 Branch Protection 收尾）  
> **适用仓库**：`yqg-agent/reddragon`  
> **核心定位**：面向中文研发团队的 **Agent 无关全自动研发治理与验证控制面**（Agent-Agnostic Governance & Verification Control Plane）  
> **分层原则**：本文档只定义**信任边界、状态流转、分层配置、关键不变量与模块职责**；具体 CLI 参数、API 契约、数据库调优、GC 脚本与部署细则一律下沉至 `doc/specs/`（见 §6）。

---

## 1. 背景、目标与非目标

### 1.1 背景

随着 Coding Agent 承担越来越多编码与修复任务，研发瓶颈已从“写代码”转移到**验证、评审、安全门禁、发布回滚与人类注意力分配**。行业实践表明，真正可落地的形态不是“黑盒全自动包圆”，而是 **Agent 无关的执行沙箱 + 确定性工程门禁 + 基于风险分级的人机协同（HITL）+ 可快速回滚的制品交付**。

### 1.2 设计目标

1. **Agent 无关与可插拔**：底层执行器可在 Claude Code、Codex CLI、OpenCode、Gemini CLI 等工具间替换，安全边界与质量门禁不绑定任何单一 Agent。
2. **三权分立、不可绕过**：将一次变更拆成三个互不兼任的角色——**执行者**（零凭据沙箱内写代码）、**审查者**（独立上下文与异构模型找问题）、**裁判者**（从受保护主干读取的确定性规则与人类审批）。
3. **分层门禁与可退坡**：区分 **Layer 0 不可降级硬不变量**（禁止设为 `off`/`observe`）与**渐进软门禁**（支持 `off → observe → enforce` 三态切换），并在护栏恶化时自动收紧权限。
4. **多环境开箱即用**：通过正交 5 层配置与 3 套 Preset，同时覆盖公有云开源零设施场景（`public-cloud`）、本机个人回环场景（`local-solo`）与企业内网强合规场景（`airgapped-enterprise`）。
5. **可恢复、可审计、可控成本**：有状态编排持久化任务与锁，所有决策/审批/评审结论严格绑定 `Commit SHA`，具备阶段独立预算与真实费用硬熔断。

### 1.3 非目标（Non-Goals）

* **不追求高风险变更的 100% 无人值守**：资金、鉴权、加密、Schema 迁移、CI 工作流、`policies/**`、`AGENTS.md`、`REVIEW.md`、`CODEOWNERS`、`.reddragon/**`、`skills/verify/**`、`harness/**`、`Dockerfile*` 与 `**/infra/**` 均属于受保护/L2 范畴，必须显式人类审批。
* **不重复造代码托管与 CI/CD 底座**：复用 GitHub 的 Branch Protection / Rulesets、CODEOWNERS、Merge Queue、Environments 与 GitHub Actions。
* **不在当前阶段自建云端 SaaS 或灰度平台**：默认不依赖 K8s/Argo Rollouts/Prometheus/Feature Flag，预留 `ReleaseDriver` 接口供后续扩展。
* **不替代人类做架构决策与方向判断**：需求是否值得做、跨系统演进仍由人类拍板。

---

## 2. 核心设计原则

| 原则 | 具体含义 |
| :--- | :--- |
| **约束在环境，不在 Prompt** | 能用容器边界、Git 权限、Linter、CI 强制执行的规则，一律迁出 Prompt；仅在 `AGENTS.md` 保留朴素陈述供规划器阅读。 |
| **可信事实只来自主干与宿主机** | 策略、评审规则、验证脚本、真实 `changed_files` 与覆盖率，必须由宿主机或可信 CI 基于 `origin/main` 独立计算，绝不信任沙箱产出物 `result.json`。 |
| **验证等于真实运行** | 除单测/构建外，提供受保护 `verify` 端到端冒烟能力；门禁本身坚持只用真实运行证据裁决。 |
| **评审必须收敛** | 设定 Nit 上限（≤ 3 条）与整改轮次上限，基于 `fingerprint` 去重禁止重复报告旧问题，同类问题合并提示一次修全。 |
| **可信作者 + 风险分级** | 仅受信任作者的 L0 低风险变更可走免人工审批合入通道；谁发起任务谁负责；Bot Approve 永不计入人类审批名额。 |
| **渐进门禁先跑 Observe** | 非硬红线的新策略/新评审规则先仅记录“若开启将拦截什么”，验证误报率后再切 `enforce`。 |
| **用 Eval 评价评审器** | 把历史事故/Revert 沉淀为调优集与盲测集（当前内置 14 个公开脱敏样本作为冷启动冒烟基线，生产团队建议扩充至 ≥ 30 个），改规则或换模型后必须回归。 |
| **可逆优先、共享上下文** | 小步提交 + 向下兼容迁移（Expand-Contract）+ 不可变 Artifact/Tag 一键回滚（Feature Flag 仅作未来接灰度平台时的可选能力）；通过开放频道与按需模块 Explainer 保持团队理解。 |

### Layer 0 不可降级硬不变量

以下规则**严禁**被任何 Preset、`gate_modes` 或仓级配置降级为 `off`/`observe`：

1. Git 祖先完整性（禁止 `reset`/`rebase` 改写 `base_sha`）；
2. 受保护路径与任务禁改路径拦截（Agent 自动分支触碰即硬阻断；人工维护者 PR 强制升为 L2 + `CODEOWNER` 审批）；
3. Gitleaks 密钥泄漏拦截（Fail-Closed）；
4. 审批与决策的 `Commit SHA` 强绑定（新 Commit 推入即作废旧审批）；
5. 禁止 `ESCALATED` 等异常态流向 `MERGE_QUEUE` 或 `PROD_DEPLOY`。

---

## 3. 总体架构（5 层解耦与信任边界）

```mermaid
flowchart TB
    subgraph L1["Layer 1: 可信策略与配置面 (仅读 origin/main)"]
        P1["AGENTS.md / REVIEW.md / CODEOWNERS"]
        P2["presets/ + 5 层配置 + policies/*.yaml"]
        P3["trusted-policy / 单调合并 / Policy Diff Guard"]
        P4["受保护验证脚本 skills/verify/"]
    end

    subgraph L2["Layer 2: 编排与人机交互面 (有状态 / 无状态双模)"]
        O1["事件入口 (CLI / ci-entry / dispatch / callback)"]
        O2["状态机 + SQLite WAL 持久化 + TTL 路径锁"]
        H1["HitlProvider (默认 github-pr / 可选 feishu)"]
    end

    subgraph L3["Layer 3: 执行沙箱与模型出网层"]
        E0["Toolchain Detector (栈自动探测)"]
        E1["一次性零凭据容器 (独立 clone + 只读挂载 + 禁遥测)"]
        E2["多 Agent 适配器 (claude / codex / opencode / gemini)"]
        GW["受控模型出网 / LLM Gateway (白名单 + 计费审计)"]
    end

    subgraph L4["Layer 4: 宿主机校验与双轨评审门禁"]
        V1["宿主机独立后置校验 (安全 Git / 三点 Diff / 防作弊)"]
        V2["确定性扫描 (Gitleaks / Semgrep 离线基线 / OSV / License)"]
        V3["Track A: Bug 评审 + 可靠性清单 + Voter 降噪"]
        V4["Track B: 异构厂商安全语义评审 (绕过 Voter)"]
        V5["DualReviewReport 归并裁决"]
    end

    subgraph L5["Layer 5: 交付、观测与自进化"]
        D1["GitHub Merge Queue / 串行合并保护"]
        D2["ArtifactReleaseController (Staging 自动 + 人工放行生产 + 回滚)"]
        D3["双边账本 / 单调熔断 / Eval 回归基准"]
    end

    L1 -->|"只读配置与不变量"| L2
    L1 -->|"不可篡改规则源"| L4
    O1 --> O2
    O2 -->|"任务契约"| E0 --> E1 --> E2
    E2 -.->|"经受控出网"| GW
    GW -.->|"真实模型家族与计费审计"| V4
    E2 -->|"不可信 Diff 与日志"| V1
    H1 -->|"验签 / 鉴权回调"| O2
    V1 --> V2 --> V3 --> V5
    V2 --> V4 --> V5
    V5 -->|"裁决绑定 SHA"| O2
    O2 -->|"HITL 审批 / 告警"| H1
    O2 -->|"通过且满足审批"| D1 --> D2 --> D3
    D3 -.->|"事故案例 / 规则草案 PR"| L1
```

> 图中仅表达 5 层组件依赖与主数据流，细粒度失败回灌与异常转移见 §4 状态机。`OPA` 仅作为规则复杂化后的远期规划，未在当前架构中占坑。

### 3.1 核心信任边界（Trust Boundaries）

1. **沙箱产出物默认不可信**：容器内 `result.json`、`reported_model`、`reported_head_sha`、`verification.passed` 仅作排障观测；所有风险定级、防作弊、异构校验与费用熔断均以宿主机 Git 与模型网关真实审计为准。
2. **三区物理隔离与 Fork 防护**：可复用工作流 `.github/workflows/reusable-gate.yml` 采用**不可变门禁镜像（`@sha256:` 锁定）+ 只读主干策略区 + 不可信 PR 数据区**三区隔离；严禁使用 `pull_request_target` 检出执行 PR 代码；严禁在持有 `LLM_API_KEY` 的 Job 内执行目标仓任何构建/测试/lifecycle 脚本（`npm ci --ignore-scripts`）。
3. **宿主机安全 Git 与大 Diff 防 DoS**：宿主机读取 PR 仓库必须隔离 Git 配置并防中文路径八进制转义与软链攻击；过滤二进制/生成物，限制缓冲（`10MB`），有效文本 Diff 超 `20,000` 行时跳过 AI 评审直接按 L2 阻断（`DIFF_TOO_LARGE_FOR_AUTO_REVIEW`）。
4. **归档产物安全与脱敏**：`artifacts/` 为容器可写目录，宿主机归档拷贝前须校验非符号链接（`lstat`）、限制单文件大小并强制脱敏，防止软链逃逸读取宿主机文件或泄露密钥。
5. **凭据零入箱与受限代推**：生产密钥、Git Push Token、飞书凭证绝不进沙箱容器。沙箱无 Push 能力，由宿主机/独立受限 Bot 在通过 Gitleaks 与禁改路径检查后代推特性分支，禁止 force push。
6. **执行沙箱侧 vs 出网策略层（两层合规模型）**：
   * **执行沙箱侧**：容器永远禁止直连任意未知外网与 CLI 遥测域名；
   * **出网策略层**：按 Preset 与 `model_policy.mode` / `enforce_no_cross_border` 决定放行目标（内网 `strict_id` 受控网关、`cn_compliant`、显式 `zero_data_retention: true` 的 `global_zdr`、`allowed_endpoint_hosts` 或 `loopback_hosts`）。

### 3.2 有状态 vs 无状态双模运行边界

| 维度 | 有状态编排模式（`dispatch` / `airgapped-enterprise`） | 无状态门禁模式（`reusable-gate` / `public-cloud`） |
| :--- | :--- | :--- |
| **持久化依赖** | Node `22.5+` 内置 `node:sqlite`（WAL + 懒加载） | **零 SQLite 依赖**（Node `>= 20.11.0` 可运行） |
| **跨轮次记忆与防死循环** | DB 持久化 `local_fix_rounds` / `review_fix_rounds` / 路径锁 | 有效 Diff `≤ 20,000` 行全量评审（天然防增量绕过），超限直接阻断；借助真实 GitHub REST API（`[sig:<filesSig>]`、`app.id === 15368`、最多 10 次 commit 查询、`x-ratelimit-remaining >= 100`）统计失败轮次防死循环 |
| **动态熔断表** | 支持 `受保护 YAML 静态基线 ∩ DB 动态熔断表` 单调收紧 | 无 DB 动态熔断表，兜底依赖网关日预算上限与人工收紧主干 YAML |
| **审批恢复** | 飞书回调写库（异步拉起 `REVIEW_FIX` Worker 属后续迭代，详见 `ESCALATION_PROTOCOL.md`） | `github-pr` 原生 Review / Check Run / `workflow_dispatch confirm-l2` |

> 注：无状态模式下“按 `1,500` 行阈值切分全量 vs 不可变 Check Run 签名增量快照”为后续可选优化（规划），**未在 `v0.1.0` 实现**。

---

## 4. 端到端持久化状态机

```mermaid
stateDiagram-v2
    [*] --> INTAKE: 事件触发
    INTAKE --> QUEUED: 准入与鉴权通过
    INTAKE --> REJECTED: 鉴权失败 / 路径锁冲突 / 禁入规则

    QUEUED --> SANDBOX_CODING: 获取 TTL 路径锁 + 独立克隆 (no-hardlinks)
    SANDBOX_CODING --> HOST_AUDIT: 退出码 0
    SANDBOX_CODING --> SANDBOX_CODING: 退出码 40 (退避重试 ≤ 2)
    SANDBOX_CODING --> LOCAL_FIX: 退出码 10 (自愈轮次 ≤ 3)
    SANDBOX_CODING --> ESCALATED: 退出码 20/30/未分类 或 预算/重试耗尽

    HOST_AUDIT --> LOCAL_FIX: 独立 verify 失败 (自愈轮次 ≤ 3)
    HOST_AUDIT --> ESCALATED: 越权路径 / 密钥 / 防作弊 / 空 Diff / 历史改写
    HOST_AUDIT --> DUAL_REVIEW: 独立校验通过并重评风险

    LOCAL_FIX --> SANDBOX_CODING: 回灌脱敏失败日志摘要

    DUAL_REVIEW --> REVIEW_FIX: 阻断项未清零 (整改轮次 ≤ 3)
    DUAL_REVIEW --> ESCALATED: 整改预算耗尽 / 超大 Diff / 工具异常
    DUAL_REVIEW --> HUMAN_GATE: 需人工审批 (非 L0 / 非可信 / l0_auto_merge 未启用)
    DUAL_REVIEW --> MERGE_QUEUE: L0 + 可信 + 非空 Diff + 无受保护路径 + 无未豁免阻断 + l0_auto_merge=enforce

    REVIEW_FIX --> SANDBOX_CODING: 回灌结构化阻断项

    HUMAN_GATE --> MERGE_QUEUE: 人类批准 (绑定最新 head_sha 且角色齐备)
    HUMAN_GATE --> HOST_AUDIT: 新 Commit 推入 (旧审批作废重评)
    HUMAN_GATE --> REVIEW_FIX: 人类要求返工
    HUMAN_GATE --> CLOSED: 人类接管 / 关闭 PR

    MERGE_QUEUE --> REVIEW_FIX: 冲突 / 预合并 CI 失败 (作废旧审批，计入 review_fix_rounds)
    MERGE_QUEUE --> STAGING_DEPLOY: 合并入主干 (建立 head_sha → merge_commit_sha → artifact_digest 绑定)

    STAGING_DEPLOY --> SMOKE_CHECK: 部署成功
    STAGING_DEPLOY --> STAGING_FAILED: 部署本身异常
    SMOKE_CHECK --> PROD_APPROVAL: 探活通过 (MVP 统一人工确认生产)
    SMOKE_CHECK --> STAGING_FAILED: Staging 探活失败

    PROD_APPROVAL --> PROD_DEPLOY: 满足角色确认放行生产
    PROD_APPROVAL --> CLOSED: 拒绝 / 取消发布 (超时仅升级提醒)

    PROD_DEPLOY --> PROD_VERIFY: 部署成功
    PROD_DEPLOY --> ROLLED_BACK: 部署异常且有稳定回滚锚点
    PROD_DEPLOY --> ESCALATED: 部署异常且无锚点 (P0 人工 revert)

    PROD_VERIFY --> ROLLED_BACK: 持续探活异常 → 回滚上版 Artifact
    PROD_VERIFY --> ESCALATED: 无回滚锚点或回滚本身失败 (P0 急呼)
    PROD_VERIFY --> COMPLETED: 观测窗口稳定通过

    STAGING_FAILED --> [*]
    ROLLED_BACK --> ESCALATED: 建事故 Issue + Eval 候选 + 规则草案 PR
    ESCALATED --> REVIEW_FIX: 人工核准返工 (鉴权)
    ESCALATED --> CLOSED: 人工接管 / 关闭 (鉴权)
    COMPLETED --> [*]
    REJECTED --> [*]
    CLOSED --> [*]
```

### 4.1 关键状态机约定与硬约束

1. **阶段预算解耦与精确语义**：
   * `infra_retry_budget`（默认 2 次，退避 `[10s, 30s]`）：仅用于退出码 `40` 的网络/网关瞬时故障；
   * `local_verify_budget`（`max = 3`）：精确允许 **3 轮额外 `LOCAL_FIX`**（含首次执行共 4 次）；
   * `review_remediate_budget`（`max = 3`）：精确允许 **3 轮额外 `REVIEW_FIX`**（含首次执行共 4 次）；
   * `total_cost_budget_usd`（按初始等级如 L0=$2 / L1=$5 / L2=$10）：**CLI 参数（如 `--max-budget-usd`）并非全适配器原生支持，硬上限由模型网关真实账本 + 宿主机轮次间熔断兜底**。
2. **动态风险升级不扩容预算**：若 `HOST_AUDIT` 重评后风险等级上调，任务总费用与轮次预算保持不变（不自动扩容），但审批人数与安全门禁立即按更高等级执行。
3. **`ESCALATED` 严禁越权放行**：虽然人类（经角色鉴权）可从 `ESCALATED` 发起 `REQUEST_REWORK`、`TAKE_OVER`、`CLOSE_PR`，但状态机**严禁**将 `ESCALATED` 直接流向 `MERGE_QUEUE` 或 `PROD_DEPLOY`；且当前版本尚未实现 `DISMISS_ALERT` 豁免回流（需修代码或人工接管闭环）。
4. **并发取代现状**：`HUMAN_GATE` 推入新 Commit 会按 SHA 绑定作废旧审批；运行中任务在编排器侧通过 TTL 路径锁直接 `REJECTED` 拒绝并发（自动杀旧容器转 `SUPERSEDED` 为后续规划），CI 侧通过 GitHub Actions `concurrency` 取消旧 Run。
5. **区分 `STAGING_FAILED` 与生产 `ROLLED_BACK`**：Staging 失败属于防线正常生效，不计入生产回滚率、不触发熔断器。
6. **升级触发器完整枚举（11 项）**：`APPROVAL_REQUIRED`、`STAGE_CONFIRM_REQUIRED`、`AGENT_REQUESTED_HUMAN`、`AUTO_REMEDIATE_EXHAUSTED`、`BUDGET_EXCEEDED`、`FORBIDDEN_PATH_TOUCHED`、`TEST_TAMPERING_DETECTED`、`SECRET_LEAK_DETECTED`、`INFRA_FAILURE`、`CANARY_ROLLBACK_TRIGGERED`、`CIRCUIT_BREAKER_TRIPPED`。
7. **不可变三元绑定链**：经 Squash Merge / Merge Queue 合入主干后，显式记录 `PR head_sha → merge_commit_sha → artifact_digest`，保证生产审批与回滚可追溯。
8. **单调熔断原则**：`有效门禁等级 = min_strictness(受保护 YAML 静态基线, DB 动态熔断表)`，运行时仅允许向更严方向收紧；人工解除熔断必须写入 `audit_events`。

---

## 5. 多 Preset、5 层配置与审批降级体系

### 5.1 三套环境预设（`presets/`）

| 预设名称 | 运行器 | 默认审批通道（`HitlProvider`） | `model_policy.mode` | 适用场景 |
| :--- | :--- | :--- | :--- | :--- |
| **`public-cloud`（默认）** | GitHub Hosted `ubuntu-latest` | `github-pr`（零外部设施） | `endpoint_and_prefix` | 标准开源 / 公有云仓库 |
| **`local-solo`** | 本机 Docker / Podman | `github-pr` | `loopback_only` | 个人本地 Ollama / oMLX / vLLM |
| **`airgapped-enterprise`** | Self-Hosted Runner + Squid | `feishu`（双向卡片回调） | `strict_id`（强制不出境） | 企业内网高合规环境 |

### 5.2 正交 5 层配置与单调不可降级合并

配置按以下优先级叠加，**下层只允许收紧、严禁放宽 Preset 底线（Floor）**，由 `merge-policy.ts` 单调合并算子与 `policy-diff-guard.ts` 强制守门：

1. 内置代码硬不变量（Layer 0，不可配置关闭）；
2. Preset 基线底线（`presets/*.yaml`）；
3. 仓级受保护策略（`policies/risk-policy.yaml`、`security-policy.yaml`、`reliability-checklist.yaml`）；
4. 仓级运行配置（`.reddragon/config.yaml`、`approvers.yaml`、`toolchain.yaml`）；
5. 运行时环境变量 / CLI 显式覆写（受单调底线约束，且动态熔断表只可降严）。

### 5.3 小团队与 Solo 审批（`ApproversConfig` `mode: solo`）

个人账号或无 Org Team 的小团队无法满足“L2 双人异角色审批”，因此提供 `mode: solo` 双方案：
* **方案 A**：Bot 账号提交 PR + 维护者通过 GitHub 原生 Approve 完成审批；
* **方案 B**：分支保护允许 0 审批（非自我审查限制）+ 维护者显式触发 `workflow_dispatch confirm-l2` 写入不可变 `reddragon/l2-approval` Check Run。

### 5.4 “裁决权与 UI 回写分离”（HTTP 403 只读降级）

针对 Fork PR、Dependabot PR 与只读 Token，分支保护**必须绑定 Workflow Job 名称**。门禁最终裁决仅依赖 Job 退出码与 `GITHUB_STEP_SUMMARY`；当 GitHub API 回写 Check Run/Comment 遇到 `HTTP 403` 时，仅记录降级告警，**严禁掩盖真实门禁结果或误挂**。

### 5.5 双套退出码命名空间

| 退出码 | 沙箱适配器（`harness/adapters/`） | CI 门禁入口（`ci-entry.ts` / `github-pr`） |
| :---: | :--- | :--- |
| `0` | 执行完成且容器内自检通过 | 门禁通过 |
| `10` | 代码已变更但容器内自检失败（转 `LOCAL_FIX`） | 确定性检查阻断（密钥/禁改路径/防作弊/SAST 等） |
| `11` | — | 双轨 AI 评审阻断 |
| `12` | — | 等待人工审批 / L2 确认 |
| `13` | — | 超大 Diff 阻断（`DIFF_TOO_LARGE_FOR_AUTO_REVIEW`） |
| `20` | Agent 主动请求人类决策 | — |
| `30` | 超时、超轮次或超费用预算 | — |
| `40` | 基础设施/网络/API 瞬时故障（可退避重试） | 基础设施 / 工具执行异常（Fail-Closed） |

---

## 6. 核心工程规范索引（`doc/specs/`）

| 规范文档 | 核心下沉内容 |
| :--- | :--- |
| [HARNESS_SPEC.md](../specs/HARNESS_SPEC.md) | 沙箱挂载布局、`git clone --no-hardlinks`、`safeGit` 安全参数、`artifacts/` `lstat`/大小上限/脱敏、适配器退出码与退避 Jitter/`Retry-After`、LLM 网关契约、SQLite WAL/升级 PG 触发线、GC 与归档生命周期、镜像清单 |
| [RISK_POLICY.md](../specs/RISK_POLICY.md) | L0/L1/L2 风险矩阵、可信作者、双层防作弊、`model_policy.mode` 异构厂商校验、`mode: solo` 双方案、Layer 0 硬不变量与三态开关 |
| [SECURITY_GATE.md](../specs/SECURITY_GATE.md) | 确定性扫描归并 Schema、三区物理隔离（`reusable-gate.yml`）、Fork/Prompt Injection 防护、两层合规模型、超大 Diff 阻断、403 只读降级、LLM 网关抽象与脱敏 |
| [ESCALATION_PROTOCOL.md](../specs/ESCALATION_PROTOCOL.md) | `HitlProvider` 接口、11 项升级触发器、飞书卡片与 `X-Lark-Signature` 回调（含 `DISMISS_ALERT`/`Encrypt Key` 未实现警告与异步 Worker 边界）、持久化最小 Schema、SLA |
| [RELEASE_PLAYBOOK.md](../specs/RELEASE_PLAYBOOK.md) | Merge Queue 与免费私有仓降级配置、`ArtifactReleaseController`、MVP `staging_auto_prod_manual`、三元 SHA/Artifact 绑定链、`STAGING_FAILED` 与生产 `ROLLED_BACK` 区分、回滚后自进化 |
| [METRICS_GUARDRAILS.md](../specs/METRICS_GUARDRAILS.md) | 双边账本、评审收敛度、冷启动 Eval（14 样本）与 `evals/pending/` 脱敏门禁、静态 YAML ∩ DB 动态熔断表、中英文指令静态检查、人类共享上下文 |

---

## 7. 仓库结构与开源分发形态

### 7.1 仓库结构（仅列二级目录与职责）

```text
reddragon/
├── AGENTS.md / REVIEW.md / CODEOWNERS   # 精简指令源与受保护路径所有权
├── LICENSE / SECURITY.md / CONTRIBUTING.md / README.md / README.en.md
├── .github/workflows/                   # 双工作区门禁、reusable-gate 三区工作流、镜像发布与定时审计
├── presets/                             # 3 套环境预设（public-cloud / local-solo / airgapped-enterprise）
├── policies/                            # risk / security / reliability 策略与 semgrep/baseline.yml 离线规则
├── harness/                             # adapters/、prompt-audit/、sandbox/（base/gate/go/node/python）
├── skills/verify/                       # 受保护端到端自检脚本
├── evals/                               # tuning/（8）、holdout/（6）、pending/（冷启动冒烟基线）
├── scripts/                             # pilot-run.sh、bundle-assets.mjs
├── doc/                                 # design/（总案）、specs/（6 份规范）、references/（README.zh-CN.md 索引与提炼）
└── orchestrator/                        # TypeScript 编排器与 @yqg-agent/reddragon CLI
    ├── src/                             # config / detector / policy / runner / reviewers / hitl / release / store / entries
    └── tests/                           # 基于内置 node:test 的单元与红队回归测试
```

> JVM / .NET / Rust 沙箱镜像、OPA 规则引擎、飞书 `DISMISS_ALERT`/`Encrypt Key` 解密及异步 Worker 恢复为后续迭代规划。

### 7.2 开源分发与零原生依赖约束

* **CLI 分发**：GitHub Release 压缩包（`npx https://github.com/yqg-agent/reddragon/releases/download/v0.1.0/yqg-agent-reddragon-0.1.0.tgz init|doctor|gate|confirm-l2|dispatch`；npmjs.com 发布保留为 `release-npm.yml` 手动按需触发）。
* **不可变门禁镜像**：`Dockerfile.gate` 构建并强制通过 `@sha256:<digest>` 引用。
* **确定性资产定位**：`orchestrator/src/assets.ts` 按三级优先级定位随包资产，**严禁依赖 `process.cwd()`**。
* **零原生依赖原则**：坚持 Node 内置 `node:test` 与懒加载 `node:sqlite`（无状态命令需 Node `>= 20.11.0`，持久态命令需 `>= 22.5.0`），**禁止引入 `vitest` / `better-sqlite3` 等原生或重型依赖**。

---

## 8. `v0.1.0` 已交付基线与业务仓启用路线

### 8.1 已交付能力基线（`ee54312`）

* 三套 Preset、正交 5 层配置、单调合并算子与 `Policy Diff Guard`；
* `Toolchain Detector`（Node/Python/Go/JVM/.NET/Rust 探测）与 5 个沙箱 Dockerfile（`base/gate/go/node/python`；JVM/.NET/Rust 为 `v0.2.0` 规划）；
* `safeGit` 隔离与三点 Diff、防作弊双层检查、超大 Diff 阻断、离线 Semgrep + Gitleaks Fail-Closed；
* `HitlProvider`（零设施 `github-pr` 默认实现含 `mode: solo` / 403 降级 / 真实 REST API 防死循环，及 `feishu` 双向卡片回调）；
* `reusable-gate.yml` 三区物理隔离、`@yqg-agent/reddragon` CLI 与 `ArtifactReleaseController`；
* 14 个公开脱敏 Eval 冷启动样本（8 调优 + 6 盲测）及 69+ 单元/红队测试。

### 8.2 外部发版收尾与业务仓渐进启用路线

1. **发版收尾**：`main` Branch Protection、`ghcr.io/yqg-agent/reddragon-gate@sha256:08954a2c8a6a25eeb444721a7013bf35ff49825de396a460d8dd679fe80fdf4b`（`0.1.0-rc.3`，`linux/amd64, linux/arm64`，已附 SLSA Provenance，Public）及干净测试仓（`Yqghlx/reddragon-e2e-smoke`）4 场景端到端联调（同仓 / 滞后 Fork / 403 只读降级 / 独立 `reusable-confirm-l2.yml`）已在 `0.1.0-rc.3` 上全部通过；剩余待完成：打 `v0.1.0` Tag 发布 GitHub Release 压缩包与多架构门禁镜像（npmjs.com 发包延后至按需手动触发 `release-npm.yml`）。
2. **业务仓第 1–2 周（`observe` 观察期）**：运行 `init --preset <preset>` 与 `doctor`；软门禁默认 `observe` 记录真实命中与误报。**注意：执行红队拦截验收时须显式切换 `anti_tamper` 等至 `enforce`。**
3. **业务仓受控启用期**：按误报率达标情况将 `anti_tamper` / `reliability_checklist` / `ai_bug_review` 切至 `enforce`，保持 L0 需人工审核与 `staging_auto_prod_manual`。
4. **评估 L0 自动合入期**：仅在有完整回滚与监控记录、且 Eval 盲测集扩充至 ≥ 30 样本达标后，对可信作者 L0 启用 `l0_auto_merge: enforce`。

---

## 9. 文档演进记录

* **`v0.1.0`（当前）**：对齐仓库 `ee54312` 与多 Preset 开源架构；补齐 Layer 0 硬不变量、两层合规模型、有状态/无状态双模边界、`mode: solo`、403 只读降级、双套退出码表与零原生依赖约束；修正状态机缺口并统一下沉细则至 `doc/specs/`。
