> **English (Primary)**: [RISK_POLICY.md](./RISK_POLICY.md)

# RedDragon 变更风险分级与门禁策略规范（RISK_POLICY）

> **产品版本**：`v0.1.0`（策略 `policies/risk-policy.yaml` 为 `schema_version: "2.1"`，产品版本与 Schema 版本相互独立）
> **对应配置**：`policies/risk-policy.yaml`、`presets/*.yaml`、`CODEOWNERS`、GitHub Rulesets
> **核心原则**：**风险由变更本身决定（就高原则），轻审批通道仅对可信作者开放，非硬红线新门禁先跑 Observe 模式。**

---

## 1. 风险等级判定模型

一个 PR 最终生效的审批路径由**三项因子共同决定**：

1. **路径与内容风险等级**（`L0` / `L1` / `L2`，同时命中多条规则时取最高级）。
2. **变更规模上限**（超出对应等级文件数或改动行数上限时自动升级一级）。
3. **发起者信任等级**（`trusted_author`：仅仓库 Owner / 维护者团队成员及通过鉴权的内部自动化可走轻量通道；**外部或未授信作者发起的 L0 强制升为 L1**）。

> **核心修正**：本方案**禁止**将 `tests/**` 整体划入 `L0` 自动合并。仅**纯新增**测试文件（`status == 'A'`）且未修改/删除任何已有测试断言与基线配置时，才允许按 L0 评估；一旦修改或删除已有测试文件，最低按 **L1** 处理。

### 1.1 风险等级矩阵

| 风险等级 | 典型变更范围 | 规模上限（超过即升一级） | 必需人类审批 | 自动合并 | 发布策略 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **L0 低风险** | 文档（`doc/**`, `docs/**`, `*.md`）、注释与纯格式修正、**纯新增**单元测试、依赖 Patch 升级（经 SCA 验证） | 文件 ≤ 10 且 增删总行 ≤ 300 | **0**（仅限可信作者；非可信作者升为 L1） | 允许（需熔断器正常且全门禁绿灯） | `staging_auto_prod_manual`（MVP 统一人工确认生产；后续可通过独立 `l0_prod_auto_deploy` 开关开启自动放行） |
| **L1 标准变更** | 常规业务逻辑、普通 Bug 修复、修改/删除已有测试、内部工具、未命中规则的未知路径 | 文件 ≤ 40 且 增删总行 ≤ 1200 | **1 名**模块 Owner（发起任务的工程师可计入该名额） | 禁止（审批后自动入队列合并） | `staging_auto_prod_manual`（Staging 探活后人工确认生产；未来可平滑切 `canary`） |
| **L2 高风险** | 鉴权/权限/加密、资金/核心协议、DB Schema 迁移、生产基础设施、**CI/工作流、`policies/**`、`.reddragon/toolchain.yaml`、`CODEOWNERS`、`AGENTS.md`、`REVIEW.md`、`skills/verify/**`、`harness/sandbox/**`、`harness/prompt-audit/**`、`Dockerfile*`** | 无免审上限；大变更建议拆 PR | **2 名**（模块 Owner + 安全/架构负责人） | **严禁** | `staging_auto_prod_dual_confirm`（Staging 探活 + 2 人确认后发生产；未来切 `manual_staged_canary`） |

> **动态风险升级预算原则**：若 `HOST_AUDIT` 重评后风险等级上调，任务总费用与轮次预算保持不变（不自动扩容），但审批人数与安全门禁立即按更高等级执行。

> **小团队 / 个人仓（`ApproversConfig` `mode: solo`）**：暂无 Org Team 无法凑齐 L2 双人异角色时，支持方案 A（Bot 提交 PR + 维护者 GitHub 原生 Approve）或方案 B（允许 0 审批 + 维护者触发 `workflow_dispatch confirm-l2` 写入不可变 `reddragon/l2-approval` Check Run）。

> **兜底原则**：未匹配任何 `path_rules` 的未知路径一律默认按 **`L1`** 处理；任何 **Bot / Agent 账号的 Approve 永远不计入 `required_human_approvals`**。

---

## 2. 门禁与双轨评审矩阵

| 检查项 | L0 | L1 | L2 | 执行主体（权威源） |
| :--- | :---: | :---: | :---: | :--- |
| 编译 / Lint / 单元测试 | 必选 | 必选 | 必选 | 确定性 CI |
| 端到端 `verify` 冒烟（主干版本） | 纯文档可跳过 | 必选 | 必选 | 宿主机 / 可信 CI |
| SAST / SCA / Gitleaks / License | 必选 | 必选 | 必选 | 确定性安全工具 |
| 双层防作弊校验（见 §3） | 必选 | 必选 | 必选 | 宿主机 / 确定性 CI 脚本 |
| Diff 触发可靠性检查清单 | 命中即跑 | 命中即跑 | 必选 | 校验 Agent（主干 `reliability-checklist.yaml`） |
| AI Bug 评审（多路 + 独立复核） | 必选 | 必选 | 必选 | 独立上下文评审 Agent |
| AI 安全语义评审（**异构厂商模型**） | 跳过 | 必选 | 必选 | 与实际编码模型**不同厂商家族**的模型 |
| 人工审批（绑定最新 `head_sha`） | 可信作者 0 / 否则 1 | 1 | 2 | Git 平台 Branch Protection + 交互回调 |

---

## 3. 不可绕过的硬性红线（Anti-Tamper）

### 3.1 可信策略与规则源
* CI 与编排器强制从受保护主干（`origin/<base_ref>`）读取 `risk-policy.yaml`、`security-policy.yaml`、`reliability-checklist.yaml`、`AGENTS.md`、`REVIEW.md` 及 `skills/verify/`。
* 所有被 `REVIEW.md` 中“放宽严格度”的配置（如 Nit 上限、忽略路径），**仅当默认分支开启了 Branch Protection / Ruleset 且启用了新 Commit 作废审批时才生效**。

### 3.2 双层防作弊校验（修复原方案仅扫新增 `.skip` 的漏洞）

全部基于宿主机 `git diff --no-renames base_sha...head_sha` 与 CI 覆盖率/测试报告比对：

1. **静态 Diff 检查（同时检查新增行与删除行）**：
   * 新增跳过/聚焦标记：`.skip(`, `.only(`, `xit(`, `xdescribe(`, `@pytest.mark.skip`, `@unittest.skip`, `[Fact(Skip=`, `[Theory(Skip=`, `t.Skip(`, `#[ignore]`；
   * 规避检查注释：新增 `@ts-ignore`, `@ts-nocheck`, `eslint-disable`, `# noqa`, `# type: ignore`, `nosec` 且未在 PR 模板提供理由；
   * **删改断言检测**：在测试文件中检测到已有断言语句（`expect(`, `assert`, `Assert.` 等）净减少，或整个测试文件被删除/清空，立即拦截并标记 `TEST_TAMPERING_DETECTED`。
2. **动态基线对比（CI 执行结果）**：
   * **测试总数**：对比主干基线报告，跳过数增加（`skipped_delta > 0`）或执行用例总数下降（`executed_delta < 0`）直接阻断（除非获得人类显式豁免）。
   * **覆盖率红线**：核心模块行覆盖率/分支覆盖率较基线下降超过 `1.0%` 直接阻断。
   * **Flaky 测试禁令**：严禁 Agent 通过加 `sleep`、加循环重试或 `skip` 掩盖不稳定测试；找不到根因时必须上报人工或按规范记录原因后移除。

### 3.3 厂商级异构模型校验与 `model_policy.mode`
* **分层准入模式（兼容三套 Preset）**：
  * `strict_id`（`airgapped-enterprise`）：逐模型 ID 精确匹配 `allowed_models`、数据驻留层级与 `zero_data_retention: true`（若开启 `enforce_no_cross_border: true` 则禁止 `global_zdr`）；
  * `endpoint_and_prefix`（`public-cloud` 默认）：锁定可信出口域名 `allowed_endpoint_hosts`，按 `provider_family_prefixes` 识别厂商家族并强制异构；
  * `loopback_only`（`local-solo`）：仅放行本机回环端点（`127.0.0.1` / `localhost` / `host.docker.internal`），禁止任何公网外连。
* **异构规则**：当 `require_heterogeneous_security_review == true` 时，安全评审模型的 `provider_family` **必须不同于** 编码模型的 `provider_family`（仅换同家族不同参数尺寸不视为异构）。有状态模式从网关审计日志取真实模型来源；无法确认时保守拦截并升级人工。

### 3.4 Commit SHA 强绑定与告警豁免权
* **任何新 Commit 推入 PR**，所有历史 AI 评审结论与人类审批自动失效，必须基于新 `head_sha` 重新评审/审批。
* Agent 账号**严禁**关闭（Resolve/Dismiss）任何 `Important` 级 Bug 或中高危安全告警线程；确属误报时只能由人类填写豁免理由关闭（写入审计日志）。

---

## 4. 新门禁三态上线机制（Observe → Enforce）

吸取参考文档 4 的经验，每条策略门禁均配置 `mode` 字段：

| 模式 | 行为 | 适用阶段 |
| :--- | :--- | :--- |
| `off` | 不执行 | 临时下线或维护 |
| `observe` | 正常执行并记录“若开启将拦截哪些 PR/原因”及打标（如 `verify=none`），**不实际阻断合并** | 新门禁上线前 2–4 周、调优误报期 |
| `enforce` | 严格拦截并触发 `ESCALATION_PROTOCOL` | 误报率验证达标后正式启用 |

> **Layer 0 不可降级硬不变量**：祖先完整性、受保护路径/禁改路径拦截（Agent 自动分支硬阻断）、Gitleaks 密钥泄漏、审批 `Commit SHA` 强绑定、禁止 `ESCALATED` 流向 `MERGE_QUEUE`/`PROD_DEPLOY` **严禁**通过 `off`/`observe` 或任何 Preset/仓级覆写放行。
> **放行安全阀**：对非安全类软门禁（如“会话未调用 `verify` 提示”），在 `observe` 或初期试运行阶段若因工具链故障连续阻断 2 次，可由人类通过带说明的 Commit 标签/豁免临时放行并同步提单修复检查器，防止研发完全卡死。
> **红队验收说明**：冷启动模板默认 `anti_tamper: "observe"`，执行红队拦截验收时须显式切换为 `enforce`。

---

## 5. `policies/risk-policy.yaml` 参考结构（`schema_version: "2.1"`，产品版本 `v0.1.0`）

```yaml
schema_version: "2.1"

trusted_policy_origin:
  branch: "origin/main"
  protected_files:
    - "AGENTS.md"
    - "REVIEW.md"
    - "CODEOWNERS"
    - "policies/**"
    - ".reddragon/**"
    - "skills/verify/**"
    - "harness/sandbox/**"
    - "harness/prompt-audit/**"
    - ".github/workflows/**"
    - "Dockerfile*"

# 仅列在此集合（或对应 Git Team）的作者才可走 L0 免审路径
trusted_authors:
  teams: ["reddragon-maintainers"]
  allow_bots: []  # 严禁将编码 Bot 加入可信审批者

defaults:
  infra_retry_limit: 2
  infra_backoff_seconds: [10, 30]
  local_verify_max_rounds: 3
  review_remediate_max_rounds: 3
  max_wall_time_sec: 1800
  invalidate_approvals_on_new_commit: true

gate_modes:
  anti_tamper: "observe"           # 验证稳定后切为 enforce
  reliability_checklist: "observe"
  ai_bug_review: "enforce"
  ai_security_review: "enforce"
  l0_auto_merge: "off"             # Phase 3 验证通过后再开

levels:
  L0:
    max_changed_files: 10
    max_changed_lines: 300
    max_cost_usd: 2.0
    required_human_approvals: 0
    require_trusted_author: true
    auto_merge: true
    require_e2e_verify: false      # 纯文档可跳过
    require_heterogeneous_security_review: false
    release_strategy: "staging_auto_prod_manual"
  L1:
    max_changed_files: 40
    max_changed_lines: 1200
    max_cost_usd: 5.0
    required_human_approvals: 1
    approver_roles: ["module_owner"]
    auto_merge: false
    require_e2e_verify: true
    require_heterogeneous_security_review: true
    release_strategy: "staging_auto_prod_manual"
  L2:
    max_changed_files: null
    max_changed_lines: null
    max_cost_usd: 10.0
    required_human_approvals: 2
    approver_roles: ["module_owner", "security_or_arch_lead"]
    auto_merge: false
    require_e2e_verify: true
    require_heterogeneous_security_review: true
    release_strategy: "staging_auto_prod_dual_confirm"

path_rules:
  L2:
    - ".github/workflows/**"
    - "policies/**"
    - ".reddragon/**"
    - "skills/verify/**"
    - "harness/sandbox/**"
    - "harness/prompt-audit/**"
    - "CODEOWNERS"
    - "AGENTS.md"
    - "REVIEW.md"
    - "Dockerfile*"
    - "**/auth/**"
    - "**/security/**"
    - "**/crypto/**"
    - "**/migrations/**"
    - "**/infra/**"
    - "**/billing/**"
  L1:
    - "orchestrator/**"
    - "harness/adapters/**"
    - "skills/**"
    - "src/**"
    - "tests/**"       # 修改/删除已有测试最低为 L1；纯新增由引擎特判可降为 L0
  L0:
    - "doc/**"
    - "docs/**"
    - "**/*.md"

anti_tamper:
  block_test_skip_patterns:
    - "\\.skip\\("
    - "\\.only\\("
    - "\\bxit\\("
    - "\\bxdescribe\\("
    - "@pytest\\.mark\\.skip"
    - "@unittest\\.skip"
    - "\\[Fact\\(Skip\\s*="
    - "\\[Theory\\(Skip\\s*="
    - "\\bt\\.Skip\\("
    - "#\\[ignore\\]"
  warn_suppression_patterns:
    - "@ts-ignore"
    - "@ts-nocheck"
    - "eslint-disable"
    - "#\\s*noqa"
    - "#\\s*type:\\s*ignore"
    - "nosec"
  block_assertion_net_decrease: true
  block_test_file_deletion: true
  block_skipped_count_increase: true
  block_executed_count_decrease: true
  max_coverage_drop_percent: 1.0
  block_agent_dismiss_alerts: true
```
