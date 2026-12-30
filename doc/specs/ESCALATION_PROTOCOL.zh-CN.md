> **English (Primary)**: [ESCALATION_PROTOCOL.md](./ESCALATION_PROTOCOL.md)

# RedDragon 人类介入与决策回调协议（ESCALATION_PROTOCOL）

> **产品版本**：`v0.1.0`（支持可插拔 `HitlProvider`：默认零设施 `github-pr`，`airgapped-enterprise` 预设可选 **飞书自建应用**）
> **对应模块**：`orchestrator/src/hitl/`（`provider.ts`、`github-pr-provider.ts`、`feishu-client.ts`、`feishu-callback.ts`）、`orchestrator/src/store/`
> **核心原则**：人类注意力是最稀缺资源——只呈递结构化证据与决策焦点；所有交互回调必须**持久化、验签、鉴权、幂等、绑定 `Commit SHA`**，且**严禁在卡片正文携带大段源码**。

---

## 1. 标准升级触发器枚举（与状态机严格对齐）

修复原方案中 `HUMAN_GATE` 误复用 `AGENT_REQUESTED_HUMAN`、以及漏定义 `CANARY_ROLLBACK_TRIGGERED` 的问题：

| 触发器枚举 | 严重度 | 含义 | 目标处理角色 |
| :--- | :---: | :--- | :--- |
| `APPROVAL_REQUIRED` | 常规 | L1/L2 或非可信作者 L0 通过全部自动门禁，进入 `HUMAN_GATE` 等待合并审批 | 模块 Owner（L2 加安全/架构） |
| `STAGE_CONFIRM_REQUIRED` | 常规 | Staging 探活通过待放行生产部署（或未来启用灰度后待放大流量） | 发布值班 / 模块 Owner |
| `AGENT_REQUESTED_HUMAN` | 中 | Agent 返回退出码 `20`，主动声明需求歧义/缺依赖/需策略白名单 | 任务发起人 |
| `AUTO_REMEDIATE_EXHAUSTED` | 高 | `local_verify_budget` 或 `review_remediate_budget`（各 3 轮）耗尽仍未通过 | 模块 Owner / 发起人 |
| `BUDGET_EXCEEDED` | 高 | 超出壁钟时间、最大轮次、费用上限或 OOM（退出码 `30`） | 发起人 |
| `FORBIDDEN_PATH_TOUCHED` | 紧急 | 宿主机检测到修改/删除受保护路径或改写 Git 历史 | 模块 Owner + 安全负责人 |
| `TEST_TAMPERING_DETECTED` | 紧急 | 检测到跳过标记、断言净减少、测试数下降或覆盖率骤降 | 模块 Owner |
| `SECRET_LEAK_DETECTED` | 紧急 | 宿主机或 CI 检出疑似密钥/凭证泄漏 | 安全负责人（立即轮换密钥） |
| `INFRA_FAILURE` | 中 | 退出码 `40` 经指数退避重试耗尽（网关/代理/容器异常） | 平台值班 |
| `CANARY_ROLLBACK_TRIGGERED` | 紧急 | Staging/生产探活连续异常（或未来灰度超标），已执行自动回滚 | 值班工程师 + 模块 Owner |
| `CIRCUIT_BREAKER_TRIPPED` | 紧急 | 质量护栏连续恶化，系统已自动收回 L0 自动合并权限 | 团队负责人 |

---

## 2. 决策卡片统一载荷（Decision Card Payload）

为了避免人类通读千行 Diff，同时满足数据安全要求（卡片内不放私有源码正文），飞书 Interactive Card（V2 JSON）由以下统一结构体渲染：

```json
{
  "card_id": "card-20261225-0042-v2",
  "task_id": "RD-2026-0042",
  "pr_number": 128,
  "pr_url": "https://github.com/yqg-agent/reddragon/pull/128",
  "head_sha": "9f8e7d6c5b4a3210...",
  "risk_level": "L1",
  "trigger": "APPROVAL_REQUIRED",
  "initiator": "octocat",
  "trusted_author": true,
  "required_approvals": 1,
  "current_approvals": 0,
  "summary": "实现任务状态机的阶段独立预算控制",
  "impact": {
    "changed_files": 4,
    "lines_added": 182,
    "lines_deleted": 34,
    "affected_modules": ["orchestrator/state-machine"]
  },
  "evidence": {
    "ci_status": "PASS",
    "verify_status": "PASS",
    "verify_artifact_url": "https://artifacts.internal/rd/0042/verify.log",
    "coverage_delta_percent": "+0.4%",
    "bug_review_summary": "0 Important / 1 Nit / 0 Pre-existing",
    "security_review_summary": "0 Critical / 0 High (异构模型: openai vs anthropic)"
  },
  "decision_focus": "L1 标准业务变更，全部自动化门禁通过，请确认实现范围与验证证据。",
  "how_to_revert": "关闭 feature flag `state_machine_split_budgets` 或 revert PR #128",
  "cost_summary": {
    "rounds_local_fix": 1,
    "rounds_review_fix": 0,
    "actual_cost_usd": 1.42
  },
  "actions": ["APPROVE", "REQUEST_REWORK", "TAKE_OVER", "DISMISS_ALERT", "CLOSE_PR"],
  "expires_at": "2026-12-26T16:50:00Z"
}
```

### 飞书自建应用发送可靠性要求（修复原方案静默失败）
1. **显式超时**：所有飞书 OpenAPI（`/auth/v3/tenant_access_token/internal`、`/im/v1/messages`、卡片更新 `/im/v1/messages/:message_id`）请求必须设置 `10s` 超时（`AbortController`）与最多 2 次指数退避重试。
2. **业务状态码校验**：**必须同时校验 HTTP `2xx` 与 JSON body 中的 `code === 0`**（飞书 API 常见 HTTP 200 下返回非 0 业务错误码，如 Token 过期 `99991663` 或卡片格式错误）。
3. **Token 缓存与刷新**：`tenant_access_token` 提前 5 分钟刷新，禁止每次发消息重复申请或打印到日志。
4. **内容脱敏与最小暴露**：发送前过脱敏过滤器，禁止在卡片正文出现 Token、私钥或大段代码片段；详细 Diff 与日志仅以内网链接形式挂载。
5. **卡片状态原地更新**：审批完成、新 Commit 推送导致旧审批失效、或任务超时关闭时，调用更新接口将原卡片刷新为灰态结果卡，避免群内刷屏。

---

## 3. 飞书交互回调服务与状态机恢复协议

在 `airgapped-enterprise` 预设下，采用**飞书自建应用 + 独立回调服务**（`orchestrator/src/hitl/feishu-callback.ts`）实现“批准/驳回/接管/关闭”双向闭环：

### 3.1 安全验签与鉴权（缺一不可）
> **部署警告（`v0.1.0` 现状）**：`feishu-callback.ts` 当前**尚未实现** `Encrypt Key` 加密事件体解密逻辑，也**尚未实现** `DISMISS_ALERT` 动作分支（`REQUEST_REWORK` / `TAKE_OVER` / `CLOSE_PR` 已补齐角色校验）。当前部署飞书回调须启用 HTTPS + `X-Lark-Signature` 验签，且**飞书开放平台后台暂勿开启 Encrypt Key 加密模式**，避免回调解析失败。

1. **飞书官方验签**：
   * 校验 `X-Lark-Request-Timestamp`、`X-Lark-Request-Nonce` 与 `X-Lark-Signature`（按 `SHA-256(timestamp + nonce + encrypt_key + body)` 计算并做常量时间比对 `timingSafeEqual`）；
   * 若后续开启事件加密，需先以 `Encrypt Key` 解密后再校验解析载荷；同时正确响应 `url_verification` 握手 challenge。
2. **防重放保护**：检查时间戳偏差（≤ 5 分钟）与 `event_id`（存入持久化去重表，TTL 24 小时）。
3. **飞书 `open_id ↔ GitHub login` 身份映射与角色校验**：
   * 从受保护配置/企业通讯录映射表将操作人的飞书 `open_id` 映射到 GitHub 用户名与角色；未绑定账号者直接返回卡片 Toast 拒绝；
   * 校验操作人是否具备该 `risk_level` 要求的 `approver_roles`；
   * **禁止自审绕过**：L2 强制 2 名**不同自然人**审批，且至少 1 名属于安全/架构组；任何 Bot 账号直接拒绝。
4. **Commit SHA 强绑定**：按钮回调的 `action.value` 必须携带 `task_id`、`card_id` 与 `head_sha`；若此刻 PR 已产生新 Commit（`current_head_sha !== value.head_sha`），**直接拒绝该审批**并刷新卡片提示“代码已更新，请重新核验”。

### 3.2 动作到状态机的幂等映射

| 人类动作 | 幂等处理与状态转移 | 附加要求 |
| :--- | :--- | :--- |
| `APPROVE` | 记录 `(task_id, head_sha, approver_id)`；当唯一审批人数 ≥ `required_human_approvals` 时，`HUMAN_GATE → MERGE_QUEUE`（生产放行阶段确认则调用 `resumeRelease()` 放行生产部署） | 同步调用 GitHub Check Run / Environment 部署门禁，禁止绕过 Branch Protection |
| `REQUEST_REWORK` | 携带人类意见写入 `feedback_context` → `HUMAN_GATE → REVIEW_FIX`（若预算已满，则先由人类重置 `review_remediate_budget` +1） | 保留人类批注原文并标记为高优先级 |
| `DISMISS_ALERT` *(后续迭代，暂未实现)* | 写入豁免审计表（必填理由枚举 + 说明 + 过期时间）→ 重新评估当前 `head_sha` 门禁是否放行；`v0.1.0` 须通过修复代码或人工接管闭环 | `ACCEPTED_RISK` 自动创建跟踪 Issue |
| `TAKE_OVER` | 释放沙箱任务锁，状态置为 `CLOSED (taken_over)`，通知停止后续自动整改 | 保留特性分支与全部归档证据供人类接手 |
| `CLOSE_PR` | 关闭 PR、释放路径锁、状态置为 `CLOSED` | 自动清理临时克隆目录 |

> **状态转移硬禁令**：`ESCALATED` 态严禁直接流向 `MERGE_QUEUE` 或 `PROD_DEPLOY`；人工只能从 `ESCALATED` 发起 `REQUEST_REWORK` / `TAKE_OVER` / `CLOSE_PR`（均须通过角色鉴权）。

### 3.3 异步恢复 Worker 与 GitHub 状态强同步边界（下沉细则）
* **当前边界（`v0.1.0`）**：`feishu-callback.ts` 在 `REQUEST_REWORK` 时仅更新 SQLite 状态为 `REVIEW_FIX`，**尚未内置常驻 Worker 自动拉起容器**；审批收齐后通过回调钩子 `onMergeApproved` / `onProdReleaseApproved` 通知外部。
* **后续完整实现契约**：由独立 Worker 轮询/订阅 `state = REVIEW_FIX` 的任务并结合路径租约幂等拉起下一轮沙箱；合入与生产放行同步更新 GitHub Check Run / Environment 部署门禁，确保飞书卡片状态与 GitHub 保护规则一致。

### 3.4 零设施 `github-pr` Provider（`public-cloud` / `local-solo` 默认）
* 无独立回调服务器与 SQLite 依赖；支持 `mode: team` 与 `mode: solo`（方案 A 原生 Approve / 方案 B `workflow_dispatch confirm-l2`）；
* 通过 `[sig:<filesSig>]`、`app.id === 15368`、最多 10 次 commit 查询与 `x-ratelimit-remaining >= 100` 实现跨轮次防死循环；遇 `HTTP 403` 自动降级 `GITHUB_STEP_SUMMARY`。

---

## 4. 持久化存储最小 Schema（避免内存态丢失）

状态机等待审批可能跨越数小时甚至数天，核心表设计如下（SQLite WAL / PostgreSQL 兼容）：

* **`tasks`**：`task_id`（主键）、`repo`、`pr_number`、`state`、`risk_level`、`trusted_author`、`base_sha`、`head_sha`、`infra_retries`、`local_fix_rounds`、`review_fix_rounds`、`actual_cost_usd`、`locked_paths_json`、`updated_at`
* **`approvals`**：`id`、`task_id`、`head_sha`、`stage`（`MERGE` / `PROD_DEPLOY` / `CANARY_*`）、`approver_id`、`feishu_open_id`、`role`、`decision`、`comment`、`created_at`（联合唯一键防重复计票）
* **`waivers`**：`id`、`task_id`、`head_sha`、`finding_fingerprint`、`waiver_type`、`reason`、`approver_id`、`expires_at`、`tracking_issue_url`
* **`releases`**：`release_id`、`task_id`、`risk_level`、`driver`（`artifact` / `canary`）、`env`（`staging` / `production`）、`artifact_digest`、`previous_stable_digest`、`status`（`RUNNING` / `AWAITING_HUMAN` / `ROLLED_BACK` / `PROMOTED`）、`updated_at`
* **`feishu_cards`**：`card_id`、`message_id`、`task_id`、`head_sha`、`trigger`、`status`（用于原地刷新与防重放）
* **`audit_events`**：只追加（append-only）事件流水，记录每次状态流转、回调验签结果、策略版本与熔断事件。

---

## 5. SLA、超时升级与防打扰

* **待审批超时提醒**：
  * `APPROVAL_REQUIRED`：工作时间 4 小时提醒一次，24 小时二次提醒并抄送 Backup Owner；**严禁因超时自动批准合并**。
  * `STAGE_CONFIRM_REQUIRED`（L2 灰度卡点）：2 小时提醒；若持续无响应，保持当前小流量稳定运行（绝不自动放大流量）。
  * `SECRET_LEAK_DETECTED` / `CANARY_ROLLBACK_TRIGGERED`：立即触发高优告警（含值班群 @ / 电话升级通道）。
* **合并卡片与去重**：同一 `task_id + head_sha + trigger` 只更新原卡片状态（若平台支持消息更新），避免反复刷屏；卡片在审批完成或 `head_sha` 过期后更新为“已生效/已过期”灰态。
