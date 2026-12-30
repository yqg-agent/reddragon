> **English (Primary)**: [RELEASE_PLAYBOOK.md](./RELEASE_PLAYBOOK.md)

# RedDragon 可插拔发布、轻量探活与回滚规范（RELEASE_PLAYBOOK）

> **产品版本**：`v0.1.0`（适配现状：GitHub Actions · 暂无 K8s 灰度 / Feature Flag / APM 指标平台）
> **对应模块**：`orchestrator/src/release/`、`policies/reliability-checklist.yaml`
> **核心原则**：**不假设尚未建设的灰度设施**——MVP 采用“不可变 Artifact + GitHub Environments 审批 + Staging 自动部署 + 轻量持续探活 + 向下兼容迁移（Expand-Contract）+ 一键回滚上版 Artifact / Revert PR”，同时通过 **`ReleaseDriver` 接口**保留未来平滑接入 K8s/Argo/Feature Flag 的能力。

---

## 1. GitHub Merge Queue 准入与不可变制品

1. **严禁直接 Merge 到 `main`**：所有通过门禁且满足审批要求的 PR 必须进入 **GitHub Merge Queue**（配合 Rulesets 启用）。
2. **预合并重跑**：队列将 PR 与最新 `main` 预合并后，重跑全部必选检查（构建 + 单测 + 主干 `verify` 冒烟 + 防作弊基线对比），防止两个单独绿灯的 PR 合并后互相破坏。
3. **不可变三元绑定链与回滚锚点**：合入 `main` 后构建带精确 `Commit SHA` 标签的制品，显式记录 **`PR head_sha → merge_commit_sha → artifact_digest`** 与上一稳定版本 `previous_stable_digest` 至 `releases` 表，并生成 SBOM。
4. **未开通 Merge Queue / 私有仓 Environments 时的降级方案**：免费私有仓可降级为 **Strict Branch Protection（Require branches to be up to date before merging）+ 串行合并队列 + `workflow_dispatch` 环境发布确认**。

---

## 2. 发布策略（MVP 现实方案 vs 未来灰度扩展）

### 2.1 MVP 默认模式：`ArtifactReleaseDriver`（无需 K8s 灰度 / Flag / Prometheus）

| 风险等级 | Staging 环境 | 生产环境（GitHub Environment） | 回滚机制 |
| :--- | :--- | :--- | :--- |
| **L0 低风险** | 自动部署 + 轻量探活/冒烟（观测 5 分钟） | **MVP 统一 `staging_auto_prod_manual`**：Staging 探活全绿后仍由人工点一次确认放行生产（未来可通过独立 `l0_prod_auto_deploy` 开关开启自动放行） | 一键切回 `previous_stable_digest` 或自动提 `git revert` PR |
| **L1 标准变更** | 自动部署 + 轻量探活/冒烟（观测 10 分钟） | 推送飞书 `STAGE_CONFIRM_REQUIRED` 卡片 + GitHub Environment Required Reviewer（**1 人**）确认后部署 | 同上 |
| **L2 高风险** | 自动部署 + 轻量探活/冒烟（观测 15 分钟） | **2 人**（含安全/架构负责人）在飞书/GitHub Environment 显式确认后部署 | 同上（涉及 DB Migration 时**必须先在 PR 中说明回滚/向下兼容方案**） |

> **关键约束**：因当前没有 Feature Flag 平台，涉及不可逆数据变更或对外行为大改动的 PR **默认归类 L2**，且在 PR 模板中必填 `How to Revert`（回滚步骤）。

### 2.2 未来扩展模式：`CanaryReleaseDriver`（待引入 K8s/Argo/APM 后无缝切换）

当团队后续补齐流量切分与指标平台时，仅需实现同一 `ReleaseDriver` 接口并修改配置即可切换到分级灰度：
* **L0**：Staging → Production `100%`（持续观测 10m）；
* **L1**：`5% (15m) → 25% (30m) → 100% (15m)` 自动推进；
* **L2**：`1% (30m) → 10% (60m) → 50% (60m) → 100% (30m)`（每阶段持久化并需人工回调 `resumeRelease`）。

---

## 3. 轻量持续探活与自动回滚触发条件

在没有 APM/Prometheus 的前提下，采用**主动探针 + 进程健康 + 冒烟脚本**实现可靠的“持续窗口”判定（避免单次网络抖动误回滚）：

### 3.1 探活手段（按目标仓库 `.reddragon/release.yaml` 配置）
1. **HTTP 健康检查探针**：周期性（如每 `30s`）请求 `/healthz` / `/readyz` 及核心只读接口；
2. **轻量冒烟脚本**：复用或裁剪自 `skills/verify/smoke-prod.sh`（严格只读、无副作用）；
3. **运行态日志/进程检查**（如部署脚本可访问 SSH/Docker/Systemd）：检测进程是否频繁重启或出现致命异常关键词。

### 3.2 回滚硬阈值（持续窗口判定）

| 探活项 | 异常判定阈值 | 持续时间 / 连续次数 | 动作 |
| :--- | :--- | :---: | :--- |
| **HTTP 健康检查** | 非 `2xx` / 超时（`> 5s`） | 连续 `≥ 3` 次（约 `1.5–2 分钟`） | **立即自动回滚**至 `previous_stable_digest` |
| **核心只读冒烟** | 退出码非 `0` 或响应契约校验失败 | 连续 `≥ 2` 次 | **立即自动回滚** |
| **进程崩溃 / 重启** | 容器 `OOMKilled` 或 5 分钟内重启 `≥ 2` 次 | **立即** | **立即自动回滚** |
| *（未来 Canary 模式预留）* | 5xx `> 1.0%` 或 `> 3x` 基线（持续 `2m`）；P95 延迟恶化 `> 50%`（持续 `5m`）；核心业务成功率降 `> 2.0%`（持续 `3m`） | 含最小样本量要求 | 切流回退 + 关 Flag |

---

## 4. 统一可插拔发布接口（可持久化恢复）

```typescript
export interface ReleaseDriver {
  /** 部署指定制品至目标环境（staging / production） */
  deploy(params: { releaseId: string; env: "staging" | "production"; artifactDigest: string }): Promise<void>;
  /** 执行一次轻量探活或指标快照采集 */
  probe(params: { releaseId: string; env: "staging" | "production" }): Promise<HealthProbeResult>;
  /** 一键回滚至上一稳定制品 */
  rollback(params: { releaseId: string; env: "staging" | "production"; targetDigest: string; reason: string }): Promise<void>;
}

export interface ReleaseController {
  startRelease(input: ReleaseInput): Promise<ReleaseOutcome>;
  /** 人工通过飞书/GitHub Environment 确认后，从持久化状态继续推进（生产放行 / 未来 L2 灰度阶段） */
  resumeRelease(releaseId: string, approvalId: string): Promise<ReleaseOutcome>;
  abortAndRollback(releaseId: string, reason: string): Promise<void>;
}
```

回滚执行顺序：
1. 立即切回 `previous_stable_digest`（若无可用旧制品，自动创建紧急 `git revert` PR 并通知人工）；
2. 回滚后执行 2 分钟连续探活确认恢复健康（未恢复立即升级 P0 电话/飞书急呼）；
3. 更新 `releases.status = "ROLLED_BACK"` 并写入 `audit_events`。

---

## 5. 回滚与 Staging 失败分流（Post-Rollback Loop）

* **`STAGING_FAILED`（Staging 部署/探活失败）**：属于发布前防线正常拦截，**不计入生产回滚率、不触发熔断器**，直接通知发布人排查；
* **`PROD_APPROVAL` 拒绝/取消**：直接流向 `CLOSED`，超时仅升级提醒，禁止自动放行；
* **无 `previous_stable_digest` 或回滚本身失败**：直入 `ESCALATED` 触发 P0 急呼与人工 `git revert`；
* **生产 `ROLLED_BACK` 自进化闭环**：
  1. **推送飞书紧急卡片**：发送 `CANARY_ROLLBACK_TRIGGERED`（脱敏摘要、探活失败记录、回滚状态与 PR 链接）；
  2. **创建事故 Bug Issue**：关联导致回滚的 PR、`Commit SHA` 与内网脱敏日志链接；
  3. **沉淀 Eval 基准案例**：导出故障前状态草案至 `evals/pending/`（**须经脱敏与去标识化门禁**），经模块工程师确认一句标准答案后纳入 **Eval 基准集**（见 [METRICS_GUARDRAILS.md](./METRICS_GUARDRAILS.md)）；
  4. **提出规则候选草案 PR**：同类问题至少在 **2 个 PR/事故** 出现且可从 Diff 识别时，优先转为确定性单测/Linter/Semgrep；否则生成候选 PR 追加至 `policies/reliability-checklist.yaml`（经反向证伪检查与人工审批合入）。

---

## 6. `policies/reliability-checklist.yaml` 触发精度

编排器按**单文件粒度（per-file hunk）**解析 Git Diff，仅当**同一个文件**同时满足 `triggers.paths` 且该文件的改动块匹配 `triggers.diff_regex` 时才激活检查项；每条规则须附带 `source_incidents` 与 `status`（`observe` / `enforce` / `deprecated`），定期清理长期零命中的过时规则。
