# RedDragon 代码评审规范

本文件仅在受保护主干（`origin/main`）开启 Branch Protection / Rulesets 且新 Commit 会作废历史审批时，放宽项（如 Nit 上限、忽略路径）才生效。

## 什么是本仓库的严重故障（Failure）

以下问题一律标记为 `Important`（阻断合入）：

- 信任边界倒置：信任沙箱 `result.json`、`changed_files`、`reported_model` 或 PR 分支自行修改的策略/审计脚本。
- 合规越界：引入未在 `security-policy.yaml` 授权的模型端点/驻留层级（如未声明 `zero_data_retention: true` 的境外端点），或绕过代理与脱敏直连外网/遥测/将敏感凭证写入容器、日志或通知卡片。
- 防作弊缺口：允许绕过路径保护、三点 Diff 校验、断言净减少检测、覆盖率红线或异构厂商校验。
- 稳定性缺陷：外部调用缺超时、状态丢失未持久化、回调缺验签/防重放或非幂等处理。

## 评审证据与输出要求

- 每条问题必须附带具体文件路径、行号与复现推理链，禁止仅凭命名猜测。
- 若发现同类共性问题（Class of Bug），一次性列出 Diff 中所有命中位置，避免逐轮挤牙膏。
- 严重级别仅允许三类：`Important`（阻断）、`Nit`（非阻断建议）、`Pre-existing`（历史遗留，不阻断本次 PR）。
- **Nit 上限**：单次 PR 最多保留 3 条 Nit；自动整改循环仅处理 `Important`，不为 Nit 追加额外提交。
- 汇总开头先输出计数（例如 `0 Important / 1 Nit / 0 Pre-existing`）；无问题时明确写明无阻断项。

## 忽略范围

- `doc/references/` 下的外部归档原文、`doc/design/*.pdf`、自动生成的 lockfile、以及已被 Formatter/Linter 覆盖的纯风格问题。
