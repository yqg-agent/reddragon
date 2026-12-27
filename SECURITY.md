# 安全政策与漏洞披露（SECURITY）

感谢你协助提升 RedDragon 的安全性。

## 漏洞上报方式

* **请勿**在公开 Issue 中披露未修复的安全漏洞或门禁绕过 PoC。
* 请通过 GitHub 仓库的 **Security Advisories（私密漏洞报告）** 提交：漏洞位置、最小复现步骤、影响范围与建议修复思路。
* 我们将在收到报告后的 **72 小时内** 确认受理，并在完成验证与修复后发布安全说明。

## 核心威胁模型与安全边界

RedDragon 围绕以下不可信边界设计防御：

1. **沙箱产出默认不可信**：所有风险评级、受保护路径检查、防作弊判定与费用账本均以宿主机 Git 对象库（`safeGit` 三点 Diff + `--no-renames` + `core.quotepath=false`）和受控网关输出为准。
2. **三区隔离**：`reusable-gate.yml` 严禁在持有 `LLM_API_KEY` 的门禁 Job 中执行 PR 或目标仓的任何构建、测试或安装脚本；策略一律读取 `refs/heads/<base_ref>`。
3. **Fork PR 与只读 Token 防线**：外部 Fork PR 不注入任何 Secret、跳过 AI 评审、强制 `trusted_author = false`；遇到 HTTP 403 自动降级至 `GITHUB_STEP_SUMMARY`。
4. **无状态防刷预算的已知边界**：`github-pr` 模式下通过 `workflow runs → commit check-runs` 链路按 `files_sig` 限制 `reviewFixRounds`（最多 10 次回溯 + `x-ratelimit-remaining < 100` 截断）；若攻击者频繁关 PR 改名并增删无关文件以改变指纹，**终极防刷预算兜底必须在 LLM 网关 / 提供商侧配置 API Key 日预算硬上限**。
5. **严禁提交凭证**：请勿将 `.env`、API Key、私钥或飞书 AppSecret 提交到任何分支。

## 支持版本

| 版本 | 安全修复支持 |
| --- | --- |
| `0.1.x` | 支持 |
