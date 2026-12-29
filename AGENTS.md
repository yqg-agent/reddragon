# RedDragon 仓库协作上下文

本项目是面向 `yqg-agent/reddragon` 的 Agent 无关全自动研发编排系统，目标是把安全边界与质量门禁下沉到环境、宿主机与受保护 CI 中。

## 核心架构约定

- 设计总案见 `doc/design/REDDRAGON_DESIGN.md`，六份工程规范位于 `doc/specs/`，机器可读策略位于 `policies/`。
- 编排器位于 `orchestrator/`，使用 TypeScript（Node.js 22+）与内置 `node:sqlite`；代码注释、日志与文档统一使用简体中文。
- 所有安全与裁决逻辑必须以受保护主干（`origin/main`）和宿主机 Git 命令输出为准，沙箱产出物默认不可信。
- 策略与门禁改动默认遵循 `off -> observe -> enforce` 渐进切换。

## 关键约束说明（强制执行由 CI / 宿主机负责）

- 策略文件、工作流、`CODEOWNERS`、`skills/verify/` 与 `harness/` 属于受保护路径，禁止由自动化任务自行修改。
- 编码、评审与安全语义审计只使用白名单模型（私有化、境内合规或官方零数据留存 ZDR API），敏感仓可按需开启强制不出境；禁用 CLI 遥测外发。
- 所有外部进程、网络调用和容器执行均须配置显式超时，避免状态机挂起或孤儿进程。
- 测试失败时应修复根因，避免通过跳过标记、删减断言或降低覆盖率让检查变绿。

## 常用验证命令

- 编排器类型检查：`cd orchestrator && npm run build`
- 编排器单元测试：`cd orchestrator && npm test`
- 指令文档静态检查：`node harness/prompt-audit/lint-agents.mjs AGENTS.md REVIEW.md`

<!-- smoke-test: trusted maintainer protected path -->
