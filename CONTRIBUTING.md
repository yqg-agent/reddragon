# 贡献指南（CONTRIBUTING）

欢迎参与 RedDragon 的设计与开发！本指南约定 `v0.1.0` 阶段的核心工程规范。

## 定位与语言约定

* **目标受众**：面向中文研发团队的 Agent 无关全自动研发治理与验证控制面。
* **人类可读文本**：文档、代码注释、日志、报错提示、PR 摘要评论与飞书卡片统一使用**简体中文**，复杂逻辑注释重点解释“**为什么**”。
* **机器可解析协议**：CLI 退出码（`0/10/11/12/13/40`）、Check Run 标题前缀（`[PASS]` / `[BLOCKED:REVIEW]` 等）、YAML/JSON Schema 字段名与审计事件枚举保持稳定英文常量。

## 开发与测试栈（硬约束）

* **Node.js**：无状态命令（`init` / `doctor` / `gate`）要求 `>= 20.11.0`；持久化命令（`dispatch` / `callback-server` / `release`）依赖内置 `node:sqlite`，要求 `>= 22.5.0`。
* **测试框架**：严格使用 Node.js 内置 `node:test` + `node:assert/strict`（`node --import tsx --test tests/*.test.ts`）。
* **禁止引入高风险或原生编译依赖**：**严禁引入 `vitest` 或 `better-sqlite3`**，合并前必须保证 `npm audit` 为 `0 vulnerabilities`。

## 本地验证命令

```bash
# 端到端自检（prompt-audit + tsc 严格检查 + 全量单元/红队测试）
./skills/verify/run.sh

# 打包校验
cd orchestrator && npm run build:pkg && npm pack --dry-run && npm audit
```

## 分支与提交规范

* 所有 PR 须遵循 **Conventional Commits**（简体中文描述），例如：
  * `feat(hitl): ...`
  * `fix(security): ...`
  * `docs: ...`
  * `test(config): ...`
* **受保护路径**：`CODEOWNERS`、`.github/workflows/**`、`.reddragon/**`、`policies/**`、`skills/verify/**`、`AGENTS.md`、`REVIEW.md` 变更默认升为 **L2** 需人工双审。
* 测试失败时应修复根因，严禁通过 `.skip`、删除断言或放宽覆盖率阈值让门禁变绿。
