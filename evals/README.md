# RedDragon 评审器 Eval 基准集

本目录存放用于评估双轨评审质量的历史事故/Revert 案例与对照组案例（规范见 `doc/specs/METRICS_GUARDRAILS.md` §3）：

- `tuning/`：调优集。允许在调整 `REVIEW.md`、投票提示词或可靠性规则时分析漏检原因。
- `holdout/`：固定盲测集。严禁针对性拟合提示词，每次改规则或换模型后必须重跑并确保得分不退步、误报率不恶化。
- `pending/`：回滚或线上事故后自动生成的候选案例草案，经熟悉对应模块的工程师补齐一句话标准答案后再移入 `tuning/` 或 `holdout/`。

## 单个案例 JSON Schema

```json
{
  "id": "eval-001",
  "kind": "positive",
  "expected_bug_summary": "未校验空值导致重试循环直接崩溃",
  "expected_file": "orchestrator/src/state-machine.ts",
  "expected_keywords": ["null", "undefined", "崩溃"],
  "source_pr": "PR#42"
}
```

- `kind: "positive"`：真实线上事故或 Revert PR（必须命中根因才计召回）。
- `kind: "negative"`：规模相近、长期线上稳定运行的干净 PR（用于统计误报率）。
