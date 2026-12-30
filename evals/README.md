# RedDragon Reviewer Eval Benchmark Suite

This directory holds historical incident/revert cases and clean control cases for evaluating dual-track review quality (see `doc/specs/METRICS_GUARDRAILS.md` §3):

- `tuning/`: Tuning set. Allowed when diagnosing misses while adjusting `REVIEW.md`, voter prompts, or reliability rules.
- `holdout/`: Fixed blind holdout set. Do not tune prompts directly against these cases; rerun after rule or model changes to confirm recall does not regress and false-positive rate does not worsen.
- `pending/`: Candidate drafts generated automatically after rollbacks or incidents, awaiting a one-sentence expected root cause before moving into `tuning/` or `holdout/`.

## Bilingual Keyword Convention

Because `matchesExpectedBug` performs case-insensitive OR substring matching and RedDragon supports both English (default) and Simplified Chinese (`REDDRAGON_LANG=zh-CN`) outputs, `expected_bug_summary` is maintained in English while `expected_keywords` keeps a tight **bilingual union** of specific English and Chinese phrases. Avoid overly broad single tokens (like bare `"sql"` or `"exec"`) that could match unrelated findings in the same file.

## Case JSON Schema

```json
{
  "id": "eval-001",
  "kind": "positive",
  "expected_bug_summary": "Missing null check crashes retry loop",
  "expected_file": "orchestrator/src/state-machine.ts",
  "expected_keywords": ["null check", "undefined", "crash", "空值", "崩溃"],
  "source_pr": "PR#42"
}
```

- `kind: "positive"`: Real incident or revert PR (must hit the root cause to count as recalled).
- `kind: "negative"`: Clean PR of comparable size running stably in production (used to measure false-positive rate).
