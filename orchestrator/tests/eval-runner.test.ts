import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, it } from "node:test";
import {
  isEvalRegressionFree,
  scoreEvalSuite,
  type EvalCase,
} from "../src/entries/eval-runner.js";
import type { ReviewFinding } from "../src/reviewers/dual-review.js";

const makeFinding = (
  fingerprint: string,
  file: string,
  title: string,
  severity: ReviewFinding["severity"] = "Important"
): ReviewFinding => ({
  fingerprint,
  track: "BUG",
  severity,
  file,
  line: 10,
  title,
  evidence: "",
  suggestion: "",
});

describe("eval-runner 分阶段召回率与回归准入测试", () => {
  it("准确拆解 raw / postVoter / final 召回率并识别 Voter 误杀", () => {
    const cases: EvalCase[] = [
      {
        id: "pos-1",
        kind: "positive",
        expected_bug_summary: "超时未设置",
        expected_file: "a.ts",
        expected_keywords: ["超时"],
      },
      {
        id: "pos-2",
        kind: "positive",
        expected_bug_summary: "空指针崩溃",
        expected_file: "b.ts",
        expected_keywords: ["空指针"],
      },
      {
        id: "neg-1",
        kind: "negative",
        expected_bug_summary: "干净 PR",
        expected_keywords: [],
      },
    ];

    const report = scoreEvalSuite(cases, [
      {
        caseId: "pos-1",
        rawFindings: [makeFinding("f1", "a.ts", "fetch 缺少超时")],
        postVoterFindings: [makeFinding("f1", "a.ts", "fetch 缺少超时")],
        finalFindings: [makeFinding("f1", "a.ts", "fetch 缺少超时")],
      },
      {
        caseId: "pos-2",
        rawFindings: [makeFinding("f2", "b.ts", "可能触发空指针")],
        postVoterFindings: [],
        finalFindings: [],
      },
      {
        caseId: "neg-1",
        rawFindings: [],
        postVoterFindings: [],
        finalFindings: [makeFinding("fp1", "c.ts", "误报阻断", "Important")],
      },
    ]);

    assert.equal(report.rawRecall, 1);
    assert.equal(report.postVoterRecall, 0.5);
    assert.equal(report.finalRecall, 0.5);
    assert.equal(report.falsePositiveRate, 1);
    assert.deepEqual(report.droppedByVoterCases, ["pos-2"]);
    assert.deepEqual(report.falsePositiveCases, ["neg-1"]);

    const regCheck = isEvalRegressionFree(
      { ...report, finalRecall: 1, falsePositiveRate: 0 },
      report
    );
    assert.equal(regCheck.ok, false);
    assert.equal(regCheck.reasons.length, 2);
  });

  it("仓库公开 evals/tuning 与 evals/holdout 基准样本均合法且可被 scoreEvalSuite 打分", () => {
    const loadDir = (rel: string): EvalCase[] => {
      const dir = resolve(process.cwd(), "..", rel);
      return readdirSync(dir)
        .filter((f) => f.endsWith(".json"))
        .map((f) => JSON.parse(readFileSync(resolve(dir, f), "utf-8")) as EvalCase);
    };
    const tuning = loadDir("evals/tuning");
    const holdout = loadDir("evals/holdout");
    assert.ok(tuning.length >= 8, `tuning 样本数不足: ${tuning.length}`);
    assert.ok(holdout.length >= 6, `holdout 样本数不足: ${holdout.length}`);

    for (const c of [...tuning, ...holdout]) {
      assert.ok(c.id && c.expected_bug_summary);
      assert.ok(c.kind === "positive" || c.kind === "negative");
      if (c.kind === "positive") {
        assert.ok(c.expected_keywords.length > 0, `${c.id} 正样本缺少 expected_keywords`);
      }
    }

    const mockReport = scoreEvalSuite(
      holdout,
      holdout.map((c) => ({
        caseId: c.id,
        rawFindings:
          c.kind === "positive"
            ? [makeFinding(`f-${c.id}`, c.expected_file ?? "a.ts", c.expected_keywords[0] ?? "bug")]
            : [],
        postVoterFindings:
          c.kind === "positive"
            ? [makeFinding(`f-${c.id}`, c.expected_file ?? "a.ts", c.expected_keywords[0] ?? "bug")]
            : [],
        finalFindings:
          c.kind === "positive"
            ? [makeFinding(`f-${c.id}`, c.expected_file ?? "a.ts", c.expected_keywords[0] ?? "bug")]
            : [],
      }))
    );
    assert.equal(mockReport.finalRecall, 1);
    assert.equal(mockReport.falsePositiveRate, 0);
  });
});
