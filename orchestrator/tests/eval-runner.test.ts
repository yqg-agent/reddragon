import assert from "node:assert/strict";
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
});
