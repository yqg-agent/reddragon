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

describe("eval-runner staged recall and regression gating", () => {
  it("breaks down raw / postVoter / final recall and identifies Voter false negatives", () => {
    const cases: EvalCase[] = [
      {
        id: "pos-1",
        kind: "positive",
        expected_bug_summary: "Missing timeout",
        expected_file: "a.ts",
        expected_keywords: ["timeout"],
      },
      {
        id: "pos-2",
        kind: "positive",
        expected_bug_summary: "Null pointer crash",
        expected_file: "b.ts",
        expected_keywords: ["null pointer"],
      },
      {
        id: "neg-1",
        kind: "negative",
        expected_bug_summary: "Clean PR",
        expected_keywords: [],
      },
    ];

    const report = scoreEvalSuite(cases, [
      {
        caseId: "pos-1",
        rawFindings: [makeFinding("f1", "a.ts", "fetch missing timeout")],
        postVoterFindings: [makeFinding("f1", "a.ts", "fetch missing timeout")],
        finalFindings: [makeFinding("f1", "a.ts", "fetch missing timeout")],
      },
      {
        caseId: "pos-2",
        rawFindings: [makeFinding("f2", "b.ts", "Possible null pointer")],
        postVoterFindings: [],
        finalFindings: [],
      },
      {
        caseId: "neg-1",
        rawFindings: [],
        postVoterFindings: [],
        finalFindings: [makeFinding("fp1", "c.ts", "False positive blocker", "Important")],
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

  it("loads and scores all public evals/tuning and evals/holdout benchmark cases", () => {
    const loadDir = (rel: string): EvalCase[] => {
      const dir = resolve(process.cwd(), "..", rel);
      return readdirSync(dir)
        .filter((f) => f.endsWith(".json"))
        .map((f) => JSON.parse(readFileSync(resolve(dir, f), "utf-8")) as EvalCase);
    };
    const tuning = loadDir("evals/tuning");
    const holdout = loadDir("evals/holdout");
    assert.ok(tuning.length >= 8, `Insufficient tuning cases: ${tuning.length}`);
    assert.ok(holdout.length >= 6, `Insufficient holdout cases: ${holdout.length}`);

    for (const c of [...tuning, ...holdout]) {
      assert.ok(c.id && c.expected_bug_summary);
      assert.ok(c.kind === "positive" || c.kind === "negative");
      if (c.kind === "positive") {
        assert.ok(c.expected_keywords.length > 0, `${c.id} positive case is missing expected_keywords`);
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
