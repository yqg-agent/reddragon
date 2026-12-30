import { msg } from "../i18n.js";
import type { ReviewFinding } from "../reviewers/dual-review.js";

export interface EvalCase {
  id: string;
  kind: "positive" | "negative";
  expected_bug_summary: string;
  expected_file?: string;
  expected_keywords: string[];
  source_pr?: string;
}

export interface EvalCaseStageOutputs {
  caseId: string;
  /** Raw findings from concurrent scanners before voting. */
  rawFindings: ReviewFinding[];
  /** Findings retained after independent Voter verification. */
  postVoterFindings: ReviewFinding[];
  /** Final blocking findings after severity mapping and Nit trimming. */
  finalFindings: ReviewFinding[];
}

export interface EvalMetricsReport {
  totalPositive: number;
  totalNegative: number;
  rawRecall: number;
  postVoterRecall: number;
  finalRecall: number;
  falsePositiveRate: number;
  /** Positive case IDs dropped during voting (tracks over-aggressive filtering). */
  droppedByVoterCases: string[];
  /** Clean negative PR case IDs flagged as false positives. */
  falsePositiveCases: string[];
}

/**
 * Evaluates reviewer quality by stage (separating raw / post-voter / final recall)
 * so a single aggregate score never hides Voter drops of real bugs.
 */
export function scoreEvalSuite(
  cases: EvalCase[],
  outputs: EvalCaseStageOutputs[]
): EvalMetricsReport {
  const byId = new Map(outputs.map((o) => [o.caseId, o]));
  let totalPositive = 0;
  let totalNegative = 0;
  let rawHits = 0;
  let postVoterHits = 0;
  let finalHits = 0;
  let falsePositives = 0;
  const droppedByVoterCases: string[] = [];
  const falsePositiveCases: string[] = [];

  for (const c of cases) {
    const out = byId.get(c.id);
    if (c.kind === "positive") {
      totalPositive += 1;
      const rawHit = out ? matchesExpectedBug(c, out.rawFindings) : false;
      const postHit = out ? matchesExpectedBug(c, out.postVoterFindings) : false;
      const finalHit = out ? matchesExpectedBug(c, out.finalFindings) : false;

      if (rawHit) rawHits += 1;
      if (postHit) postVoterHits += 1;
      if (finalHit) finalHits += 1;
      if (rawHit && !postHit) {
        droppedByVoterCases.push(c.id);
      }
    } else {
      totalNegative += 1;
      const hasBlocking = (out?.finalFindings ?? []).some((f) => f.severity === "Important");
      if (hasBlocking) {
        falsePositives += 1;
        falsePositiveCases.push(c.id);
      }
    }
  }

  return {
    totalPositive,
    totalNegative,
    rawRecall: safeRate(rawHits, totalPositive),
    postVoterRecall: safeRate(postVoterHits, totalPositive),
    finalRecall: safeRate(finalHits, totalPositive),
    falsePositiveRate: safeRate(falsePositives, totalNegative),
    droppedByVoterCases,
    falsePositiveCases,
  };
}

/**
 * Decides whether a candidate change (e.g., REVIEW.md edit or model swap) may merge:
 * holdout finalRecall must not regress and falsePositiveRate must not worsen beyond maxFpIncrease.
 */
export function isEvalRegressionFree(
  baseline: EvalMetricsReport,
  candidate: EvalMetricsReport,
  maxFpIncrease = 0
): { ok: boolean; reasons: string[] } {
  const reasons: string[] = [];
  if (candidate.finalRecall < baseline.finalRecall) {
    reasons.push(
      msg(
        `Holdout final recall regressed: ${baseline.finalRecall} -> ${candidate.finalRecall}`,
        `盲测集最终召回率回退: ${baseline.finalRecall} → ${candidate.finalRecall}`
      )
    );
  }
  if (candidate.falsePositiveRate > baseline.falsePositiveRate + maxFpIncrease) {
    reasons.push(
      msg(
        `Holdout false-positive rate worsened: ${baseline.falsePositiveRate} -> ${candidate.falsePositiveRate}`,
        `盲测集误报率恶化: ${baseline.falsePositiveRate} → ${candidate.falsePositiveRate}`
      )
    );
  }
  return { ok: reasons.length === 0, reasons };
}

function matchesExpectedBug(c: EvalCase, findings: ReviewFinding[]): boolean {
  return findings.some((f) => {
    if (c.expected_file && f.file !== c.expected_file) return false;
    const text = `${f.title} ${f.evidence} ${f.suggestion}`.toLowerCase();
    return c.expected_keywords.some((kw) => text.includes(kw.toLowerCase()));
  });
}

function safeRate(hits: number, total: number): number {
  if (total === 0) return 0;
  return Math.round((hits / total) * 10000) / 10000;
}
