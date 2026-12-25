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
  /** 并发扫描器原始发现（投票前） */
  rawFindings: ReviewFinding[];
  /** Voter 独立复核后保留的发现 */
  postVoterFindings: ReviewFinding[];
  /** 最终输出（经严重度映射与 Nit 裁剪后）的阻断发现 */
  finalFindings: ReviewFinding[];
}

export interface EvalMetricsReport {
  totalPositive: number;
  totalNegative: number;
  rawRecall: number;
  postVoterRecall: number;
  finalRecall: number;
  falsePositiveRate: number;
  /** 投票降噪环节误杀的真 Bug 案例 ID（用于监控 Voter 过度过滤） */
  droppedByVoterCases: string[];
  /** 误报的干净 PR 案例 ID */
  falsePositiveCases: string[];
}

/**
 * 分阶段评估评审器质量（对应参考文档 4：分开统计 raw / post-voter / final 召回率）：
 * 防止把全流程压成一个总分，掩盖 Voter 误杀已发现真 Bug 的问题。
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
 * 判断候选变更（如修改 REVIEW.md 或更换模型）是否允许合入：
 * 要求盲测集 finalRecall 不低于基线，且误报率不恶化。
 */
export function isEvalRegressionFree(
  baseline: EvalMetricsReport,
  candidate: EvalMetricsReport,
  maxFpIncrease = 0
): { ok: boolean; reasons: string[] } {
  const reasons: string[] = [];
  if (candidate.finalRecall < baseline.finalRecall) {
    reasons.push(
      `盲测集最终召回率回退: ${baseline.finalRecall} → ${candidate.finalRecall}`
    );
  }
  if (candidate.falsePositiveRate > baseline.falsePositiveRate + maxFpIncrease) {
    reasons.push(
      `盲测集误报率恶化: ${baseline.falsePositiveRate} → ${candidate.falsePositiveRate}`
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
