import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { msg } from "../i18n.js";
import { collectChangedFiles, safeGit } from "../policy/trusted-policy.js";
import type { DualReviewEngine, ReviewFinding } from "../reviewers/dual-review.js";
import type { RiskLevel, RiskPolicyConfig, SecurityPolicyConfig } from "../types.js";

export interface EvalCase {
  id: string;
  kind: "positive" | "negative";
  expected_bug_summary: string;
  expected_file?: string;
  expected_keywords: string[];
  source_pr?: string;
  /** Optional relative path to a unified .diff fixture for end-to-end replay. */
  diff_file?: string;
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
  maxFpIncrease = 0,
  maxDroppedByVoterIncrease?: number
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
  if (
    maxDroppedByVoterIncrease !== undefined &&
    candidate.droppedByVoterCases.length >
      baseline.droppedByVoterCases.length + maxDroppedByVoterIncrease
  ) {
    reasons.push(
      msg(
        `Voter false negatives increased: ${baseline.droppedByVoterCases.length} -> ${candidate.droppedByVoterCases.length}`,
        `Voter 误杀真缺陷数量增加: ${baseline.droppedByVoterCases.length} → ${candidate.droppedByVoterCases.length}`
      )
    );
  }
  return { ok: reasons.length === 0, reasons };
}

/** Loads all eval case JSON files from a directory in deterministic filename order. */
export function loadEvalCasesFromDir(dir: string): EvalCase[] {
  return readdirSync(dir)
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => JSON.parse(readFileSync(resolve(dir, f), "utf-8")) as EvalCase);
}

/**
 * Replays a single eval case's unified .diff fixture through DualReviewEngine inside
 * an isolated temporary git repository so real three-dot diffing and voting execute end to end.
 */
export async function replayEvalCaseWithDualReview(params: {
  evalCase: EvalCase;
  suiteDir: string;
  engine: DualReviewEngine;
  policy: RiskPolicyConfig;
  securityPolicy: SecurityPolicyConfig;
  codingModelId: string;
  riskLevel?: RiskLevel;
  reviewGuideMarkdown?: string;
}): Promise<EvalCaseStageOutputs> {
  const { evalCase, suiteDir, engine, policy, securityPolicy, codingModelId } = params;
  if (!evalCase.diff_file) {
    throw new Error(`Eval case ${evalCase.id} is missing diff_file for replay.`);
  }
  const diffPath = resolve(suiteDir, evalCase.diff_file);
  const diffText = readFileSync(diffPath, "utf-8");
  const repoDir = mkdtempSync(join(tmpdir(), `rd-eval-${evalCase.id}-`));
  try {
    safeGit(repoDir, ["init", "-b", "main"]);
    safeGit(repoDir, ["config", "user.email", "eval@reddragon.invalid"]);
    safeGit(repoDir, ["config", "user.name", "RedDragon Eval"]);
    writeFileSync(join(repoDir, "REVIEW.md"), params.reviewGuideMarkdown ?? "# Eval review guide\n", "utf-8");
    safeGit(repoDir, ["add", "REVIEW.md"]);
    safeGit(repoDir, ["commit", "-m", "eval base"]);
    const baseSha = safeGit(repoDir, ["rev-parse", "HEAD"]).trim();

    const patchPath = join(repoDir, ".eval.patch");
    writeFileSync(patchPath, diffText, "utf-8");
    safeGit(repoDir, ["apply", "--index", patchPath]);
    rmSync(patchPath, { force: true });
    safeGit(repoDir, ["commit", "-m", `eval case ${evalCase.id}`]);
    const headSha = safeGit(repoDir, ["rev-parse", "HEAD"]).trim();
    const changedFiles = collectChangedFiles(repoDir, baseSha, headSha).map((e) => e.path);

    const report = await engine.run({
      repoDir,
      trustedRef: "main",
      baseSha,
      headSha,
      riskLevel: params.riskLevel ?? "L1",
      codingModelId,
      changedFiles,
      policy,
      securityPolicy,
    });

    const rawFindings = [
      ...(report.stageTrace?.rawTrackAFindings ?? []),
      ...report.blockingFindings.filter(
        (f) => f.track === "SECURITY_LLM" || f.track === "SECURITY_TOOL"
      ),
    ];
    const postVoterFindings = [
      ...(report.stageTrace?.postVoterFindings ?? []),
      ...report.blockingFindings.filter(
        (f) => f.track === "SECURITY_LLM" || f.track === "SECURITY_TOOL"
      ),
    ];
    return {
      caseId: evalCase.id,
      rawFindings,
      postVoterFindings,
      finalFindings: report.blockingFindings,
    };
  } finally {
    rmSync(repoDir, { recursive: true, force: true });
  }
}

/** Runs an entire eval suite directory through DualReviewEngine and returns staged metrics. */
export async function runEvalSuiteReplay(params: {
  suiteDir: string;
  cases?: EvalCase[];
  engine: DualReviewEngine;
  policy: RiskPolicyConfig;
  securityPolicy: SecurityPolicyConfig;
  codingModelId: string;
  riskLevel?: RiskLevel;
  reviewGuideMarkdown?: string;
}): Promise<{ report: EvalMetricsReport; outputs: EvalCaseStageOutputs[] }> {
  const cases = params.cases ?? loadEvalCasesFromDir(params.suiteDir);
  const outputs: EvalCaseStageOutputs[] = [];
  for (const evalCase of cases) {
    outputs.push(
      await replayEvalCaseWithDualReview({
        evalCase,
        suiteDir: params.suiteDir,
        engine: params.engine,
        policy: params.policy,
        securityPolicy: params.securityPolicy,
        codingModelId: params.codingModelId,
        riskLevel: params.riskLevel,
        reviewGuideMarkdown: params.reviewGuideMarkdown,
      })
    );
  }
  return { report: scoreEvalSuite(cases, outputs), outputs };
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
