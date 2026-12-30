import type { NormalizedTestSummary } from "../types.js";

/**
 * Parses JUnit XML test reports (compatible with pytest / Surefire / nextest / Vitest / .NET adapters).
 * Uses zero-dependency attribute matching to avoid third-party XML parsers and XXE risks.
 */
export function parseJUnitXml(xml: string): NormalizedTestSummary {
  let executed = 0;
  let failed = 0;
  let skipped = 0;

  // Prefer <testsuite ...> summary attributes; fall back to counting <testcase> nodes.
  const suiteRegex = /<testsuite\b([^>]*)>/g;
  const suites = Array.from(xml.matchAll(suiteRegex));
  if (suites.length > 0) {
    let hasCountAttr = false;
    for (const match of suites) {
      const attrs = match[1] ?? "";
      const testsVal = readXmlAttr(attrs, "tests");
      if (testsVal !== undefined) {
        hasCountAttr = true;
        executed += testsVal;
        failed += (readXmlAttr(attrs, "failures") ?? 0) + (readXmlAttr(attrs, "errors") ?? 0);
        skipped += readXmlAttr(attrs, "skipped") ?? 0;
      }
    }
    if (hasCountAttr) {
      const passed = Math.max(0, executed - failed - skipped);
      return { executed, passed, failed, skipped };
    }
  }

  // Fallback: scan <testcase> elements directly.
  const caseRegex = /<testcase\b[^>]*?(?:\/>|>([\s\S]*?)<\/testcase>)/g;
  for (const match of xml.matchAll(caseRegex)) {
    const body = match[1] ?? "";
    executed += 1;
    if (/<(?:failure|error)\b/.test(body)) {
      failed += 1;
    } else if (/<skipped\b/.test(body)) {
      skipped += 1;
    }
  }
  const passed = Math.max(0, executed - failed - skipped);
  return { executed, passed, failed, skipped };
}

/**
 * Parses `go test -json` output stream, counting only leaf test events (events with a Test field).
 */
export function parseGoTestJson(ndjson: string): NormalizedTestSummary {
  let passed = 0;
  let failed = 0;
  let skipped = 0;

  for (const line of ndjson.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const evt = JSON.parse(trimmed) as { Action?: string; Test?: string };
      if (!evt.Test) continue;
      if (evt.Action === "pass") passed += 1;
      else if (evt.Action === "fail") failed += 1;
      else if (evt.Action === "skip") skipped += 1;
    } catch {
      // Ignore non-JSON lines (such as compiler output or logs).
    }
  }
  return {
    executed: passed + failed + skipped,
    passed,
    failed,
    skipped,
  };
}

/**
 * Parses LCOV coverage reports (Node.js / TS / Rust llvm-cov / C++).
 */
export function parseLcov(lcov: string): Pick<
  NormalizedTestSummary,
  "line_coverage_pct" | "branch_coverage_pct"
> {
  let linesFound = 0;
  let linesHit = 0;
  let branchesFound = 0;
  let branchesHit = 0;

  for (const line of lcov.split("\n")) {
    const trimmed = line.trim();
    if (trimmed.startsWith("LF:")) linesFound += Number(trimmed.slice(3)) || 0;
    else if (trimmed.startsWith("LH:")) linesHit += Number(trimmed.slice(3)) || 0;
    else if (trimmed.startsWith("BRF:")) branchesFound += Number(trimmed.slice(4)) || 0;
    else if (trimmed.startsWith("BRH:")) branchesHit += Number(trimmed.slice(4)) || 0;
  }

  return {
    ...(linesFound > 0 ? { line_coverage_pct: round2((linesHit / linesFound) * 100) } : {}),
    ...(branchesFound > 0
      ? { branch_coverage_pct: round2((branchesHit / branchesFound) * 100) }
      : {}),
  };
}

/**
 * Parses Cobertura XML coverage reports (Python coverage.py / .NET Coverlet).
 */
export function parseCoberturaXml(xml: string): Pick<
  NormalizedTestSummary,
  "line_coverage_pct" | "branch_coverage_pct"
> {
  const match = xml.match(/<coverage\b([^>]*)>/);
  if (!match) return {};
  const attrs = match[1] ?? "";
  const lineRate = readXmlFloatAttr(attrs, "line-rate");
  const branchRate = readXmlFloatAttr(attrs, "branch-rate");
  return {
    ...(lineRate !== undefined ? { line_coverage_pct: round2(lineRate * 100) } : {}),
    ...(branchRate !== undefined ? { branch_coverage_pct: round2(branchRate * 100) } : {}),
  };
}

/** Merges test counts and coverage metrics into a normalized summary. */
export function mergeTestSummary(
  counts: NormalizedTestSummary,
  coverage?: Pick<NormalizedTestSummary, "line_coverage_pct" | "branch_coverage_pct">
): NormalizedTestSummary {
  return {
    ...counts,
    ...(coverage?.line_coverage_pct !== undefined
      ? { line_coverage_pct: coverage.line_coverage_pct }
      : {}),
    ...(coverage?.branch_coverage_pct !== undefined
      ? { branch_coverage_pct: coverage.branch_coverage_pct }
      : {}),
  };
}

function readXmlAttr(attrs: string, name: string): number | undefined {
  const m = attrs.match(new RegExp(`\\b${name}\\s*=\\s*["'](\\d+)["']`));
  return m?.[1] !== undefined ? Number(m[1]) : undefined;
}

function readXmlFloatAttr(attrs: string, name: string): number | undefined {
  const m = attrs.match(new RegExp(`\\b${name}\\s*=\\s*["']([0-9.]+)["']`));
  if (m?.[1] === undefined) return undefined;
  const val = Number(m[1]);
  return Number.isFinite(val) ? val : undefined;
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}
