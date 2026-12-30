import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  mergeTestSummary,
  parseCoberturaXml,
  parseGoTestJson,
  parseJUnitXml,
  parseLcov,
} from "../src/policy/test-report-parser.js";

describe("Cross-language test and coverage report normalizers", () => {
  it("parses JUnit XML (testsuite summaries and testcase fallback)", () => {
    const xmlWithSuite = `
      <testsuites>
        <testsuite name="s1" tests="10" failures="1" errors="1" skipped="2"></testsuite>
        <testsuite name="s2" tests="5" failures="0" errors="0" skipped="0"></testsuite>
      </testsuites>`;
    assert.deepEqual(parseJUnitXml(xmlWithSuite), {
      executed: 15,
      passed: 11,
      failed: 2,
      skipped: 2,
    });

    const xmlCasesOnly = `
      <testsuite>
        <testcase name="a" />
        <testcase name="b"><failure>boom</failure></testcase>
        <testcase name="c"><skipped /></testcase>
      </testsuite>`;
    assert.deepEqual(parseJUnitXml(xmlCasesOnly), {
      executed: 3,
      passed: 1,
      failed: 1,
      skipped: 1,
    });
  });

  it("parses go test -json output and ignores package-level events", () => {
    const ndjson = [
      '{"Action":"run","Package":"p","Test":"TestA"}',
      '{"Action":"pass","Package":"p","Test":"TestA"}',
      '{"Action":"fail","Package":"p","Test":"TestB"}',
      '{"Action":"skip","Package":"p","Test":"TestC"}',
      '{"Action":"pass","Package":"p"}',
      "non-JSON log line",
    ].join("\n");
    assert.deepEqual(parseGoTestJson(ndjson), {
      executed: 3,
      passed: 1,
      failed: 1,
      skipped: 1,
    });
  });

  it("parses LCOV and Cobertura coverage and merges normalized summary", () => {
    const lcov = "TN:\nSF:a.ts\nLF:20\nLH:17\nBRF:10\nBRH:8\nend_of_record\n";
    assert.deepEqual(parseLcov(lcov), {
      line_coverage_pct: 85,
      branch_coverage_pct: 80,
    });

    const cobertura = '<coverage line-rate="0.9123" branch-rate="0.75"></coverage>';
    assert.deepEqual(parseCoberturaXml(cobertura), {
      line_coverage_pct: 91.23,
      branch_coverage_pct: 75,
    });

    assert.deepEqual(
      mergeTestSummary(
        { executed: 10, passed: 10, failed: 0, skipped: 0 },
        parseLcov(lcov)
      ),
      {
        executed: 10,
        passed: 10,
        failed: 0,
        skipped: 0,
        line_coverage_pct: 85,
        branch_coverage_pct: 80,
      }
    );
  });
});
