import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";
import { formatPolicyWeakeningMarkdown } from "../src/config/policy-diff-guard.js";
import { FeishuAppNotifier } from "../src/hitl/feishu-client.js";
import { isZh, msg, normalizeLang, resolveLang, reviewOutputLanguageInstruction } from "../src/i18n.js";

describe("Runtime i18n (English default, optional REDDRAGON_LANG=zh-CN)", () => {
  const originalLang = process.env.REDDRAGON_LANG;

  afterEach(() => {
    if (originalLang === undefined) {
      delete process.env.REDDRAGON_LANG;
    } else {
      process.env.REDDRAGON_LANG = originalLang;
    }
  });

  it("defaults to English and normalizes zh variants to zh-CN", () => {
    delete process.env.REDDRAGON_LANG;
    assert.equal(resolveLang(), "en");
    assert.equal(isZh(), false);
    assert.equal(msg("hello", "你好"), "hello");
    assert.equal(normalizeLang("zh"), "zh-CN");
    assert.equal(normalizeLang("zh_CN"), "zh-CN");
    assert.equal(normalizeLang("zh-Hans"), "zh-CN");
    assert.equal(normalizeLang("en-US"), "en");
  });

  it("switches Policy Diff Guard, review instruction, and Feishu cards to Simplified Chinese when REDDRAGON_LANG=zh-CN", () => {
    const items = [
      { field: "gate_modes.anti_tamper", before: "enforce", after: "observe", message: "downgraded" },
    ];

    delete process.env.REDDRAGON_LANG;
    assert.ok(formatPolicyWeakeningMarkdown(items).includes("[Policy Diff Guard]"));
    assert.ok(reviewOutputLanguageInstruction().includes("in English"));

    const notifier = new FeishuAppNotifier({
      appId: "app",
      appSecret: "sec",
      receiveId: "chat",
    });
    const payload = {
      taskId: "RD-I18N-1",
      riskLevel: "L1" as const,
      trigger: "APPROVAL_REQUIRED" as const,
      headSha: "1234567890abcdef",
      summary: "Test summary",
      details: ["detail"],
    };
    const enCard = notifier.buildCard("c1", payload, "ACTIVE");
    assert.ok(JSON.stringify(enCard).includes("Action Required"));
    assert.ok(JSON.stringify(enCard).includes("Approve"));

    process.env.REDDRAGON_LANG = "zh-CN";
    assert.ok(formatPolicyWeakeningMarkdown(items).includes("策略放宽警告"));
    assert.ok(reviewOutputLanguageInstruction().includes("Simplified Chinese"));

    const zhCard = notifier.buildCard("c1", payload, "ACTIVE");
    assert.ok(JSON.stringify(zhCard).includes("需人工决策"));
    assert.ok(JSON.stringify(zhCard).includes("批准合并/放行"));
  });
});
