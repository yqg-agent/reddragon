#!/usr/bin/env node
/**
 * RedDragon bilingual instruction document static auditor (zero external deps).
 * Used in pre-commit and trusted CI to prevent AGENTS.md / REVIEW.md bloat and anti-patterns.
 * Keeps both English and Chinese anti-pattern rules so downstream Chinese repos remain protected.
 */
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

const rawLang = (process.env.REDDRAGON_LANG ?? "en").trim().toLowerCase().replace(/_/g, "-");
const zh = rawLang === "zh" || rawLang.startsWith("zh-");
const t = (en, zhText) => (zh ? zhText : en);

const targetArgs = process.argv.slice(2);
const targetFiles = targetArgs.length > 0 ? targetArgs : ["AGENTS.md", "REVIEW.md"];

// Context budget thresholds: keep instruction docs concise so they do not crowd out reasoning.
const LIMITS = {
  maxLines: 150,
  maxEstimatedTokens: 2000,
};

// Bilingual anti-pattern rules: hard rules belong in linters, CI, and sandboxes; docs state intent plainly.
const ANTI_PATTERNS = [
  {
    id: "NO_SHOUTING_EN",
    regex: /\b(IMPORTANT|NEVER DO THIS|ALWAYS MUST|STRICTLY FORBIDDEN|CRITICAL RULE)\b/,
    message: t(
      "Avoid all-caps shouting words in English; push hard rules into linters/CI/sandboxes and explain soft rules calmly.",
      "避免英文全大写强压词；硬规则应下沉为 Linter/CI/沙箱，软规则用正常陈述句说明原因。"
    ),
  },
  {
    id: "NO_SHOUTING_ZH",
    regex: /(严禁随意|绝对禁止|必须严格|务必记住|千万不要)/,
    message: t(
      "Avoid overly forceful Chinese phrasing; enforce non-negotiable constraints via deterministic gates.",
      "避免中文过度强压词；真正不可违背的约束应交给确定性门禁强制执行。"
    ),
  },
  {
    id: "NO_DIR_TREE",
    regex: /[├└]──/,
    message: t(
      "Do not hand-write directory trees; agents can inspect the repository directly and static trees go stale.",
      "禁止手写目录树结构；Agent 可直接读取代码库，手写目录树极易过时。"
    ),
  },
  {
    id: "NO_OBSOLETE_PROMPTING",
    regex: /(\b(think hard|be very thorough|take a deep breath|step by step)\b|仔细思考|一步步思考|深呼吸)/i,
    message: t(
      "Remove legacy chain-of-thought nudges; control reasoning depth via model parameters.",
      "移除旧模型时代的思维链催促词，推理深度应通过模型参数控制。"
    ),
  },
  {
    id: "NO_LINTER_DUPLICATION",
    regex: /(\b(use 2 spaces|semicolons at the end|sort imports alphabetically)\b|使用2个空格缩进|行尾加分号)/i,
    message: t(
      "Delegate formatting rules to formatters/linters instead of spending instruction tokens.",
      "代码格式规范应交给 Formatter/Linter 强制执行，不应占用指令上下文。"
    ),
  },
];

/**
 * Conservative token estimate for mixed English/CJK text:
 * CJK/full-width chars ~0.9 token each; other chars ~0.25 token each.
 */
export function estimateTokens(text) {
  let cjkCount = 0;
  let otherCount = 0;
  for (const ch of text) {
    if (/[\u3000-\u303f\u3400-\u4dbf\u4e00-\u9fff\uff00-\uffef]/.test(ch)) {
      cjkCount += 1;
    } else {
      otherCount += 1;
    }
  }
  return Math.ceil(cjkCount * 0.9 + otherCount / 4);
}

let hasError = false;

for (const relPath of targetFiles) {
  const absPath = resolve(process.cwd(), relPath);
  if (!existsSync(absPath)) {
    console.warn(t(`[prompt-audit] Skipping missing file: ${relPath}`, `[prompt-audit] 跳过不存在的文件: ${relPath}`));
    continue;
  }

  const content = readFileSync(absPath, "utf-8");
  const lines = content.split("\n");
  const estimatedTokens = estimateTokens(content);

  console.log(
    t(
      `[prompt-audit] Checking ${relPath} (${lines.length} lines, ~${estimatedTokens} tokens)`,
      `[prompt-audit] 检查 ${relPath} (${lines.length} 行, ~${estimatedTokens} tokens)`
    )
  );

  if (lines.length > LIMITS.maxLines) {
    console.error(
      t(
        `  ✗ [BUDGET_LINES] Line count exceeds limit (${lines.length} > ${LIMITS.maxLines}); trim context.`,
        `  ✗ [BUDGET_LINES] 行数超出上限 (${lines.length} > ${LIMITS.maxLines})，请精简上下文。`
      )
    );
    hasError = true;
  }

  if (estimatedTokens > LIMITS.maxEstimatedTokens) {
    console.error(
      t(
        `  ✗ [BUDGET_TOKENS] Estimated tokens exceed limit (~${estimatedTokens} > ${LIMITS.maxEstimatedTokens}).`,
        `  ✗ [BUDGET_TOKENS] 估算 Token 超出上限 (~${estimatedTokens} > ${LIMITS.maxEstimatedTokens})。`
      )
    );
    hasError = true;
  }

  lines.forEach((line, idx) => {
    for (const rule of ANTI_PATTERNS) {
      if (rule.regex.test(line)) {
        console.error(`  ✗ [${rule.id}] ${relPath}:${idx + 1} -> ${rule.message}`);
        console.error(t(`    Line: ${line.trim().slice(0, 100)}`, `    内容: ${line.trim().slice(0, 100)}`));
        hasError = true;
      }
    }
  });
}

if (hasError) {
  console.error(
    t(
      "\n[prompt-audit] Audit failed. Remove redundant instructions or move hard rules into policies/ and CI.",
      "\n[prompt-audit] 检查未通过。请清理冗余指令或将硬规则迁出至 policies/ 与 CI。"
    )
  );
  process.exit(1);
}

console.log(t("[prompt-audit] All checks passed.", "[prompt-audit] 全部通过。"));
