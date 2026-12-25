#!/usr/bin/env node
/**
 * RedDragon 中英文指令文档静态审计器（零外部依赖）
 * 用于 pre-commit 与可信 CI 拦截 AGENTS.md / REVIEW.md 膨胀及反模式。
 */
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

const targetArgs = process.argv.slice(2);
const targetFiles = targetArgs.length > 0 ? targetArgs : ["AGENTS.md", "REVIEW.md"];

// 上下文预算阈值：避免过长指令挤占推理注意力
const LIMITS = {
  maxLines: 150,
  maxEstimatedTokens: 2000,
};

// 中英文反模式规则：硬规则应迁出到 Linter / CI / 沙箱，文档仅保留朴素陈述
const ANTI_PATTERNS = [
  {
    id: "NO_SHOUTING_EN",
    regex: /\b(IMPORTANT|NEVER DO THIS|ALWAYS MUST|STRICTLY FORBIDDEN|CRITICAL RULE)\b/,
    message: "避免英文全大写强压词；硬规则应下沉为 Linter/CI/沙箱，软规则用正常陈述句说明原因。",
  },
  {
    id: "NO_SHOUTING_ZH",
    regex: /(严禁随意|绝对禁止|必须严格|务必记住|千万不要)/,
    message: "避免中文过度强压词；真正不可违背的约束应交给确定性门禁强制执行。",
  },
  {
    id: "NO_DIR_TREE",
    regex: /[├└]──/,
    message: "禁止手写目录树结构；Agent 可直接读取代码库，手写目录树极易过时。",
  },
  {
    id: "NO_OBSOLETE_PROMPTING",
    regex: /(\b(think hard|be very thorough|take a deep breath|step by step)\b|仔细思考|一步步思考|深呼吸)/i,
    message: "移除旧模型时代的思维链催促词，推理深度应通过模型参数控制。",
  },
  {
    id: "NO_LINTER_DUPLICATION",
    regex: /(\b(use 2 spaces|semicolons at the end|sort imports alphabetically)\b|使用2个空格缩进|行尾加分号)/i,
    message: "代码格式规范应交给 Formatter/Linter 强制执行，不应占用指令上下文。",
  },
];

/**
 * 保守估算中英文混合文本的 Token 数：
 * 中文/全角字符按约 1 字符 ≈ 0.9 token，其余字符按 4 字符 ≈ 1 token 估算，
 * 避免简单 length/3 严重低估中文指令成本。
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
    console.warn(`[prompt-audit] 跳过不存在的文件: ${relPath}`);
    continue;
  }

  const content = readFileSync(absPath, "utf-8");
  const lines = content.split("\n");
  const estimatedTokens = estimateTokens(content);

  console.log(`[prompt-audit] 检查 ${relPath} (${lines.length} 行, ~${estimatedTokens} tokens)`);

  if (lines.length > LIMITS.maxLines) {
    console.error(`  ✗ [BUDGET_LINES] 行数超出上限 (${lines.length} > ${LIMITS.maxLines})，请精简上下文。`);
    hasError = true;
  }

  if (estimatedTokens > LIMITS.maxEstimatedTokens) {
    console.error(
      `  ✗ [BUDGET_TOKENS] 估算 Token 超出上限 (~${estimatedTokens} > ${LIMITS.maxEstimatedTokens})。`
    );
    hasError = true;
  }

  lines.forEach((line, idx) => {
    for (const rule of ANTI_PATTERNS) {
      if (rule.regex.test(line)) {
        console.error(`  ✗ [${rule.id}] ${relPath}:${idx + 1} -> ${rule.message}`);
        console.error(`    内容: ${line.trim().slice(0, 100)}`);
        hasError = true;
      }
    }
  });
}

if (hasError) {
  console.error("\n[prompt-audit] 检查未通过。请清理冗余指令或将硬规则迁出至 policies/ 与 CI。");
  process.exit(1);
}

console.log("[prompt-audit] 全部通过。");
