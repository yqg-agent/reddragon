/**
 * 敏感信息脱敏工具：
 * 所有归档日志、回灌给 Agent 的 feedback.log 以及飞书卡片正文发送前必须经由此过滤器。
 */
const REDACT_RULES: Array<{ pattern: RegExp; replacement: string }> = [
  // OpenAI / Anthropic / 通用 sk-* 密钥
  { pattern: /\bsk-[A-Za-z0-9_-]{12,}\b/g, replacement: "[REDACTED_API_KEY]" },
  // GitHub Token（ghp_/gho_/ghs_/github_pat_）
  { pattern: /\b(gh[pous]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/g, replacement: "[REDACTED_GH_TOKEN]" },
  // Bearer 令牌
  { pattern: /(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, replacement: "$1[REDACTED_TOKEN]" },
  // 飞书 Webhook / 敏感参数
  {
    pattern: /https:\/\/open\.feishu\.cn\/open-apis\/bot\/v2\/hook\/[A-Za-z0-9-]+/g,
    replacement: "[REDACTED_FEISHU_WEBHOOK]",
  },
  // PEM 私钥块
  {
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    replacement: "[REDACTED_PRIVATE_KEY]",
  },
  // 常见键值环境变量形式（如 API_KEY=... / SECRET=...）
  {
    pattern: /((?:API_KEY|SECRET|ENCRYPT_KEY|ACCESS_TOKEN|PASSWORD)\s*[:=]\s*["']?)[^\s"']{6,}/gi,
    replacement: "$1[REDACTED]",
  },
];

/** 对文本中的敏感凭证进行脱敏遮蔽 */
export function redactSecrets(input: string): string {
  let output = input;
  for (const rule of REDACT_RULES) {
    output = output.replace(rule.pattern, rule.replacement);
  }
  return output;
}

/** 截取尾部指定字符数并脱敏，用于构造安全的失败日志摘要 */
export function buildSafeLogExcerpt(raw: string, maxChars = 2000): string {
  const sliced = raw.length > maxChars ? `...(已截断前面 ${raw.length - maxChars} 字符)\n${raw.slice(-maxChars)}` : raw;
  return redactSecrets(sliced);
}
