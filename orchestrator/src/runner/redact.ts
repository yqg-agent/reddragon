/**
 * Secret redaction helper.
 * All archived logs, feedback excerpts, and notification card bodies must pass through this filter.
 */
const REDACT_RULES: Array<{ pattern: RegExp; replacement: string }> = [
  // OpenAI / Anthropic / generic sk-* keys.
  { pattern: /\bsk-[A-Za-z0-9_-]{12,}\b/g, replacement: "[REDACTED_API_KEY]" },
  // GitHub tokens (ghp_/gho_/ghs_/github_pat_).
  { pattern: /\b(gh[pous]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/g, replacement: "[REDACTED_GH_TOKEN]" },
  // Bearer tokens.
  { pattern: /(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, replacement: "$1[REDACTED_TOKEN]" },
  // Feishu webhooks.
  {
    pattern: /https:\/\/open\.feishu\.cn\/open-apis\/bot\/v2\/hook\/[A-Za-z0-9-]+/g,
    replacement: "[REDACTED_FEISHU_WEBHOOK]",
  },
  // PEM private key blocks.
  {
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    replacement: "[REDACTED_PRIVATE_KEY]",
  },
  // Common key-value env vars (API_KEY=... / SECRET=...).
  {
    pattern: /((?:API_KEY|SECRET|ENCRYPT_KEY|ACCESS_TOKEN|PASSWORD)\s*[:=]\s*["']?)[^\s"']{6,}/gi,
    replacement: "$1[REDACTED]",
  },
];

/** Masks sensitive credentials in arbitrary text. */
export function redactSecrets(input: string): string {
  let output = input;
  for (const rule of REDACT_RULES) {
    output = output.replace(rule.pattern, rule.replacement);
  }
  return output;
}

/** Keeps the trailing maxChars of a log and redacts secrets. */
export function buildSafeLogExcerpt(raw: string, maxChars = 2000): string {
  const sliced =
    raw.length > maxChars
      ? `...(truncated ${raw.length - maxChars} leading chars)\n${raw.slice(-maxChars)}`
      : raw;
  return redactSecrets(sliced);
}
