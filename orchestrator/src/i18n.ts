/**
 * Lightweight zero-dependency runtime localization helper.
 * Default language is English ("en"); set REDDRAGON_LANG=zh-CN for Simplified Chinese output.
 */
export type RedDragonLang = "en" | "zh-CN";

export function normalizeLang(raw?: string | null): RedDragonLang {
  if (!raw) return "en";
  const normalized = raw.trim().toLowerCase().replace(/_/g, "-");
  if (normalized === "zh" || normalized.startsWith("zh-")) {
    return "zh-CN";
  }
  return "en";
}

export function resolveLang(explicit?: string | null): RedDragonLang {
  return normalizeLang(explicit ?? process.env.REDDRAGON_LANG);
}

export function isZh(lang?: string | null): boolean {
  return resolveLang(lang) === "zh-CN";
}

/**
 * Selects the localized string matching the active language.
 * Keeping both variants colocated preserves TypeScript type checking for interpolated values.
 */
export function msg(en: string, zh: string, lang?: string | null): string {
  return isZh(lang) ? zh : en;
}

/**
 * Returns the optional LLM output-language instruction appended to review prompts.
 */
export function reviewOutputLanguageInstruction(lang?: string | null): string {
  if (isZh(lang)) {
    return "Write all human-readable fields (`title`, `evidence`, `suggestion`) in Simplified Chinese while keeping `severity` values (`Important` / `Nit` / `Pre-existing`) and code identifiers in English.";
  }
  return "Write all human-readable fields (`title`, `evidence`, `suggestion`) in English.";
}
