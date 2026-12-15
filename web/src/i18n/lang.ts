/** Reine Hilfen ohne React: auch im Server-Layout nutzbar. */
export type Lang = "de" | "en";
export const LANGS: readonly Lang[] = ["de", "en"];
export const LANG_COOKIE = "pw-lang";

export function parseLang(v: string | null | undefined): Lang | null {
  return v === "de" || v === "en" ? v : null;
}

/** Erste passende Sprache aus Accept-Language ("en-US,en;q=0.9" -> en); sonst Deutsch. */
export function fromAcceptLanguage(h: string | null | undefined): Lang {
  for (const part of (h ?? "").split(",")) {
    const tag = part.split(";")[0]?.trim().toLowerCase().slice(0, 2);
    const l = parseLang(tag);
    if (l) return l;
  }
  return "de";
}

/** `{name}`-Platzhalter ersetzen; unbekannte bleiben stehen. */
export function format(text: string, vars?: Record<string, string | number>): string {
  return vars ? text.replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m)) : text;
}

