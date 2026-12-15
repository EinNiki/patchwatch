"use client";

import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import { de, type Key } from "./de";
import { en } from "./en";

export type Lang = "de" | "en";
export const LANGS: readonly Lang[] = ["de", "en"];
export const LANG_COOKIE = "pw-lang";
const DICT: Record<Lang, Record<Key, string>> = { de, en };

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

const Ctx = createContext<{ lang: Lang; setLang: (l: Lang) => void }>({ lang: "de", setLang: () => {} });

export function I18nProvider({ initial, children }: { initial: Lang; children: ReactNode }) {
  const [lang, setState] = useState<Lang>(initial);
  const setLang = useCallback((l: Lang) => {
    setState(l);
    document.documentElement.lang = l;
    // Cookie statt localStorage: der Server liest ihn und rendert gleich in der richtigen Sprache (kein Aufblitzen).
    document.cookie = `${LANG_COOKIE}=${l}; path=/; max-age=31536000; samesite=lax`;
  }, []);
  const value = useMemo(() => ({ lang, setLang }), [lang, setLang]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useLang() {
  return useContext(Ctx);
}

export function useT() {
  const { lang } = useLang();
  return useCallback((key: Key, vars?: Record<string, string | number>) => format(DICT[lang][key], vars), [lang]);
}
