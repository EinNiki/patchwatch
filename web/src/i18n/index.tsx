"use client";

import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import type { Key } from "./de";
import { DICT, setActiveLang } from "./dict";
import { format, type Lang, LANG_COOKIE } from "./lang";
export { tr, num, activeLang } from "./dict";
export { LANGS, LANG_COOKIE, fromAcceptLanguage, parseLang, format } from "./lang";
export type { Lang } from "./lang";

const Ctx = createContext<{ lang: Lang; setLang: (l: Lang) => void }>({ lang: "de", setLang: () => {} });

export function I18nProvider({ initial, children }: { initial: Lang; children: ReactNode }) {
  const [lang, setState] = useState<Lang>(initial);
  // Beim Rendern gesetzt, damit auch lib/-Code (tr, num, Datumsformate) schon im selben Durchgang die richtige Sprache nutzt.
  setActiveLang(lang);
  const setLang = useCallback((l: Lang) => {
    setActiveLang(l);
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
