"use client";

import { Select } from "@/components/Controls";
import { useState } from "react";
import { LANGS, useLang, useT, type Lang } from "@/i18n";

type Theme = "system" | "light" | "dark";

function readTheme(): Theme {
  try {
    const t = localStorage.getItem("pw-theme");
    return t === "light" || t === "dark" ? t : "system";
  } catch {
    return "system";
  }
}

/** Hell/Dunkel: folgt dem System, manuell umschaltbar und gemerkt (Skript in layout.tsx setzt es vor dem Rendern). */
export function ThemeSelect() {
  const t = useT();
  const [theme, setTheme] = useState<Theme>(() => (typeof window === "undefined" ? "system" : readTheme()));
  return (
    <label className="flex items-center gap-1.5 whitespace-nowrap text-xs text-fg2">
      {t("common.theme")}
      <Select
        className="w-auto min-w-24 text-xs"
        value={theme}
        onChange={(e) => {
          const next = e.target.value as Theme;
          setTheme(next);
          const root = document.documentElement;
          if (next === "system") root.removeAttribute("data-theme");
          else root.setAttribute("data-theme", next);
          try {
            if (next === "system") localStorage.removeItem("pw-theme");
            else localStorage.setItem("pw-theme", next);
          } catch {
            /* Speicher gesperrt: Auswahl gilt nur für diese Sitzung */
          }
        }}
      >
        <option value="system">{t("theme.system")}</option>
        <option value="light">{t("theme.light")}</option>
        <option value="dark">{t("theme.dark")}</option>
      </Select>
    </label>
  );
}

const LANG_NAME: Record<Lang, string> = { de: "Deutsch", en: "English" };

/** Sprache der Oberfläche (je Browser gemerkt). Die Namen stehen in der jeweiligen Sprache selbst. */
export function LanguageSelect() {
  const t = useT();
  const { lang, setLang } = useLang();
  return (
    <label className="flex items-center gap-1.5 whitespace-nowrap text-xs text-fg2">
      {t("common.language")}
      <Select className="w-auto min-w-24 text-xs" value={lang} onChange={(e) => setLang(e.target.value as Lang)}>
        {LANGS.map((l) => (
          <option key={l} value={l} lang={l}>
            {LANG_NAME[l]}
          </option>
        ))}
      </Select>
    </label>
  );
}
