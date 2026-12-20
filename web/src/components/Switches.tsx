"use client";

import { useDarkMode } from "@/lib/useDarkMode";
import { useLang, useT } from "@/i18n";
import { LANGS, type Lang } from "@/i18n/lang";
import { NavIcon } from "@/components/Icons";
import { Button } from "@/components/Controls";

/** Setzt das Farbschema ausdrücklich (wie der Schalter auf der Anmeldeseite und die Auswahl unter Einstellungen). */
export function setTheme(next: "light" | "dark") {
  document.documentElement.setAttribute("data-theme", next);
  try {
    localStorage.setItem("pw-theme", next);
  } catch {
    /* Speicher gesperrt: gilt nur für diese Sitzung */
  }
}

// Segment auf Basis von Button (gleiche Fokus-, Druck- und Touch-Regeln), aber flach und halbe Breite.
const SEG = "w-auto! min-w-0! flex-1 border-0! rounded-sm! px-2! text-[0.8125rem] font-medium!";
// Aktiv: Akzentfläche (hebt sich hell wie dunkel deutlich ab), sonst gedämpft.
const segState = (on: boolean) => (on ? "bg-accent-soft! text-accent!" : "text-fg2 hover:text-fg");

/**
 * Segmentschalter Hell | Dunkel (Seitenleiste). Markiert ist das gerade gültige Schema, auch wenn es vom System kommt;
 * ein Klick legt es ausdrücklich fest. `aria-pressed` statt Radiogruppe: jede Hälfte ist ein eigener Knopf.
 */
export function ThemeSegment() {
  const t = useT();
  const dark = useDarkMode();
  return (
    <div role="group" aria-label={t("shell.theme.group")} className="flex gap-0.5 rounded-md border border-line bg-sunk p-0.5">
      <Button variant="ghost" size="icon" aria-pressed={!dark} onClick={() => setTheme("light")} className={`${SEG} ${segState(!dark)}`}>
        <NavIcon name="sun" />
        {t("shell.theme.light")}
      </Button>
      <Button variant="ghost" size="icon" aria-pressed={dark} onClick={() => setTheme("dark")} className={`${SEG} ${segState(dark)}`}>
        <NavIcon name="moon" />
        {t("shell.theme.dark")}
      </Button>
    </div>
  );
}

const LANG_SHORT: Record<Lang, string> = { de: "DE", en: "EN" };
const LANG_FULL: Record<Lang, string> = { de: "Deutsch", en: "English" };

/** Sprachumschalter DE | EN (Anmeldeseite, oben rechts). Der volle Name steht als Tooltip und für Screenreader da. */
export function LangSegment({ className = "" }: { className?: string }) {
  const t = useT();
  const { lang, setLang } = useLang();
  return (
    <div role="group" aria-label={t("auth.login.langGroup")} className={`flex gap-0.5 rounded-full border border-line bg-surface p-0.5 shadow-sm ${className}`}>
      {LANGS.map((l) => (
        <Button
          key={l}
          variant="ghost"
          size="icon"
          lang={l}
          aria-pressed={lang === l}
          title={LANG_FULL[l]}
          onClick={() => setLang(l)}
          className={`h-9! w-auto! min-w-11! rounded-full! border-0! px-3! text-xs tracking-wide max-md:h-11! ${lang === l ? "bg-accent! text-surface! hover:brightness-110" : "text-fg2 hover:text-fg"}`}
        >
          <span aria-hidden="true">{LANG_SHORT[l]}</span>
          <span className="sr-only">{LANG_FULL[l]}</span>
        </Button>
      ))}
    </div>
  );
}
