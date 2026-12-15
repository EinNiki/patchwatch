/** Wörterbücher und Übersetzen ohne React (auch für lib/-Module). */
import { de, type Key } from "./de";
import { en } from "./en";
import { format, type Lang } from "./lang";

export const DICT: Record<Lang, Record<Key, string>> = { de, en };

/**
 * Sprache für Code außerhalb von Komponenten (lib/, Formatierer). Der Provider setzt sie beim Rendern und beim Umschalten;
 * Texte aus Modulkonstanten werden nur einmal ausgewertet, deshalb dort Funktionen statt Konstanten verwenden.
 */
let active: Lang = "de";
export const setActiveLang = (l: Lang) => {
  active = l;
};
export const activeLang = (): Lang => active;

/** Text in der aktuellen Sprache. In Komponenten besser `useT()`, damit ein Umschalten neu zeichnet. */
export function tr(key: Key, vars?: Record<string, string | number>): string {
  return format(DICT[active][key], vars);
}

/** Zahl in der Schreibweise der aktuellen Sprache (1.234 / 1,234). */
export const num = (n: number, opts?: Intl.NumberFormatOptions): string => n.toLocaleString(active === "en" ? "en-GB" : "de-DE", opts);
