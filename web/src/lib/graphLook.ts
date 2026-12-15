// Aussehen der Graphen (Stil und Farbe), nur lokal im Browser gemerkt. Keine externen Bibliotheken oder Schriften.
import type { Key } from "@/i18n/de";

/** `label` ist ein Wörterbuchschlüssel; aufgelöst wird beim Rendern mit t(). */
export const GRAPH_STYLES = [
  { id: "area", label: "monitoring.style.area" },
  { id: "line", label: "monitoring.style.line" },
  { id: "step", label: "monitoring.style.step" },
  { id: "bars", label: "monitoring.style.bars" },
] as const satisfies readonly { id: string; label: Key }[];
export type GraphStyle = (typeof GRAPH_STYLES)[number]["id"];

/** Die klassische Grafana-Palette; Rot bleibt dem Status „kritisch“ vorbehalten. */
export const GRAPH_COLORS = [
  { id: "green", label: "monitoring.color.green", hex: "#73BF69" },
  { id: "blue", label: "monitoring.color.blue", hex: "#5794F2" },
  { id: "yellow", label: "monitoring.color.yellow", hex: "#F2CC0C" },
  { id: "orange", label: "monitoring.color.orange", hex: "#FF9830" },
  { id: "purple", label: "monitoring.color.purple", hex: "#B877D9" },
] as const satisfies readonly { id: string; label: Key; hex: string }[];
export type GraphColor = (typeof GRAPH_COLORS)[number]["id"];

export interface GraphLook {
  style: GraphStyle;
  color: GraphColor;
}

export const DEFAULT_LOOK: GraphLook = { style: "area", color: "green" };
const KEY = "pw-graph-look";

export function loadLook(): GraphLook {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) ?? "null") as Partial<GraphLook> | null;
    return {
      style: GRAPH_STYLES.some((s) => s.id === v?.style) ? (v!.style as GraphStyle) : DEFAULT_LOOK.style,
      color: GRAPH_COLORS.some((c) => c.id === v?.color) ? (v!.color as GraphColor) : DEFAULT_LOOK.color,
    };
  } catch {
    return DEFAULT_LOOK;
  }
}

export function saveLook(l: GraphLook): void {
  try {
    localStorage.setItem(KEY, JSON.stringify(l));
  } catch {
    /* Speicher gesperrt: die Wahl gilt nur bis zum Neuladen. */
  }
}

export const colorHex = (c: string): string => (/^#[0-9a-f]{6}$/i.test(c) ? c : (GRAPH_COLORS.find((x) => x.id === c)?.hex ?? GRAPH_COLORS[0].hex));

/** Einstellungen einzelner Graphen (je Messwert), überschreiben die allgemeine Wahl; nur lokal im Browser gemerkt. */
export interface MetricLook {
  style?: GraphStyle;
  /** Name aus der Palette oder eigene Farbe als `#rrggbb`. */
  color?: string;
  /** Schwellen (Warnung/Kritisch) als Linien zeigen; Standard ja. */
  thresholds?: boolean;
}

const HEX = /^#[0-9a-f]{6}$/i;
const mkey = (id: number) => `pw-graph-look-metric:${id}`;

export function loadMetricLook(id: number): MetricLook {
  try {
    const v = JSON.parse(localStorage.getItem(mkey(id)) ?? "null") as MetricLook | null;
    if (!v || typeof v !== "object") return {};
    return {
      style: GRAPH_STYLES.some((s) => s.id === v.style) ? v.style : undefined,
      color: typeof v.color === "string" && (HEX.test(v.color) || GRAPH_COLORS.some((c) => c.id === v.color)) ? v.color : undefined,
      thresholds: typeof v.thresholds === "boolean" ? v.thresholds : undefined,
    };
  } catch {
    return {};
  }
}

/** Leere Einstellung entfernt den Eintrag (zurück zur allgemeinen Wahl). */
export function saveMetricLook(id: number, l: MetricLook): void {
  try {
    if (l.style === undefined && l.color === undefined && l.thresholds === undefined) localStorage.removeItem(mkey(id));
    else localStorage.setItem(mkey(id), JSON.stringify(l));
  } catch {
    /* Speicher gesperrt: gilt nur bis zum Neuladen. */
  }
}
