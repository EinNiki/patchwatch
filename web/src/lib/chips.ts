// Reine Logik der CVE-Chips (ohne JSX, damit sie mit `npm test` geprüft werden kann).
import { tr } from "@/i18n/dict";
import type { IconName, Tone } from "./status.ts";
import { absTime } from "./format.ts";
import type { Distro } from "./types.ts";

const DISTRO_NAME: Record<string, string> = { debian: "Debian", ubuntu: "Ubuntu", osv: "OSV" };
export const distroName = (source: string): string => DISTRO_NAME[source] ?? source;

export const STATUS: Record<string, { word: string; tone: Tone; icon: IconName; muted?: boolean }> = {
  fixed: { get word() { return tr("chip.fixed"); }, tone: "ok", icon: "ok" },
  not_affected: { get word() { return tr("chip.not_affected"); }, tone: "ok", icon: "ok", muted: true },
  fix_pending: { get word() { return tr("chip.fix_pending"); }, tone: "crit", icon: "crit" },
  vulnerable: { get word() { return tr("chip.vulnerable"); }, tone: "crit", icon: "crit" },
  unknown: { get word() { return tr("chip.unknown"); }, tone: "unknown", icon: "unknown" },
};

/** Suite-Angaben eines Debian-Chips: Archiv und Security getrennt, wenn sie sich unterscheiden. */
export interface SuitePart {
  /** `Security`, `Archiv` oder leer (beide gleich). */
  label: string;
  status: string;
  version: string | null;
}

/** Debian-Releases ohne Security-Suite (Testing/Unstable). */
const NO_SECURITY = new Set(["sid", "forky", "unstable", "testing", "experimental"]);

/**
 * Teile des Debian-Chips: je Suite Status und Version. Sind beide Suiten gleich, steht eine Angabe; fehlt die
 * Security-Suite in den Daten, steht „Security: unbekannt“ (nie stillschweigend die Archivangabe). `null` für andere Quellen.
 */
export function suiteParts(d: Distro): SuitePart[] | null {
  if (d.source !== "debian" || NO_SECURITY.has(d.release)) return null;
  const arc = d.suites?.[d.release];
  const sec = d.suites?.[`${d.release}-security`];
  const ver = (x: { version: string; status: string }) => (x.status === "fixed" ? (d.fix_version ?? x.version) : x.status === "not_affected" ? null : x.version);
  if (!sec) {
    const parts: SuitePart[] = [{ label: "Security", status: "unbekannt", version: null }];
    if (arc) parts.push({ label: tr("chip.archive"), status: arc.status, version: ver(arc) });
    return parts;
  }
  if (!arc || arc.status === sec.status) return [{ label: "", status: sec.status, version: ver(sec) }];
  return [
    { label: "Security", status: sec.status, version: ver(sec) },
    { label: tr("chip.archive"), status: arc.status, version: ver(arc) },
  ];
}

/** Tooltip eines Chips (Klartext; die Kennzeichnung „läuft auf keinem Host“ ist der gestrichelte Rand). */
export function chipTitle(d: Distro): string {
  const s = STATUS[d.status] ?? STATUS.unknown!;
  const parts = suiteParts(d);
  const detail = parts
    ? parts.map((p) => `${p.label ? p.label + " " : ""}${SUITE_WORD[p.status] ?? p.status}${p.version ? ` ${p.version}` : ""}`).join(", ")
    : `${s.word}${d.fix_version ? tr("chip.fixFrom", { v: d.fix_version }) : ""}`;
  const outside = !d.mine;
  return `${distroName(d.source)} ${d.release}: ${detail} (${tr("chip.package", { pkg: d.package })}${d.packages > 1 ? tr("chip.andMore", { n: d.packages - 1 }) : ""}${tr("chip.asOf", { date: absTime(d.updated_at) })})${
    outside ? tr("chip.notMine") : ""
  }`;
}

export const SUITE_WORD: Record<string, string> = {
  get fixed() { return tr("chip.fixed"); },
  get vulnerable() { return tr("chip.vulnerable"); },
  get not_affected() { return tr("chip.not_affected"); },
  get unknown() { return tr("chip.unknown"); },
  // Interne Markierung „Security-Suite fehlt in den Daten“ (nie ein Server-Status).
  get unbekannt() { return tr("chip.unknown"); },
};
