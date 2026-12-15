// Reine Logik des Monitorings (ohne JSX, damit sie mit `npm test` geprüft werden kann): Typen der API, Zustände,
// Einheiten, Achsenteilung und Beispielbefehle. Maßgeblich ist der Server.
import type { StatusInfo } from "./status";
import { activeLang, num, tr } from "@/i18n/dict";

/** Zustand im Nagios-Format: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN; `null` = noch kein Ergebnis. */
export type ServiceState = 0 | 1 | 2 | 3 | null;
export type ServiceKind = "agent" | "passive" | "external";
export type Category = "system" | "reachability" | "other";

export interface Service {
  id: number;
  kind: ServiceKind;
  name: string;
  category: Category;
  host_id: number | null;
  host: string | null;
  state: ServiceState;
  state_name: string;
  state_type: "soft" | "hard";
  hard_state: ServiceState;
  attempt: number;
  max_attempts: number;
  max_attempts_custom: number | null;
  output: string | null;
  long_output?: string | null;
  last_check_at: string | null;
  last_result_at: string | null;
  last_change_at: string | null;
  last_ok_at: string | null;
  duration_ms: number | null;
  flapping: boolean;
  flap_percent: number;
  ack: { at: string; by: string | null; comment: string | null } | null;
  in_maintenance: boolean;
  notify: boolean;
  interval_secs: number;
  freshness_secs: number;
  freshness_custom: number | null;
  stale_state: 2 | 3;
  retired: boolean;
  external: { type: "ping" | "tcp" | "http"; target: string; port: number | null; timeout_secs: number } | null;
  created_at: string;
}

export interface ServiceCounts {
  total: number;
  ok: number;
  warning: number;
  critical: number;
  unknown: number;
  pending: number;
  acknowledged: number;
}

export interface ServiceList {
  items: Service[];
  counts: ServiceCounts;
}

export interface Range {
  start: number | null;
  end: number | null;
  inside: boolean;
  raw: string;
}

export interface Metric {
  id: number;
  label: string;
  unit: Unit;
  warn: Range | null;
  crit: Range | null;
  min: number | null;
  max: number | null;
  last_value: number | null;
  last_at: string | null;
}

export interface Maintenance {
  id: number;
  host_id: number | null;
  service_id: number | null;
  host: string | null;
  service: string | null;
  starts_at: string;
  ends_at: string;
  comment: string;
  created_by: string;
  active: boolean;
  past: boolean;
}

export interface ServiceDetail extends Service {
  metrics: Metric[];
  maintenance: Maintenance[];
}

export interface ResultRow {
  id: number;
  at: string;
  state: 0 | 1 | 2 | 3;
  state_name: string;
  state_type: "soft" | "hard";
  output: string;
  duration_ms: number | null;
  source: "agent" | "passive" | "external" | "freshness";
}

/** Punkt einer Reihe: Zeit (ms), Mittel, Minimum, Maximum. */
export type Point = [number, number, number, number];

export interface Series {
  metric_id: number;
  unit: Unit;
  range: RangeId;
  resolution: "raw" | "hour" | "day";
  bucket_secs: number;
  points: Point[];
}

export interface MonitoringSettings {
  max_attempts: number;
  renotify_minutes: number;
  raw_hours: number;
  hourly_days: number;
  daily_days: number;
  results_days: number;
}

export type Unit = "" | "s" | "%" | "B" | "c";

/** Zustände wie DESIGN.md: Icon + Text + Farbe; „unbekannt“ und „ausstehend“ sind nie grün. */
export function stateInfo(state: ServiceState): StatusInfo {
  switch (state) {
    case 0:
      return { label: tr("monitoring.state.ok"), tone: "ok", icon: "ok", rank: 3 };
    case 1:
      return { label: tr("monitoring.state.warn"), tone: "warn", icon: "warn", rank: 2 };
    case 2:
      return { label: tr("monitoring.state.crit"), tone: "crit", icon: "crit", rank: 0 };
    case 3:
      return { label: tr("monitoring.state.unknown"), tone: "unknown", icon: "unknown", rank: 1 };
    default:
      return { label: tr("monitoring.state.pending"), tone: "unknown", icon: "pending", rank: 4 };
  }
}

export const isProblem = (s: ServiceState): boolean => s !== null && s > 0;

export const kindLabel = (k: ServiceKind): string => tr(`monitoring.kind.${k}`);
export const categoryLabel = (c: Category): string => tr(`monitoring.cat.${c}`);

export const CATEGORIES: Category[] = ["system", "reachability", "other"];

export type ProblemFilter = "problems" | "all";
/** Filterknöpfe; eine Funktion, damit die Beschriftung der aktuellen Sprache folgt. */
export const problemFilters = (): readonly { id: ProblemFilter; label: string }[] => [
  { id: "problems", label: tr("monitoring.pf.problems") },
  { id: "all", label: tr("monitoring.pf.all") },
];

const RANGE_IDS = ["1h", "6h", "24h", "7d", "30d", "90d", "365d"] as const;
export type RangeId = (typeof RANGE_IDS)[number];
export const ranges = (): readonly { id: RangeId; label: string }[] => RANGE_IDS.map((id) => ({ id, label: tr(`monitoring.range.${id}`) }));

export const parseRange = (s: string | null): RangeId => (RANGE_IDS.some((r) => r === s) ? (s as RangeId) : "24h");

const de = (v: number, digits: number) => num(v, { maximumFractionDigits: digits, minimumFractionDigits: 0 });

/** Wert in der kanonischen Einheit lesbar machen: Bytes binär (KiB, MiB …), Zeiten in µs/ms/s/min/h. */
export function formatValue(v: number | null | undefined, unit: Unit | string): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return "–";
  const a = Math.abs(v);
  switch (unit) {
    case "B": {
      const steps = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
      let i = 0;
      let x = a;
      while (x >= 1024 && i < steps.length - 1) {
        x /= 1024;
        i++;
      }
      return `${v < 0 ? "-" : ""}${de(x, x < 10 && i > 0 ? 1 : 0)} ${steps[i]}`;
    }
    case "s":
      if (a === 0) return "0 s";
      if (a < 1e-3) return `${de(v * 1e6, 0)} µs`;
      if (a < 1) return `${de(v * 1e3, a < 0.01 ? 1 : 0)} ms`;
      if (a < 120) return `${de(v, a < 10 ? 1 : 0)} s`;
      if (a < 7200) return `${de(v / 60, 0)} min`;
      if (a < 172_800) return `${de(v / 3600, 1)} h`;
      return `${de(v / 86_400, 1)} ${tr("monitoring.unit.days")}`;
    case "%":
      return `${de(v, a < 10 ? 1 : 0)} %`;
    default:
      return de(v, a < 10 ? 2 : a < 1000 ? 1 : 0);
  }
}

/** Dauer in Sekunden kurz („2 min“, „26 h“, „3 Tage“). */
export function formatDuration(secs: number | null | undefined): string {
  if (secs === null || secs === undefined || !Number.isFinite(secs)) return "–";
  return formatValue(secs, "s");
}

/** Gut lesbare Achsenteilung (1, 2, 2,5, 5 × 10^n) zwischen `min` und `max`, etwa `count` Striche. */
export function niceTicks(min: number, max: number, count = 4): number[] {
  if (!Number.isFinite(min) || !Number.isFinite(max)) return [];
  if (min === max) {
    const pad = Math.abs(min) > 0 ? Math.abs(min) * 0.1 : 1;
    min -= pad;
    max += pad;
  }
  const span = max - min;
  const raw = span / Math.max(1, count);
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw) ?? 10 * mag;
  const first = Math.floor(min / step) * step;
  const out: number[] = [];
  for (let t = first; t <= max + step * 1e-9; t += step) out.push(Number(t.toFixed(10)));
  if (out[out.length - 1] < max) out.push(Number((out[out.length - 1] + step).toFixed(10)));
  return out;
}

/** Für Bytes: Teilung in Zweierpotenzen der passenden Einheit, damit die Achse „0, 256 MiB, 512 MiB …“ zeigt. */
export function axisTicks(min: number, max: number, unit: Unit | string, count = 4): number[] {
  if (unit !== "B" || max <= 0) return niceTicks(min, max, count);
  let scale = 1;
  while (max / scale >= 1024) scale *= 1024;
  return niceTicks(min / scale, max / scale, count).map((t) => t * scale);
}

/** Schwellen, die so weit über den Messwerten liegen, stauchen die Kurve; sie stehen dann nur in der Beschriftung. */
const THRESHOLD_REACH = 3;

/**
 * Wertebereich der y-Achse: Messwerte, nahe Schwellen (bis zum Dreifachen des größten Werts) und bei Prozent immer 0 bis 100
 * (wenn Werte darin liegen).
 */
export function valueDomain(points: Point[], unit: Unit | string, lines: number[]): [number, number] {
  let lo = Infinity;
  let hi = -Infinity;
  for (const p of points) {
    lo = Math.min(lo, p[2]);
    hi = Math.max(hi, p[3]);
  }
  const reach = Number.isFinite(hi) && hi > 0 ? hi * THRESHOLD_REACH : Infinity;
  for (const l of lines.filter((x) => x <= reach)) {
    lo = Math.min(lo, l);
    hi = Math.max(hi, l);
  }
  if (!Number.isFinite(lo)) return [0, 1];
  if (unit === "%" && lo >= 0 && hi <= 100) return [0, 100];
  // Größen und Zeiten beginnen bei 0, damit Unterschiede nicht übertrieben wirken.
  if (lo >= 0 && (unit === "B" || unit === "s" || unit === "%" || unit === "c")) lo = 0;
  return [lo, hi];
}

/** Schwellen als Linien im Graphen: obere bzw. untere Grenze eines Bereichs, wenn endlich. */
export function thresholdLines(r: Range | null): number[] {
  if (!r) return [];
  const out: number[] = [];
  if (r.end !== null) out.push(r.end);
  if (r.start !== null && r.start !== 0) out.push(r.start);
  return out;
}

/** Text eines Wartungsfensters („bis 18:00“, „ab Mo. 08:00“). */
export function maintenanceScope(m: Maintenance): string {
  if (m.service) return tr("monitoring.scope.check", { name: m.service });
  if (m.host) return tr("monitoring.scope.host", { name: m.host });
  return tr("monitoring.scope.all");
}

/** Beispielaufruf für einen passiven Check (Token als Umgebungsvariable, nie im Befehl selbst). */
export function passiveCurl(origin: string, exitCode = 0, output = "OK - Skript fertig"): string {
  const body = JSON.stringify({ exit_code: exitCode, output }).replace(/'/g, "'\\''");
  return `curl -fsS -X POST -H "Authorization: Bearer $PW_CHECK_TOKEN" -H 'content-type: application/json' \\\n  -d '${body}' ${origin}/api/v1/passive`;
}

/** Wann gilt ein Ergebnis als ausgeblieben (für die Anzeige)? */
export function freshnessText(s: Pick<Service, "kind" | "freshness_secs" | "stale_state">): string {
  if (s.kind === "external") return tr("monitoring.fresh.external");
  return tr(s.stale_state === 2 ? "monitoring.fresh.critical" : "monitoring.fresh.unknown", { d: formatDuration(s.freshness_secs) });
}

/** Zählung über eine Liste von Checks (für Teilmengen, etwa die Checks eines Hosts). */
export function countServices(items: Service[]): ServiceCounts {
  const c: ServiceCounts = { total: items.length, ok: 0, warning: 0, critical: 0, unknown: 0, pending: 0, acknowledged: 0 };
  for (const s of items) {
    if (s.state === 0) c.ok++;
    else if (s.state === 1) c.warning++;
    else if (s.state === 2) c.critical++;
    else if (s.state === 3) c.unknown++;
    else c.pending++;
    if (s.ack) c.acknowledged++;
  }
  return c;
}

/** Ein Host der Übersicht; Checks ohne Host (passiv, extern) bilden die Gruppe „none“. Der Hoststatus ist der schlechteste Check. */
export interface HostGroup {
  key: string;
  name: string;
  items: Service[];
  worst: ServiceState;
  counts: ServiceCounts;
  lastCheck: string | null;
  lastChange: string | null;
}

export function groupByHost(items: Service[]): HostGroup[] {
  const map = new Map<string, Service[]>();
  for (const s of items) {
    const k = s.host_id === null ? "none" : String(s.host_id);
    map.set(k, [...(map.get(k) ?? []), s]);
  }
  const latest = (xs: (string | null)[]) => xs.reduce<string | null>((a, b) => (b && (!a || b > a) ? b : a), null);
  return [...map.entries()]
    .map(([key, list]) => ({
      key,
      name: key === "none" ? tr("monitoring.group.noHost") : (list[0].host ?? key),
      items: list,
      worst: list.reduce<ServiceState>((w, s) => (stateInfo(s.state).rank < stateInfo(w).rank ? s.state : w), list[0].state),
      counts: countServices(list),
      lastCheck: latest(list.map((s) => s.last_check_at)),
      lastChange: latest(list.map((s) => s.last_change_at)),
    }))
    .sort((a, b) => a.name.localeCompare(b.name, activeLang()));
}

/** Gruppe zu einem `host`-Parameter: Zahl = Host-ID, „none“ = ohne Host, „all“ = alle Checks (mit `null` bei fehlendem Parameter). */
export function pickHost(items: Service[], key: string | null): { title: string; items: Service[] } | null {
  if (key === null) return null;
  if (key === "all") return { title: tr("monitoring.pick.allHosts"), items };
  const g = groupByHost(items).find((x) => x.key === key);
  return { title: g ? g.name : tr("monitoring.pick.unknown"), items: g ? g.items : [] };
}
