// Darstellung der Tabelle "CVE-Quellen": Fehlerzeile, Fehler-Chip und die neutralen Details (reine Logik, ohne React).

import { absTime } from "./format.ts";
import type { Feed, FeedBulk, FeedRunStats } from "./types.ts";
import type { StatusInfo } from "./status.ts";
import { activeLang, num, tr } from "@/i18n/dict";
import type { Key } from "@/i18n/de";
import { translateServer } from "@/i18n/serverMessages";

/** Dezimalzahl mit Komma (de) bzw. Punkt (en). */
const dec = (x: string): string => (activeLang() === "en" ? x : x.replace(".", ","));

/** Der Server hängt ", nächster Versuch in 12 Minuten" an Fehlertexte; der Zeitpunkt steht in der eigenen Spalte. */
export function stripNextAttempt(text: string): string {
  return text.replace(/,\s*nächster Versuch.*$/i, "").trim();
}

/** A text of the server without the next attempt, in the language of the UI. */
const serverText = (text: string): string => translateServer(stripNextAttempt(text));

/** Fehlerzeile im Klartext (z. B. "Ubuntu meldet 503"), nie der Antwort-Inhalt; `null`, wenn es keinen Fehler gibt. */
export function errorLine(f: Pick<Feed, "last_error" | "error_text" | "failed_runs" | "consecutive_failures">): string | null {
  if (!f.last_error) return null;
  const text = serverText(f.error_text ?? f.last_error);
  const n = f.failed_runs ?? f.consecutive_failures;
  return n > 1 ? tr("cves.feed.inRow", { text, n }) : text;
}

/** Chip für Quellen mit Fehler: ab drei Fehlläufen in Folge Fehler, davor Warnung (die Quelle versucht es weiter). */
export function errorChip(f: Pick<Feed, "last_error" | "failed_runs" | "consecutive_failures">): StatusInfo | null {
  if (!f.last_error) return null;
  const n = f.failed_runs ?? f.consecutive_failures;
  return n >= 3 ? { label: tr("cves.feed.chipFailed"), tone: "crit", icon: "crit", rank: 0 } : { label: tr("cves.feed.chipDisturbed"), tone: "warn", icon: "warn", rank: 1 };
}

export interface DetailLine {
  key: string;
  tone: "muted" | "warn";
  /** Release (wird als Code dargestellt), davor dem Text. */
  release?: string;
  text: string;
}

function size(bytes: number | null): string {
  if (bytes === null) return "";
  return bytes >= 1024 * 1024 ? `${(bytes / 1024 / 1024).toFixed(1)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

function join(parts: (string | false | null | undefined)[]): string {
  return parts.filter((p): p is string => typeof p === "string" && p !== "").join(" · ");
}

/** Importstand je Release und stündlicher Abruf als neutrale Zeilen. Der nächste Versuch steht nur in seiner Spalte. */
export function bulkLines(bulk: FeedBulk): DetailLine[] {
  const out: DetailLine[] = bulk.releases.map((r) => ({
    key: `rel-${r.release}`,
    tone: r.state === "ok" ? "muted" : "warn",
    release: r.release,
    text: join([
      serverText(r.result_text),
      r.verified_at && tr("cves.feed.verified", { t: absTime(r.verified_at) }),
      r.imported_at && tr("cves.feed.imported", { t: absTime(r.imported_at) }),
      r.bytes !== null && size(r.bytes),
      r.status !== null && tr("cves.feed.status", { s: r.status }),
      r.retry_after_secs ? tr("cves.feed.retryAfter", { s: r.retry_after_secs }) : "",
    ]),
  }));
  const h = bulk.hourly;
  out.push({
    key: "hourly",
    tone: h.failures > 0 ? "warn" : "muted",
    text: join([
      tr("cves.feed.hourly", { v: h.last_ok_at ? tr("cves.feed.lastOk", { t: absTime(h.last_ok_at) }) : tr("cves.feed.notYetOk") }),
      tr("cves.feed.pageSize", { v: h.page_size || tr("cves.feed.default"), max: h.max_page ? tr("cves.feed.max", { n: h.max_page }) : "" }),
      h.status !== null && tr("cves.feed.status", { s: h.status }),
      h.retry_after_secs ? tr("cves.feed.retryAfter", { s: h.retry_after_secs }) : "",
    ]),
  });
  if (h.error_text) out.push({ key: "hourly-err", tone: "warn", text: serverText(h.error_text) });
  if (h.hint) out.push({ key: "hint", tone: "warn", text: translateServer(h.hint) });
  if (!bulk.complete) out.push({ key: "incomplete", tone: "warn", text: tr("cves.feed.notComplete") });
  return out;
}

/** Dauer für Menschen: "0,4 s", "48 s", "2 Min. 5 s". */
export function duration(ms: number): string {
  const s = ms / 1000;
  if (s < 10) return `${dec(s.toFixed(1).replace(/\.0$/, ""))} s`;
  if (s < 120) return `${Math.round(s)} s`;
  // Erst auf ganze Sekunden runden, dann teilen: sonst wird aus 239,6 s „3 Min. 60 s“ statt „4 Min. 0 s“.
  const total = Math.round(s);
  const m = Math.floor(total / 60);
  return tr("cves.feed.minSec", { m, s: total - m * 60 });
}

/** "0 B", "12 KB", "4,7 MB", "1,2 GB"; ab 100 MB ohne Nachkommastelle. */
export function byteSize(bytes: number): string {
  if (bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  const m = bytes / 1024 / 1024;
  if (m >= 1024) return `${dec((m / 1024).toFixed(1))} GB`;
  return m >= 100 || Number.isInteger(m) ? `${Math.round(m)} MB` : `${dec(m.toFixed(1))} MB`;
}

const PHASE_SHORT: [keyof NonNullable<FeedRunStats["last"]>["phases"], Key][] = [
  ["connect", "cves.feed.ph.connect"],
  ["download", "cves.feed.ph.download"],
  ["parse", "cves.feed.ph.parse"],
  ["store", "cves.feed.ph.store"],
  ["evaluate", "cves.feed.ph.evaluate"],
];

/** "Letzter Lauf: 48 s (Herunterladen 41 s · Auswerten 5 s · Speichern 2 s · 10 Seiten · 14,2 MB)"; Median in der Zeile darunter. */
export function runStatLines(stats: FeedRunStats | undefined, pages: boolean): DetailLine[] {
  const last = stats?.last;
  if (!stats || !last) return [];
  const parts: string[] = [];
  for (const [k, label] of PHASE_SHORT) {
    const ms = last.phases[k];
    if (ms !== undefined && ms >= 1000) parts.push(`${tr(label)} ${duration(ms)}`);
  }
  if (last.requests) parts.push(tr(pages ? (last.requests === 1 ? "cves.feed.pageOne" : "cves.feed.pages") : last.requests === 1 ? "cves.feed.requestOne" : "cves.feed.requests", { n: last.requests }));
  if (last.page_size) parts.push(tr("cves.feed.pageSizeShort", { n: last.page_size }));
  if (last.retries) parts.push(tr(last.retries === 1 ? "cves.feed.retryOne" : "cves.feed.retries", { n: last.retries }));
  if (last.wait_ms && last.wait_ms >= 1000) parts.push(tr("cves.feed.wait", { t: duration(last.wait_ms) }));
  const bad = last.status === "failed";
  const out: DetailLine[] = [{ key: "last-run", tone: bad ? "warn" : "muted", text: tr(bad ? "cves.feed.lastRunFailed" : "cves.feed.lastRun", { t: duration(last.total_ms), parts: parts.length ? ` (${parts.join(" · ")})` : "" }) }];
  if (stats.median_ms !== null && stats.runs > 0) out.push({ key: "median", tone: "muted", text: tr(stats.runs === 1 ? "cves.feed.medianOne" : "cves.feed.median", { n: stats.runs, t: duration(stats.median_ms) }) });
  out.push(...transferLines(stats));
  return out;
}

/**
 * Übertragung und Datenbank je Lauf klar getrennt, dazu die Summe der letzten 24 Stunden. Nur Zahlen.
 */
export function transferLines(stats: FeedRunStats): DetailLine[] {
  const last = stats.last;
  if (!last) return [];
  const out: DetailLine[] = [];
  const unpacked = last.bytes_unpacked ?? 0;
  const wire = last.bytes_wire;
  if (wire === 0 && unpacked === 0 && (last.statuses["304"] ?? 0) > 0) {
    out.push({ key: "transfer", tone: "muted", text: tr("cves.feed.unchanged304") });
  } else if (wire != null) {
    out.push({ key: "transfer", tone: "muted", text: tr("cves.feed.transferred", { a: byteSize(wire), b: byteSize(unpacked) }) });
  } else if (unpacked > 0) {
    out.push({ key: "transfer", tone: "muted", text: tr("cves.feed.transferUnmeasured", { b: byteSize(unpacked) }) });
  }
  if (last.rows_written != null) {
    out.push({ key: "stored", tone: "muted", text: last.rows_written === 0 ? tr("cves.feed.storedNone") : tr(last.rows_written === 1 ? "cves.feed.storedOne" : "cves.feed.stored", { n: num(last.rows_written) }) });
  }
  const d = stats.day;
  if (d && d.runs > 0) {
    const bits = [tr(d.runs === 1 ? "cves.feed.dayRunOne" : "cves.feed.dayRuns", { n: d.runs })];
    if (d.not_modified > 0) bits.push(tr("cves.feed.dayUnchanged", { n: d.not_modified }));
    bits.push(tr("cves.feed.dayTransferred", { a: byteSize(d.bytes_wire), extra: d.unmeasured > 0 ? tr("cves.feed.dayUnmeasured", { n: d.unmeasured }) : "" }));
    bits.push(tr("cves.feed.dayUnpacked", { a: byteSize(d.bytes_unpacked) }));
    bits.push(tr("cves.feed.dayRows", { n: `${d.rows_written > 0 ? "+" : ""}${num(d.rows_written)}` }));
    out.push({ key: "day", tone: "muted", text: tr("cves.feed.day", { v: bits.join(" · ") }) });
  }
  return out;
}

/** Alle Detailzeilen einer Quelle; leer, wenn es nichts Neutrales zu zeigen gibt (dann bleibt die Zelle leer). */
export function detailLines(f: Pick<Feed, "backfill" | "bulk"> & { run_stats?: FeedRunStats; type?: Feed["type"] }): DetailLine[] {
  const out: DetailLine[] = runStatLines(f.run_stats, f.type === "ubuntu");
  if (f.backfill) out.push({ key: "backfill", tone: "warn", text: translateServer(f.backfill.progress) });
  if (f.bulk) out.push(...bulkLines(f.bulk));
  return out;
}

/** So viele Zeilen sind ohne Aufklappen sichtbar. */
export const VISIBLE_DETAIL_LINES = 2;
