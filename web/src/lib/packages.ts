// Reine Logik der Paketansicht (ohne React, damit sie mit `npm test` geprüft werden kann).
import { num, tr } from "@/i18n/dict";
import type { Key } from "@/i18n/de";
import type { PackageRow, PackagesResponse } from "./types.ts";

export type PackageFilter = "updates" | "security" | "all";
const FILTERS: readonly string[] = ["updates", "security", "all"];

/** Erlaubte Werte von `?filter=`; alles andere ergibt den Standard „nur mit Update“. */
export function parsePackageFilter(v: string | null): PackageFilter {
  return v !== null && FILTERS.includes(v) ? (v as PackageFilter) : "updates";
}

/** Abfrageteil der API für den gewählten Filter. */
export function filterQuery(f: PackageFilter): string {
  return f === "updates" ? "&update=1" : f === "security" ? "&security=1" : "";
}

/** Ab diesem Alter der apt-Paketlisten warnt die Oberfläche (Updates sind dann womöglich veraltet). */
export const STALE_LISTS_DAYS = 7;

export type ListsAge = { text: string; stale: boolean };

/** Alter der Paketlisten in Worten; fehlt die Angabe, steht „unbekannt“ (nie geraten). */
export function listsAge(iso: string | null, now = Date.now()): ListsAge {
  if (!iso) return { text: tr("hosts.pkg.unknown"), stale: false };
  const days = Math.floor((now - new Date(iso).getTime()) / 86_400_000);
  if (days < 1) return { text: tr("hosts.pkg.today"), stale: false };
  return { text: tr(days === 1 ? "hosts.pkg.dayOne" : "hosts.pkg.days", { n: days }), stale: days >= STALE_LISTS_DAYS };
}

/** Wörterbuch-Schlüssel je Art; beim Rendern mit t()/tr() auflösen. */
export const KIND_LABEL: Record<NonNullable<PackageRow["kind"]>, Key> = {
  upgrade: "hosts.pkg.kind.upgrade",
  new: "hosts.pkg.kind.new",
  remove: "hosts.pkg.kind.remove",
};

/** Hinweis über der Tabelle, wenn die Liste unvollständig oder nicht da ist. */
export function listNotice(h: PackagesResponse["host"]): string | null {
  if (h.truncated) return tr("hosts.pkg.truncated", { n: num(h.installed) });
  if (!h.updates_listed) return tr("hosts.pkg.noList");
  return null;
}
