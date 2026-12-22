// Reine Logik der Hinweise zur Paketliste (ohne React, damit sie mit `npm test` geprüft werden kann).
import { num, tr } from "@/i18n/dict";
import type { PackagesResponse } from "./types.ts";

/** Ab diesem Alter der apt-Paketlisten warnt die Oberfläche (Updates sind dann womöglich veraltet). */
const STALE_LISTS_DAYS = 7;

/** Was an der Paketliste fehlt oder veraltet ist. Ohne diese Hinweise sähe ein solcher Host aus wie einer ohne Updates. */
export function listNotices(h: PackagesResponse["host"], now = Date.now(), windows = false): string[] {
  const out: string[] = [];
  if (h.truncated) out.push(tr("hosts.pkg.truncated", { n: num(h.installed) }));
  if (!h.updates_listed) return [...out, tr(windows ? "hosts.pkg.winNoList" : "hosts.pkg.noList")];
  if (!h.apt_lists_updated_at) return [...out, tr(windows ? "hosts.pkg.winNoList" : "hosts.pkg.ageUnknown")];
  const days = Math.floor((now - new Date(h.apt_lists_updated_at).getTime()) / 86_400_000);
  if (days >= STALE_LISTS_DAYS) out.push(tr(windows ? "hosts.pkg.winStale" : "hosts.pkg.stale", { n: days }));
  return out;
}
