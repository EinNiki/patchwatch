"use client";

import { Link } from "@/components/Link";
import { Icon } from "@/components/Icons";
import { RelTime } from "@/components/RelTime";
import { useT } from "@/i18n";
import { stateInfo, type HostGroup } from "@/lib/monitoring";

const CELL_TONE = { ok: "bg-ok-soft text-ok", warn: "bg-warn-soft text-warn", crit: "bg-crit-soft text-crit", unknown: "bg-unknown-soft text-unknown" } as const;

/** „2 Kritisch, 1 Warnung, 5 OK“ – nur Zustände mit Treffern. */
function summary(g: HostGroup, t: ReturnType<typeof useT>): string {
  const c = g.counts;
  const parts = [
    [c.critical, t("hosts.overview.critical")],
    [c.unknown, t("hosts.overview.unknown")],
    [c.warning, t("hosts.overview.warning")],
    [c.ok, "OK"],
    [c.pending, t("hosts.overview.pending")],
  ] as const;
  return `${t(c.total === 1 ? "hosts.overview.checkOne" : "hosts.overview.checks", { n: c.total })}: ${parts.filter(([n]) => n > 0).map(([n, l]) => `${n} ${l}`).join(", ")}`;
}

/** Hostliste wie „Host Status Details“ in Thruk; `href` bestimmt, wohin ein Klick auf den Host führt (Checks oder Graphen). */
export function HostOverview({ groups, href, caption }: { groups: HostGroup[]; href: (key: string) => string; caption: string }) {
  const t = useT();
  return (
    // Tabelle ab 40 rem Behälterbreite (unter 44 rem ohne „Letzter Lauf“), darunter und auf dem Handy Karten (.stack).
    <div className="@container/tbl overflow-x-auto">
      <table className="tbl stack min-w-[34rem] stacked:min-w-0!">
        <caption>{caption}</caption>
        <thead>
          <tr>
            <th scope="col"><span className="th-pad">{t("hosts.overview.host")}</span></th>
            <th scope="col"><span className="th-pad">{t("hosts.overview.status")}</span></th>
            <th scope="col" className="@max-[44rem]/tbl:hidden"><span className="th-pad">{t("hosts.overview.lastRun")}</span></th>
            <th scope="col"><span className="th-pad">{t("hosts.overview.since")}</span></th>
            <th scope="col"><span className="th-pad">{t("hosts.overview.info")}</span></th>
          </tr>
        </thead>
        <tbody>
          {groups.map((g) => {
            const info = stateInfo(g.worst);
            return (
              <tr key={g.key}>
                <td className="cell-primary whitespace-nowrap font-medium">
                  <Link href={href(g.key)}>{g.name}</Link>
                </td>
                <td className={`cell-status whitespace-nowrap stacked:rounded-sm stacked:px-2! stacked:py-1! ${CELL_TONE[info.tone]}`}>
                  <span className="flex items-center gap-1 text-xs font-semibold">
                    <Icon name={info.icon} />
                    {info.label}
                  </span>
                </td>
                <td data-label={t("hosts.overview.lastRun")} className="whitespace-nowrap @max-[44rem]/tbl:hidden!"><RelTime iso={g.lastCheck} /></td>
                <td data-label={t("hosts.overview.since")} className="whitespace-nowrap"><RelTime iso={g.lastChange} /></td>
                <td data-label={t("hosts.overview.info")} className="whitespace-normal stacked:flex-[1_0_100%]">{summary(g, t)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
