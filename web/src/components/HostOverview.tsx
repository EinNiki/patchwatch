"use client";

import Link from "next/link";
import { Icon } from "@/components/Icons";
import { RelTime } from "@/components/RelTime";
import { stateInfo, type HostGroup } from "@/lib/monitoring";

const CELL_TONE = { ok: "bg-ok-soft text-ok", warn: "bg-warn-soft text-warn", crit: "bg-crit-soft text-crit", unknown: "bg-unknown-soft text-unknown" } as const;

/** „2 Kritisch, 1 Warnung, 5 OK“ – nur Zustände mit Treffern. */
function summary(g: HostGroup): string {
  const c = g.counts;
  const parts = [
    [c.critical, "Kritisch"],
    [c.unknown, "Unbekannt"],
    [c.warning, "Warnung"],
    [c.ok, "OK"],
    [c.pending, "Ausstehend"],
  ] as const;
  return `${c.total} ${c.total === 1 ? "Check" : "Checks"}: ${parts.filter(([n]) => n > 0).map(([n, l]) => `${n} ${l}`).join(", ")}`;
}

/** Hostliste wie „Host Status Details“ in Thruk; `href` bestimmt, wohin ein Klick auf den Host führt (Checks oder Graphen). */
export function HostOverview({ groups, href, caption }: { groups: HostGroup[]; href: (key: string) => string; caption: string }) {
  return (
    <div className="max-lg:overflow-x-auto">
      <table className="tbl min-w-[44rem]">
        <caption>{caption}</caption>
        <thead>
          <tr>
            <th scope="col"><span className="th-pad">Host</span></th>
            <th scope="col"><span className="th-pad">Status</span></th>
            <th scope="col"><span className="th-pad">Letzter Lauf</span></th>
            <th scope="col"><span className="th-pad">Seit</span></th>
            <th scope="col"><span className="th-pad">Statusinformation</span></th>
          </tr>
        </thead>
        <tbody>
          {groups.map((g) => {
            const info = stateInfo(g.worst);
            return (
              <tr key={g.key}>
                <td className="whitespace-nowrap font-medium">
                  <Link href={href(g.key)}>{g.name}</Link>
                </td>
                <td className={`whitespace-nowrap ${CELL_TONE[info.tone]}`}>
                  <span className="inline-flex items-center gap-1 text-xs font-semibold">
                    <Icon name={info.icon} />
                    {info.label}
                  </span>
                </td>
                <td className="whitespace-nowrap"><RelTime iso={g.lastCheck} /></td>
                <td className="whitespace-nowrap"><RelTime iso={g.lastChange} /></td>
                <td>{summary(g)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
