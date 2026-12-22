"use client";

import { Link } from "@/components/Link";
import { Marker } from "@/components/DistroChip";
import { Icon, NavIcon } from "@/components/Icons";
import { grafanaBase, grafanaCheckUrl, useGrafana } from "@/lib/grafana";
import { RelTime } from "@/components/RelTime";
import { StatusBadge } from "@/components/StatusBadge";
import { Mono } from "@/components/Version";
import { stateInfo, type Service } from "@/lib/monitoring";
import { activeLang, useT } from "@/i18n";
import { translateServer } from "@/i18n/serverMessages";

/** Zustand eines Checks als Chip (Icon + Text + Farbe) plus Marker für Soft-Zustand, Bestätigung, Wartung und Flattern. */
export function ServiceState({ s }: { s: Service }) {
  const t = useT();
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <StatusBadge info={stateInfo(s.state)} />
      {s.state !== null && s.state > 0 && s.state_type === "soft" ? (
        <Marker>
          {t("monitoring.tbl.attempt", { a: s.attempt, m: s.max_attempts })}
        </Marker>
      ) : null}
      {s.ack ? <Marker>{t("monitoring.tbl.ack")}</Marker> : null}
      {s.in_maintenance ? <Marker>{t("monitoring.tbl.maint")}</Marker> : null}
      {s.flapping ? <Marker>{t("monitoring.tbl.flapping")}</Marker> : null}
      {s.retired ? <Marker>{t("monitoring.tbl.retired")}</Marker> : null}
    </span>
  );
}

/** Spalten, die in schmalen Behältern (unter 46 rem) entfallen. */
const NARROW_HIDE = "@max-[46rem]/tbl:hidden!";

const CELL_TONE = { ok: "bg-ok-soft text-ok", warn: "bg-warn-soft text-warn", crit: "bg-crit-soft text-crit", unknown: "bg-unknown-soft text-unknown" } as const;

/**
 * Tabelle der Checks im Stil von Thruk (Übersicht und Host-Reiter): nach Host gruppiert, dicht, der Zustand als
 * eingefärbte Zelle (immer mit Icon und Text). Der Name führt zur Detailseite mit Graphen und Verlauf; die Ausgabe ist die
 * erste Zeile des Plugins (vom Server bereinigt).
 */
export function ChecksTable({ items, caption, showHost = true }: { items: Service[]; caption: string; showHost?: boolean }) {
  const t = useT();
  const gBase = grafanaBase(useGrafana().data);
  const loc = activeLang();
  const rows = [...items].sort((a, b) => (a.host ?? "").localeCompare(b.host ?? "", loc) || a.name.localeCompare(b.name, loc));
  return (
    // Waagerecht scrollbar statt in Nachbarspalten zu laufen (Host-Seite: neben den Host-Details). Ist der Behälter schmaler
    // als 46 rem (Tablet, Host-Seite), entfallen „Letzter Lauf“ und „Versuch“; der Versuch steht dann unter dem Zustand.
    // Unter 40 rem und auf dem Handy: Karten (.stack) statt Tabelle.
    <div className="@container/tbl overflow-x-auto">
      <table className={`tbl stack stacked:min-w-0! ${showHost ? "min-w-[56rem]" : "min-w-[34rem]"}`}>
        <caption>{caption}</caption>
        <thead>
          <tr>
            {showHost ? <th scope="col"><span className="th-pad">{t("monitoring.tbl.colHost")}</span></th> : null}
            <th scope="col"><span className="th-pad">{t("monitoring.tbl.colCheck")}</span></th>
            <th scope="col"><span className="th-pad">{t("monitoring.tbl.colStatus")}</span></th>
            <th scope="col" className={NARROW_HIDE}><span className="th-pad">{t("monitoring.tbl.colLastRun")}</span></th>
            <th scope="col"><span className="th-pad">{t("monitoring.tbl.colSince")}</span></th>
            <th scope="col" className={NARROW_HIDE}><span className="th-pad">{t("monitoring.tbl.colAttempt")}</span></th>
            <th scope="col"><span className="th-pad">{t("monitoring.tbl.colInfo")}</span></th>
          </tr>
        </thead>
        <tbody>
          {rows.map((s, i) => {
            const info = stateInfo(s.state);
            const first = i === 0 || rows[i - 1].host !== s.host;
            return (
              <tr key={s.id}>
                {showHost ? <td data-label={t("monitoring.tbl.colHost")} className={`whitespace-nowrap align-top font-medium ${first ? "" : "stacked:hidden!"}`}>{first ? (s.host ?? <span className="text-fg3">{t("monitoring.tbl.noHost")}</span>) : null}</td> : null}
                <td className="cell-primary whitespace-nowrap">
                  <Link href={`/checks/${s.id}`} className="font-mono">
                    {s.name}
                  </Link>
                  <Link href={`/graphs?check=${s.id}`} aria-label={t("monitoring.tbl.graphsAria", { name: s.name })} title={t("monitoring.tbl.graphs")} className="ml-2 inline-grid size-5 place-items-center align-middle text-fg3 hover:text-fg">
                    <NavIcon name="graph" />
                  </Link>
                  {gBase ? (
                    <a href={grafanaCheckUrl(gBase, s.host, s.name)} target="_blank" rel="noreferrer" aria-label={t("monitoring.tbl.grafanaAria", { name: s.name })} title={t("monitoring.tbl.grafana")} className="ml-1 inline-grid size-5 place-items-center align-middle text-fg3 hover:text-fg">
                      <NavIcon name="external" />
                    </a>
                  ) : null}
                </td>
                <td className={`cell-status whitespace-nowrap stacked:rounded-sm stacked:px-2! stacked:py-1! ${CELL_TONE[info.tone]}`}>
                  <span className="inline-flex items-center gap-1 text-xs font-semibold">
                    <Icon name={info.icon} />
                    {info.label}
                  </span>
                  {s.ack ? <span className="ml-1 text-xs">({t("monitoring.tbl.ackLower")})</span> : null}
                  {s.in_maintenance ? <span className="ml-1 text-xs">({t("monitoring.tbl.maintLower")})</span> : null}
                  {s.flapping ? <span className="ml-1 text-xs">({t("monitoring.tbl.flappingLower")})</span> : null}
                  <span className="hidden text-xs tabular-nums @max-[46rem]/chk:block">
                    {s.attempt}/{s.max_attempts}
                    {s.state !== null && s.state > 0 ? ` ${s.state_type === "hard" ? t("monitoring.tbl.hard") : t("monitoring.tbl.soft")}` : null}
                  </span>
                </td>
                <td data-label={t("monitoring.tbl.colLastRun")} className={`whitespace-nowrap ${NARROW_HIDE}`}>
                  <RelTime iso={s.last_check_at} />
                </td>
                <td data-label={t("monitoring.tbl.colSince")} className="whitespace-nowrap">
                  <RelTime iso={s.last_change_at} />
                </td>
                <td data-label={t("monitoring.tbl.colAttempt")} className={`whitespace-nowrap tabular-nums ${NARROW_HIDE}`}>
                  {s.attempt}/{s.max_attempts}
                  {s.state !== null && s.state > 0 ? <span className="ml-1 text-xs text-fg3">{s.state_type === "hard" ? t("monitoring.tbl.hard") : t("monitoring.tbl.soft")}</span> : null}
                </td>
                <td data-label={t("monitoring.tbl.colInfo")} className="min-w-[12rem] [overflow-wrap:break-word] stacked:flex-[1_0_100%]">{s.output ? <Mono className="[word-break:normal]!">{translateServer(s.output)}</Mono> : <span className="text-fg3">–</span>}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
