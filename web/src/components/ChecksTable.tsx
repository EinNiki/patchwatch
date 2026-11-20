"use client";

import Link from "next/link";
import { Marker } from "@/components/DistroChip";
import { RelTime } from "@/components/RelTime";
import { StatusBadge } from "@/components/StatusBadge";
import { Mono } from "@/components/Version";
import { CATEGORY_LABEL, KIND_LABEL, stateInfo, type Service } from "@/lib/monitoring";

/** Zustand eines Checks als Chip (Icon + Text + Farbe) plus Marker für Soft-Zustand, Bestätigung, Wartung und Flattern. */
export function ServiceState({ s }: { s: Service }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <StatusBadge info={stateInfo(s.state)} />
      {s.state !== null && s.state > 0 && s.state_type === "soft" ? (
        <Marker>
          Versuch {s.attempt}/{s.max_attempts}
        </Marker>
      ) : null}
      {s.ack ? <Marker>Bestätigt</Marker> : null}
      {s.in_maintenance ? <Marker>Wartung</Marker> : null}
      {s.flapping ? <Marker>Flattert</Marker> : null}
      {s.retired ? <Marker>Nicht mehr definiert</Marker> : null}
    </span>
  );
}

/**
 * Tabelle der Checks (Übersicht und Host-Reiter). Der Name führt zur Detailseite mit Graphen und Verlauf; die Ausgabe ist
 * die erste Zeile des Plugins (vom Server bereinigt).
 */
export function ChecksTable({ items, caption, showHost = true }: { items: Service[]; caption: string; showHost?: boolean }) {
  return (
    <div className="@container/tbl max-lg:overflow-x-auto">
      <table className="tbl stack">
        <caption>{caption}</caption>
        <thead>
          <tr>
            <th scope="col"><span className="th-pad">Check</span></th>
            <th scope="col"><span className="th-pad">Status</span></th>
            <th scope="col"><span className="th-pad">Letzter Lauf</span></th>
            <th scope="col"><span className="th-pad">Ausgabe</span></th>
          </tr>
        </thead>
        <tbody>
          {items.map((s) => (
            <tr key={s.id}>
              <td className="cell-primary">
                <Link href={`/checks/${s.id}`} className="font-mono">
                  {s.name}
                </Link>
                <span className="block text-xs text-fg3">
                  {showHost && s.host ? `${s.host}, ` : ""}
                  {KIND_LABEL[s.kind]}, {CATEGORY_LABEL[s.category]}
                </span>
              </td>
              <td data-label="Status" className="cell-status">
                <ServiceState s={s} />
              </td>
              <td data-label="Letzter Lauf" className="whitespace-nowrap">
                <RelTime iso={s.last_check_at} />
              </td>
              <td data-label="Ausgabe" className="stacked:flex-[1_0_100%] [overflow-wrap:anywhere]">
                {s.output ? <Mono>{s.output}</Mono> : <span className="text-fg3">–</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
