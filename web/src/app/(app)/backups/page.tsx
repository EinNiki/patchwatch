"use client";

import Link from "next/link";
import { useState } from "react";
import { can } from "@/lib/roles";
import { useApi } from "@/lib/useApi";
import { absTime } from "@/lib/format";
import { useAuth } from "@/components/AuthProvider";
import { Button } from "@/components/Controls";
import { ServiceState } from "@/components/ChecksTable";
import { NewCheckDialog } from "@/components/CheckDialogs";
import { Icon, NavIcon } from "@/components/Icons";
import { PageHeader, SectionHeader } from "@/components/PageHeader";
import { RelTime } from "@/components/RelTime";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { Mono } from "@/components/Version";
import { formatDuration, formatValue, stateInfo, type BackupItem } from "@/lib/monitoring";

const TONE_TEXT = { ok: "text-ok", warn: "text-warn", crit: "text-crit", unknown: "text-unknown" } as const;

/** Letzte Ergebnisse als Reihe von Zustandssymbolen (Form + Farbe, Text im Tooltip und für Screenreader). */
function History({ items }: { items: BackupItem["backup"]["history"] }) {
  if (items.length === 0) return <span className="text-fg3">–</span>;
  const ok = items.filter((h) => h.state === 0).length;
  return (
    <span className="inline-flex flex-wrap items-center gap-px">
      <span className="sr-only">
        {ok} von {items.length} letzten Ergebnissen OK
      </span>
      {items.map((h) => {
        const info = stateInfo(h.state);
        return (
          <span key={h.at} title={`${absTime(h.at)}: ${info.label}`} aria-hidden="true" className={TONE_TEXT[info.tone]}>
            <Icon name={info.icon} size={12} />
          </span>
        );
      })}
    </span>
  );
}

/** Backups: alle Checks der Kategorie „Backup“ mit letztem Erfolg, Dauer, Größe und Verlauf. */
export default function BackupsPage() {
  const { me } = useAuth();
  const canWrite = can(me.permissions, "monitoring.write");
  const [adding, setAdding] = useState(false);
  const list = useApi<{ items: BackupItem[] }>("/monitoring/backups", 60_000, ["service_state"], undefined, { keepPrevious: true });
  const items = list.data?.items ?? [];
  const problems = items.filter((b) => b.state !== null && b.state > 0).length;

  return (
    <>
      <PageHeader
        title="Backups"
        count={list.data ? `${items.length}${problems ? `, ${problems} mit Problem` : ""}` : undefined}
        description="Checks der Kategorie Backup. Dauer und Größe stammen aus den Messwerten des Checks (z. B. duration=345s size=12GB); bleibt eine Meldung über die Frist aus, gilt das Backup als fehlgeschlagen."
      />
      <SectionHeader
        actions={
          canWrite ? (
            <Button variant="primary" onClick={() => setAdding(true)}>
              <NavIcon name="plus" />
              Backup-Check hinzufügen
            </Button>
          ) : null
        }
      />
      {list.error && !list.data ? <ErrorNote message={list.error} /> : null}
      {!list.data ? (
        list.error ? null : <Loading what="Backups" />
      ) : items.length === 0 ? (
        <Empty title="Noch keine Backups überwacht">
          Ein Backup-Skript meldet am Ende per HTTPS als passiver Check („Backup-Check hinzufügen“), oder der Agent prüft eine Erfolgsmarke
          (<Mono>backup-stamp.toml.example</Mono> in <Mono>/etc/patchwatch/checks.d</Mono>). Beispiele für restic, borg und rsync stehen in der README.
        </Empty>
      ) : (
        <div className="@container/tbl max-lg:overflow-x-auto">
          <table className="tbl stack">
            <caption>Überwachte Backups ({items.length})</caption>
            <thead>
              <tr>
                <th scope="col"><span className="th-pad">Backup</span></th>
                <th scope="col"><span className="th-pad">Status</span></th>
                <th scope="col"><span className="th-pad">Letzter Erfolg</span></th>
                <th scope="col" className="num"><span className="th-pad">Dauer</span></th>
                <th scope="col" className="num"><span className="th-pad">Größe</span></th>
                <th scope="col"><span className="th-pad">Verlauf</span></th>
                <th scope="col"><span className="th-pad">Nächste Meldung bis</span></th>
              </tr>
            </thead>
            <tbody>
              {items.map((b) => (
                <tr key={b.id}>
                  <td className="cell-primary">
                    <Link href={`/checks/${b.id}`} className="font-mono">
                      {b.name}
                    </Link>
                    {b.host ? <span className="block text-xs text-fg3">{b.host}</span> : null}
                    {b.output ? <span className="block text-xs text-fg2 [overflow-wrap:anywhere]">{b.output}</span> : null}
                  </td>
                  <td data-label="Status" className="cell-status">
                    <ServiceState s={b} />
                  </td>
                  <td data-label="Letzter Erfolg" className="whitespace-nowrap">
                    <RelTime iso={b.last_ok_at} />
                  </td>
                  <td data-label="Dauer" className="num tabular-nums">
                    {formatDuration(b.backup.duration_secs)}
                  </td>
                  <td data-label="Größe" className="num tabular-nums">
                    {formatValue(b.backup.size_bytes, "B")}
                  </td>
                  <td data-label="Verlauf" className="stacked:flex-[1_0_100%]">
                    <History items={b.backup.history} />
                  </td>
                  <td data-label="Nächste Meldung bis" className="whitespace-nowrap">
                    {b.backup.expected_by ? <time dateTime={b.backup.expected_by}>{absTime(b.backup.expected_by)}</time> : <span className="text-fg3">–</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {adding ? <NewCheckDialog open onClose={() => setAdding(false)} onCreated={() => void list.reload()} /> : null}
    </>
  );
}
