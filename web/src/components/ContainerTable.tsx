"use client";

import Link from "next/link";
import { useState } from "react";
import { can } from "@/lib/roles";
import { stateInfo, verdictView } from "@/lib/containers";
import { useAuth } from "@/components/AuthProvider";
import { Button } from "@/components/Controls";
import { ContainerDialog } from "@/components/ContainerDialog";
import { ContainerSecurity } from "@/components/ContainerSecurity";
import { SbomDialog } from "@/components/SbomDialog";
import { SbomEditDialog } from "@/components/SbomEditDialog";
import { RelTime } from "@/components/RelTime";
import { StatusBadge } from "@/components/StatusBadge";
import { Mono } from "@/components/Version";
import type { ContainerItem, SbomWorker } from "@/lib/types";

/**
 * Container-Tabelle für die Seite „Container“ und den Reiter eines Hosts: eine Zeile je Container, nur Chips und
 * kurze Angaben. Lange Texte (Grund, Statuszeile, Befehl, CVE-Liste) stehen im Fenster, nie in der Zeile.
 * Hält beide Fenster (Details, SBOM erzeugen); sie lesen den Container immer frisch aus `items`.
 */
export function ContainerTable({
  items,
  caption,
  showHost,
  worker,
  onChanged,
}: {
  items: ContainerItem[];
  caption: string;
  showHost: boolean;
  worker: SbomWorker | undefined;
  onChanged: () => void;
}) {
  const { me } = useAuth();
  // Erzeugen braucht beides: containers.check und hosts.write (das SBOM wird zum Inventar des Hosts).
  const canSbom = !!worker?.configured && can(me.permissions, "containers.check") && can(me.permissions, "hosts.write");
  const [details, setDetails] = useState<string | null>(null);
  const [sbom, setSbom] = useState<string | null>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const canEdit = can(me.permissions, "hosts.write");
  const idOf = (c: ContainerItem) => `${c.host_id}/${c.name}`;
  const pick = (k: string | null) => items.find((c) => idOf(c) === k) ?? null;

  return (
    <>
      <ContainerDialog item={pick(details)} onClose={() => setDetails(null)} onSbom={canSbom ? (c) => setSbom(idOf(c)) : undefined} onEdit={canEdit ? (c) => setEditing(idOf(c)) : undefined} worker={worker} />
      <SbomEditDialog
        inventory={pick(editing)?.sbom ? { host_id: pick(editing)!.host_id, key: pick(editing)!.sbom!.key, label: pick(editing)!.sbom!.label, identity: pick(editing)!.sbom!.identity } : null}
        onClose={() => setEditing(null)}
        onChanged={onChanged}
      />
      <SbomDialog
        item={pick(sbom)}
        worker={worker}
        onClose={() => setSbom(null)}
        onChanged={onChanged}
        onResult={(c) => {
          setSbom(null);
          setDetails(idOf(c));
        }}
      />
      <div className="@container/tbl max-lg:overflow-x-auto">
        <table className="tbl stack">
          <caption>{caption}</caption>
          <thead>
            <tr>
              <th scope="col"><span className="th-pad">Container</span></th>
              <th scope="col"><span className="th-pad">Image</span></th>
              <th scope="col"><span className="th-pad">Zustand</span></th>
              <th scope="col"><span className="th-pad">Version</span></th>
              <th scope="col"><span className="th-pad">Sicherheit</span></th>
            </tr>
          </thead>
          <tbody>
            {items.map((it) => {
              const v = verdictView(it.verdict);
              // Zweite Zeile immer vorhanden (Host und Dienst, im Host-Reiter Dienst oder Laufzeit), damit alle Zeilen gleich hoch sind.
              const sub = it.compose_service ?? it.compose_project ?? (showHost ? "" : it.status_text);
              return (
                <tr key={idOf(it)}>
                  <td className="cell-primary">
                    <Mono className="whitespace-nowrap font-medium">{it.name}</Mono>
                    <span className="block whitespace-nowrap text-xs text-fg3">
                      {showHost ? <Link href={`/hosts/${it.host_id}?tab=container`}>{it.host_name}</Link> : null}
                      {showHost && sub ? " · " : null}
                      {sub || (showHost ? null : "–")}
                    </span>
                  </td>
                  <td data-label="Image" className="stacked:flex-[1_0_100%]">
                    <Mono className="break-all">{it.image}</Mono>
                  </td>
                  <td data-label="Zustand">
                    <StatusBadge info={stateInfo(it.state)} />
                  </td>
                  <td data-label="Version" className="stacked:flex-[1_0_100%]">
                    <div className="flex flex-nowrap items-center gap-2 whitespace-nowrap">
                      <StatusBadge info={v.info} />
                      {it.command ? (
                        <Button size="icon" className="w-auto! min-w-10 px-2!" aria-haspopup="dialog" aria-label={`Befehl zum Aktualisieren von ${it.name} anzeigen`} title="Befehl zum Aktualisieren anzeigen" onClick={() => setDetails(idOf(it))}>
                          Befehl
                        </Button>
                      ) : null}
                    </div>
                    <span className="block whitespace-nowrap text-xs text-fg3">
                      {it.checked_at ? <>geprüft <RelTime iso={it.checked_at} /></> : "noch nicht geprüft"}
                    </span>
                  </td>
                  <td data-label="Sicherheit" className="stacked:flex-[1_0_100%]">
                    <ContainerSecurity item={it} onOpen={(c) => setDetails(idOf(c))} onSbom={(c) => setSbom(idOf(c))} canSbom={canSbom} />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </>
  );
}
