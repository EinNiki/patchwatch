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
import { StatusBadge } from "@/components/StatusBadge";
import { Mono } from "@/components/Version";
import type { ContainerItem, SbomWorker } from "@/lib/types";
import { useT } from "@/i18n";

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
  const t = useT();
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
      <div className="@container/tbl overflow-x-auto">
        <table className="tbl stack">
          <caption>{caption}</caption>
          <thead>
            <tr>
              <th scope="col"><span className="th-pad">{t("containers.table.container")}</span></th>
              {showHost ? <th scope="col"><span className="th-pad">{t("containers.table.image")}</span></th> : null}
              {showHost ? <th scope="col"><span className="th-pad">{t("containers.table.state")}</span></th> : null}
              <th scope="col"><span className="th-pad">{t("containers.table.version")}</span></th>
              <th scope="col"><span className="th-pad">{t("containers.table.security")}</span></th>
            </tr>
          </thead>
          <tbody>
            {items.map((it) => {
              const v = verdictView(it.verdict);
              const sub = it.compose_service ?? it.compose_project ?? "";
              return (
                <tr key={idOf(it)}>
                  <td className="cell-primary">
                    <span className="flex items-center gap-2 whitespace-nowrap">
                      <Mono className="font-medium">{it.name}</Mono>
                      {showHost ? null : <StatusBadge info={stateInfo(it.state)} />}
                    </span>
                    {/* Zweite Zeile: in der Liste Host und Dienst, im Host-Reiter das Image. Immer genau eine Zeile. */}
                    {showHost ? (
                      <span className="block whitespace-nowrap text-xs text-fg3">
                        <Link href={`/hosts/${it.host_id}?tab=container`}>{it.host_name}</Link>
                        {sub ? ` · ${sub}` : null}
                      </span>
                    ) : (
                      <span className="mono block max-w-[32ch] truncate text-xs text-fg3" title={it.image}>{it.image}</span>
                    )}
                  </td>
                  {showHost ? (
                    <td data-label={t("containers.table.image")} className="stacked:flex-[1_0_100%]">
                      <span className="mono block max-w-[26ch] truncate" title={it.image}>{it.image}</span>
                    </td>
                  ) : null}
                  {showHost ? (
                    <td data-label={t("containers.table.state")}>
                      <StatusBadge info={stateInfo(it.state)} />
                    </td>
                  ) : null}
                  <td data-label={t("containers.table.version")} className="stacked:flex-[1_0_100%]">
                    <div className={`flex items-center gap-x-2 gap-y-1 ${showHost ? "flex-nowrap whitespace-nowrap" : "flex-wrap"}`}>
                      {/* In der Liste liegt der Chip in einem Slot fester Breite, damit die Knöpfe in einer Spalte stehen. */}
                      <span className={showHost ? "inline-flex w-[13.5rem] shrink-0" : "inline-flex"}><StatusBadge info={v.info} /></span>
                      {it.command ? (
                        <Button size="icon" className="w-auto! min-w-10 px-2!" aria-haspopup="dialog" aria-label={t("containers.table.commandAria", { name: it.name })} title={t("containers.table.commandTitle")} onClick={() => setDetails(idOf(it))}>
                          {t("containers.table.command")}
                        </Button>
                      ) : null}
                    </div>
                  </td>
                  <td data-label={t("containers.table.security")} className="stacked:flex-[1_0_100%]">
                    <ContainerSecurity item={it} onOpen={(c) => setDetails(idOf(c))} onSbom={(c) => setSbom(idOf(c))} canSbom={canSbom} aligned={showHost} />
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
