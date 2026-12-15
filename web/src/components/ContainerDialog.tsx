"use client";

import Link from "next/link";
import { Dialog } from "@/components/Dialog";
import { ContainerVerdict } from "@/components/ContainerVerdict";
import { FindingLink } from "@/components/FindingLinks";
import { RelTime } from "@/components/RelTime";
import { StatusBadge } from "@/components/StatusBadge";
import { Mono } from "@/components/Version";
import { securityView, stateInfo } from "@/lib/containers";
import { Button } from "@/components/Controls";
import type { ContainerItem, SbomWorker } from "@/lib/types";

/** Pop-out-Fenster zu einem Container: Image, Version gegen die Registry (mit Befehl zum Kopieren) und alle CVEs. */
export function ContainerDialog({ item, onClose, onSbom, onEdit, worker }: { item: ContainerItem | null; onClose: () => void; onSbom?: (c: ContainerItem) => void; onEdit?: (c: ContainerItem) => void; worker?: SbomWorker }) {
  const sec = item ? securityView(item.sbom) : null;
  return (
    <Dialog open={!!item} wide tall sizeKey="container-details" title={item ? `Container ${item.name}` : "Container"} onClose={onClose}>
      {item && sec ? (
        <div className="flex flex-col gap-5">
          <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-fg3">Host</dt>
            <dd><Link href={`/hosts/${item.host_id}?tab=container`}>{item.host_name}</Link></dd>
            <dt className="text-fg3">Image</dt>
            <dd><Mono>{item.image}</Mono></dd>
            <dt className="text-fg3">Zustand</dt>
            <dd className="flex flex-wrap items-center gap-2"><StatusBadge info={stateInfo(item.state)} />{item.status_text ? <span className="text-fg2">{item.status_text}</span> : null}</dd>
            {item.compose_project || item.compose_service ? (
              <>
                <dt className="text-fg3">Compose</dt>
                <dd>{item.compose_project ?? "–"} / {item.compose_service ?? "–"}</dd>
              </>
            ) : null}
            {item.created_at ? (
              <>
                <dt className="text-fg3">Erstellt</dt>
                <dd><RelTime iso={item.created_at} /></dd>
              </>
            ) : null}
          </dl>
          <section aria-labelledby="ctr-ver">
            <h3 id="ctr-ver" className="mb-1 text-sm font-semibold">Version bei der Registry</h3>
            <ContainerVerdict verdict={item.verdict} checkedAt={item.checked_at} command={item.command} />
          </section>
          <section aria-labelledby="ctr-cve">
            <h3 id="ctr-cve" className="mb-1 text-sm font-semibold">Sicherheit</h3>
            <div className="mb-2 flex flex-col items-start gap-1">
              <StatusBadge info={sec.info} />
              {sec.detail ? <p className="max-w-prose text-xs text-fg2">{sec.detail}</p> : null}
              {item.sbom ? (
                <p className="text-xs text-fg3">
                  SBOM „{item.sbom.label}“{item.sbom.scanned_at ? <>, geprüft <RelTime iso={item.sbom.scanned_at} /></> : null}
                </p>
              ) : null}
            </div>
            <div className="mb-2 flex flex-col items-start gap-1">
              {item.sbom_blocked ? (
                <p className="max-w-prose text-xs text-fg2">SBOM erzeugen ist hier nicht möglich: {item.sbom_blocked} Ein SBOM lässt sich weiter unter <Link href="/software">Software</Link> importieren.</p>
              ) : onSbom || (item.sbom && onEdit) ? (
                <div className="flex flex-wrap gap-2">
                  {onSbom ? (
                    <Button onClick={() => onSbom(item)} aria-haspopup="dialog">
                      {item.sbom ? "SBOM neu erzeugen" : "SBOM erzeugen"}
                    </Button>
                  ) : null}
                  {item.sbom && onEdit ? (
                    <Button onClick={() => onEdit(item)} aria-haspopup="dialog">
                      SBOM bearbeiten
                    </Button>
                  ) : null}
                </div>
              ) : worker && !worker.configured ? (
                <p className="max-w-prose text-xs text-fg2">SBOM erzeugen ist nicht eingerichtet (SBOM-Worker, siehe README). Ein SBOM lässt sich weiter unter Software importieren.</p>
              ) : (
                <p className="max-w-prose text-xs text-fg2">Zum Erzeugen werden die Rechte „Container prüfen“ und „Hosts ändern“ benötigt.</p>
              )}
            </div>
            {item.sbom && item.sbom.findings.length > 0 ? (
              <div className="@container/tbl">
                <table className="tbl">
                  <caption>CVEs zu {item.name}</caption>
                  <thead>
                    <tr>
                      <th scope="col"><span className="th-pad">CVE</span></th>
                      <th scope="col"><span className="th-pad">Komponente</span></th>
                      <th scope="col"><span className="th-pad">Version</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {item.sbom.findings.map((f, i) => (
                      <tr key={`${f.id}-${f.package}-${i}`}>
                        <td><FindingLink finding={{ id: f.id, url: f.url, source: "osv", status: "vulnerable", fix_version: null, reason: "" }} /></td>
                        <td><Mono>{f.package}</Mono></td>
                        <td className="text-fg2"><Mono>{f.version ?? "–"}</Mono></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </section>
        </div>
      ) : null}
    </Dialog>
  );
}
