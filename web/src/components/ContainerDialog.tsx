"use client";

import { Link } from "@/components/Link";
import { Dialog } from "@/components/Dialog";
import { ContainerVerdict } from "@/components/ContainerVerdict";
import { FindingLink } from "@/components/FindingLinks";
import { RelTime } from "@/components/RelTime";
import { StatusBadge } from "@/components/StatusBadge";
import { Mono } from "@/components/Version";
import { securityView, stateInfo } from "@/lib/containers";
import { softwareStatus } from "@/lib/software";
import { Button } from "@/components/Controls";
import type { ContainerItem, SbomWorker } from "@/lib/types";
import { useT } from "@/i18n";
import { translateServer } from "@/i18n/serverMessages";

/** Pop-out-Fenster zu einem Container: Image, Version gegen die Registry (mit Befehl zum Kopieren) und alle CVEs. */
export function ContainerDialog({ item, onClose, onSbom, onEdit, worker }: { item: ContainerItem | null; onClose: () => void; onSbom?: (c: ContainerItem) => void; onEdit?: (c: ContainerItem) => void; worker?: SbomWorker }) {
  const t = useT();
  const sec = item ? securityView(item.sbom) : null;
  return (
    <Dialog open={!!item} wide tall floating sizeKey="container-details" title={item ? t("containers.dlg.title", { name: item.name }) : t("containers.dlg.titleBare")} onClose={onClose}>
      {item && sec ? (
        <div className="flex flex-col gap-5">
          <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-fg3">{t("containers.dlg.host")}</dt>
            <dd><Link href={`/hosts/${item.host_id}?tab=container`}>{item.host_name}</Link></dd>
            <dt className="text-fg3">{t("containers.dlg.image")}</dt>
            <dd><Mono>{item.image}</Mono></dd>
            <dt className="text-fg3">{t("containers.dlg.state")}</dt>
            <dd className="flex flex-wrap items-center gap-2"><StatusBadge info={stateInfo(item.state)} />{item.status_text ? <span className="text-fg2">{item.status_text}</span> : null}</dd>
            {item.compose_project || item.compose_service ? (
              <>
                <dt className="text-fg3">{t("containers.dlg.compose")}</dt>
                <dd>{item.compose_project ?? "–"} / {item.compose_service ?? "–"}</dd>
              </>
            ) : null}
            {item.created_at ? (
              <>
                <dt className="text-fg3">{t("containers.dlg.created")}</dt>
                <dd><RelTime iso={item.created_at} /></dd>
              </>
            ) : null}
          </dl>
          <section aria-labelledby="ctr-ver">
            <h3 id="ctr-ver" className="mb-1 text-sm font-semibold">{t("containers.dlg.registry")}</h3>
            <ContainerVerdict verdict={item.verdict} checkedAt={item.checked_at} command={item.command} />
          </section>
          <section aria-labelledby="ctr-cve">
            <h3 id="ctr-cve" className="mb-1 text-sm font-semibold">{t("containers.dlg.security")}</h3>
            <div className="mb-2 flex flex-col items-start gap-1">
              <StatusBadge info={sec.info} />
              {sec.detail ? <p className="max-w-prose text-xs text-fg2">{sec.detail}</p> : null}
              {item.sbom ? (
                <p className="text-xs text-fg3">
                  {t("containers.dlg.sbomLine", { label: item.sbom.label })}{item.sbom.scanned_at ? <>{t("containers.dlg.sbomScanned")} <RelTime iso={item.sbom.scanned_at} /></> : null}
                </p>
              ) : null}
            </div>
            <div className="mb-2 flex flex-col items-start gap-1">
              {item.sbom_blocked ? (
                <p className="max-w-prose text-xs text-fg2">{t("containers.dlg.blockedPre", { reason: translateServer(item.sbom_blocked) })} <Link href="/software">{t("containers.dlg.software")}</Link>{t("containers.dlg.blockedPost")}</p>
              ) : onSbom || (item.sbom && onEdit) ? (
                <div className="flex flex-wrap gap-2">
                  {onSbom ? (
                    <Button onClick={() => onSbom(item)} aria-haspopup="dialog">
                      {item.sbom ? t("containers.dlg.regenerate") : t("containers.dlg.generate")}
                    </Button>
                  ) : null}
                  {item.sbom && onEdit ? (
                    <Button onClick={() => onEdit(item)} aria-haspopup="dialog">
                      {t("containers.dlg.edit")}
                    </Button>
                  ) : null}
                </div>
              ) : worker && !worker.configured ? (
                <p className="max-w-prose text-xs text-fg2">{t("containers.dlg.noWorker")}</p>
              ) : (
                <p className="max-w-prose text-xs text-fg2">{t("containers.dlg.noRights")}</p>
              )}
            </div>
            {/* Gleiche Spalten wie das CVE-Fenster der Software (CVE, Quelle, Bewertung), dazu Komponente und Version. */}
            {item.sbom && item.sbom.findings.length > 0 ? (
              <div className="@container/tbl">
                <table className="tbl stack">
                  <caption>{t("containers.dlg.cvesCaption", { name: item.name })}</caption>
                  <thead>
                    <tr>
                      <th scope="col"><span className="th-pad">{t("containers.dlg.colCve")}</span></th>
                      <th scope="col"><span className="th-pad">{t("containers.dlg.colComponent")}</span></th>
                      <th scope="col"><span className="th-pad">{t("containers.dlg.colVersion")}</span></th>
                      <th scope="col"><span className="th-pad">{t("cves.dialog.source")}</span></th>
                      <th scope="col"><span className="th-pad">{t("cves.dialog.rating")}</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {item.sbom.findings.map((f, i) => (
                      <tr key={`${f.id}-${f.package}-${i}`}>
                        <td className="cell-primary"><FindingLink finding={{ id: f.id, url: f.url, source: "osv", status: "vulnerable", fix_version: null, reason: "" }} /></td>
                        <td data-label={t("containers.dlg.colComponent")}><Mono>{f.package}</Mono></td>
                        <td data-label={t("containers.dlg.colVersion")} className="text-fg2"><Mono>{f.version ?? "–"}</Mono></td>
                        <td data-label={t("cves.dialog.source")} className="text-fg2">osv</td>
                        <td className="cell-status"><StatusBadge info={softwareStatus("vulnerable")} /></td>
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
