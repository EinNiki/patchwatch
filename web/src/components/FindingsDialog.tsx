"use client";

import { translateServer } from "@/i18n/serverMessages";
import { Dialog } from "@/components/Dialog";
import { ErrorNote, Loading } from "@/components/States";
import { StatusBadge } from "@/components/StatusBadge";
import { FindingLink } from "@/components/FindingLinks";
import { useT } from "@/i18n";
import { softwareStatus, type SoftwareItem, type SoftwareResponse } from "@/lib/software";
import { useApi } from "@/lib/useApi";

/** Pop-out-Fenster mit allen CVEs einer Software (breit wie ein Fenster, die Tabelle scrollt darin). */
export function FindingsDialog({ item, onClose }: { item: SoftwareItem | null; onClose: () => void }) {
  const t = useT();
  return (
    <Dialog open={!!item} wide tall floating sizeKey="software-cves" title={item ? t("cves.dialog.title", { name: item.name }) : t("cves.dialog.titleBare")} onClose={onClose}>
      {item ? <Findings key={item.id} item={item} /> : null}
    </Dialog>
  );
}

function Findings({ item }: { item: SoftwareItem }) {
  const t = useT();
  // The list carries only the first findings of an item, the others are loaded here.
  const partial = item.findings_total > item.findings.length;
  const full = useApi<SoftwareResponse>(partial ? `/software?host_id=${item.host_id}&id=${encodeURIComponent(item.id)}` : null);
  const { host_name, name, version, findings, findings_total } = full.data?.items[0] ?? item;
  return (
    <>
      <p className="mb-3 text-sm text-fg2">
        {host_name} · {t("cves.dialog.version")} <span className="mono">{version ?? t("cves.dialog.notDetermined")}</span> · {findings_total} {findings_total === 1 ? "CVE" : "CVEs"}
      </p>
      {full.error ? <div className="mb-3"><ErrorNote message={full.error} /></div> : null}
      <div className="@container/tbl">
        <table className="tbl stack">
          <caption>{t("cves.dialog.title", { name })}</caption>
          <thead><tr>
            <th scope="col"><span className="th-pad">CVE</span></th>
            <th scope="col"><span className="th-pad">{t("cves.dialog.source")}</span></th>
            <th scope="col"><span className="th-pad">{t("cves.dialog.rating")}</span></th>
            <th scope="col"><span className="th-pad">{t("cves.dialog.note")}</span></th>
          </tr></thead>
          <tbody>{findings.map((f) => (
            <tr key={`${f.source}:${f.id}`}>
              <td className="cell-primary"><FindingLink finding={f} /></td>
              <td data-label={t("cves.dialog.source")} className="text-fg2">{f.source}</td>
              <td className="cell-status"><StatusBadge info={softwareStatus(f.status)} /></td>
              <td data-label={t("cves.dialog.note")} className="text-xs text-fg2">{translateServer(f.reason)}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>
      {partial && full.loading ? <Loading what="CVEs" /> : null}
    </>
  );
}
