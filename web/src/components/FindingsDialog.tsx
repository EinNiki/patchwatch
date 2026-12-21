"use client";

import { translateServer } from "@/i18n/serverMessages";
import { Dialog } from "@/components/Dialog";
import { StatusBadge } from "@/components/StatusBadge";
import { FindingLink } from "@/components/FindingLinks";
import { useT } from "@/i18n";
import { softwareStatus, type SoftwareItem } from "@/lib/software";

/** Pop-out-Fenster mit allen CVEs einer Software (breit wie ein Fenster, die Tabelle scrollt darin). */
export function FindingsDialog({ item, onClose }: { item: SoftwareItem | null; onClose: () => void }) {
  const t = useT();
  return (
    <Dialog open={!!item} wide tall sizeKey="software-cves" title={item ? t("cves.dialog.title", { name: item.name }) : t("cves.dialog.titleBare")} onClose={onClose}>
      {item ? (
        <>
          <p className="mb-3 text-sm text-fg2">
            {item.host_name} · {t("cves.dialog.version")} <span className="mono">{item.version ?? t("cves.dialog.notDetermined")}</span> · {item.findings.length} {item.findings.length === 1 ? "CVE" : "CVEs"}
          </p>
          <div className="@container/tbl">
            <table className="tbl">
              <caption>{t("cves.dialog.title", { name: item.name })}</caption>
              <thead><tr>
                <th scope="col"><span className="th-pad">CVE</span></th>
                <th scope="col"><span className="th-pad">{t("cves.dialog.source")}</span></th>
                <th scope="col"><span className="th-pad">{t("cves.dialog.rating")}</span></th>
                <th scope="col"><span className="th-pad">{t("cves.dialog.note")}</span></th>
              </tr></thead>
              <tbody>{item.findings.map((f) => (
                <tr key={`${f.source}:${f.id}`}>
                  <td><FindingLink finding={f} /></td>
                  <td className="text-fg2">{f.source}</td>
                  <td><StatusBadge info={softwareStatus(f.status)} /></td>
                  <td className="text-xs text-fg2">{translateServer(f.reason)}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        </>
      ) : null}
    </Dialog>
  );
}
