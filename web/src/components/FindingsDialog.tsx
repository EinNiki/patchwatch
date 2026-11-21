"use client";

import { Dialog } from "@/components/Dialog";
import { StatusBadge } from "@/components/StatusBadge";
import { FindingLink } from "@/components/FindingLinks";
import { softwareStatus, type SoftwareItem } from "@/lib/software";

/** Pop-out-Fenster mit allen CVEs einer Software (breit wie ein Fenster, die Tabelle scrollt darin). */
export function FindingsDialog({ item, onClose }: { item: SoftwareItem | null; onClose: () => void }) {
  return (
    <Dialog open={!!item} wide tall sizeKey="software-cves" title={item ? `CVEs zu ${item.name}` : "CVEs"} onClose={onClose}>
      {item ? (
        <>
          <p className="mb-3 text-sm text-fg2">
            {item.host_name} · Version <span className="mono">{item.version ?? "nicht ermittelt"}</span> · {item.findings.length} {item.findings.length === 1 ? "CVE" : "CVEs"}
          </p>
          <div className="@container/tbl">
            <table className="tbl">
              <caption>CVEs zu {item.name}</caption>
              <thead><tr>
                <th scope="col"><span className="th-pad">CVE</span></th>
                <th scope="col"><span className="th-pad">Quelle</span></th>
                <th scope="col"><span className="th-pad">Bewertung</span></th>
                <th scope="col"><span className="th-pad">Hinweis</span></th>
              </tr></thead>
              <tbody>{item.findings.map((f) => (
                <tr key={`${f.source}:${f.id}`}>
                  <td><FindingLink finding={f} /></td>
                  <td className="text-fg2">{f.source}</td>
                  <td><StatusBadge info={softwareStatus(f.status)} /></td>
                  <td className="text-xs text-fg2">{f.reason}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        </>
      ) : null}
    </Dialog>
  );
}
