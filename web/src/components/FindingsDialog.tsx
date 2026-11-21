"use client";

import { Dialog } from "@/components/Dialog";
import { StatusBadge } from "@/components/StatusBadge";
import { FindingLink } from "@/components/FindingLinks";
import { softwareStatus, type SoftwareItem } from "@/lib/software";

/** Alle Meldungen einer Software in einem Dialog statt aufgeklappt in der Zeile (bei Dutzenden Funden sprengt das die Liste). */
export function FindingsDialog({ item, onClose }: { item: SoftwareItem | null; onClose: () => void }) {
  return (
    <Dialog open={!!item} title={item ? `Meldungen zu ${item.name}` : "Meldungen"} onClose={onClose}>
      {item ? (
        <>
          <p className="mb-3 text-sm text-fg2">
            {item.host_name} · Version <span className="mono">{item.version ?? "nicht ermittelt"}</span> · {item.findings.length} {item.findings.length === 1 ? "Meldung" : "Meldungen"}
          </p>
          <div className="@container/tbl overflow-x-auto">
            <table className="tbl">
              <caption className="sr-only">Meldungen zu {item.name}</caption>
              <thead><tr>
                <th scope="col"><span className="th-pad">Kennung</span></th>
                <th scope="col"><span className="th-pad">Bewertung</span></th>
                <th scope="col"><span className="th-pad">Hinweis</span></th>
              </tr></thead>
              <tbody>{item.findings.map((f) => (
                <tr key={`${f.source}:${f.id}`}>
                  <td data-label="Kennung"><FindingLink finding={f} /><span className="block text-xs text-fg3">{f.source}</span></td>
                  <td data-label="Bewertung"><StatusBadge info={softwareStatus(f.status)} /></td>
                  <td data-label="Hinweis" className="text-xs text-fg2">{f.reason}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        </>
      ) : null}
    </Dialog>
  );
}
