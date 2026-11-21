"use client";

import Link from "next/link";
import { useState } from "react";
import { useApi } from "@/lib/useApi";
import { useDebounced } from "@/lib/useDebounced";
import { Button, TextInput } from "@/components/Controls";
import { FilterGroup } from "@/components/FilterGroup";
import { SectionHeader } from "@/components/PageHeader";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { StatusBadge } from "@/components/StatusBadge";
import { FindingLinks } from "@/components/FindingLinks";
import { softwareStatus, type SoftwareResponse } from "@/lib/software";

const PAGE = 50;
const LIVE = ["report_received", "host_cve_status", "software_inventory"] as const;

/** Reiter „Software“ der Host-Seite: Software dieses Hosts mit Sicherheitslage und direkten Links zu den CVEs. */
export function HostSoftware({ hostId, initialUpdates = "" }: { hostId: number; initialUpdates?: "" | "updates" | "security" }) {
  const [status, setStatus] = useState("");
  const [updates, setUpdates] = useState<"" | "updates" | "security">(initialUpdates);
  const [text, setText] = useState("");
  const q = useDebounced(text.trim(), 250);
  const [limit, setLimit] = useState(PAGE);
  const path = `/software?host_id=${hostId}&limit=${limit}${q ? `&q=${encodeURIComponent(q)}` : ""}${status ? `&status=${status}` : ""}${updates ? `&updates=${updates}` : ""}`;
  const list = useApi<SoftwareResponse>(path, 60_000, LIVE, undefined, { keepPrevious: true });
  const data = list.data;

  return (
    <section aria-labelledby="sw-h">
      <SectionHeader
        id="sw-h"
        title={data ? `Software (${data.total})` : "Software"}
        actions={<Link href={`/software?host_id=${hostId}`}>In der Software-Übersicht öffnen</Link>}
      />
      <label className="mb-3 flex max-w-sm flex-col gap-1 text-sm font-semibold">
        Software suchen
        <TextInput type="search" maxLength={200} value={text} onChange={(e) => { setText(e.target.value); setLimit(PAGE); }} placeholder="Name oder Quellpaket" />
      </label>
      <div className="mb-3 flex flex-wrap gap-x-6 gap-y-2">
        <FilterGroup label="Sicherheitslage" value={status} onChange={(v) => { setStatus(v); setLimit(PAGE); }} options={[
          { id: "", label: "Alle" },
          { id: "vulnerable", label: `Verwundbar${data ? ` ${data.counts.vulnerable}` : ""}` },
          { id: "unknown", label: `Unklar${data ? ` ${data.counts.unknown}` : ""}` },
          { id: "fixed", label: `Erledigt${data ? ` ${data.counts.fixed}` : ""}` },
        ]} />
        <FilterGroup label="Updates" value={updates} onChange={(v) => { setUpdates(v); setLimit(PAGE); }} options={[
          { id: "", label: "Alle Pakete" },
          { id: "updates", label: "Mit Update" },
          { id: "security", label: "Sicherheitsupdate" },
        ]} />
      </div>
      {list.error && !data ? <ErrorNote message={list.error} /> : null}
      {!data && !list.error ? <Loading what="Software" /> : null}
      {data && data.items.length === 0 ? <Empty title="Keine Software gefunden">Mit diesen Filtern gibt es keinen Treffer. Ohne Treffer überhaupt prüfe, ob der Agent Pakete sendet (include_packages).</Empty> : null}
      {data && data.items.length > 0 ? (
        <div className="@container/tbl overflow-x-auto">
          <table className="tbl stack">
            <caption>Software dieses Hosts mit Sicherheitslage</caption>
            <thead><tr>
              <th scope="col"><span className="th-pad">Software</span></th>
              <th scope="col"><span className="th-pad">Version</span></th>
              <th scope="col"><span className="th-pad">Sicherheitslage</span></th>
            </tr></thead>
            <tbody>{data.items.map((item) => (
              <tr key={item.id}>
                <td data-label="Software">
                  <span className="mono font-semibold [overflow-wrap:anywhere]">{item.name}</span>
                  <span className="mt-0.5 block text-xs text-fg3">{item.context_label ?? "Systempaket"}</span>
                </td>
                <td data-label="Version"><span className="mono [overflow-wrap:anywhere]">{item.version ?? "nicht ermittelt"}</span>
                  {item.candidate ? <span className="block text-xs text-fg3">Update <span className="mono">{item.candidate}</span>{item.security_update ? <span className="font-semibold text-crit"> (Sicherheit)</span> : null}</span> : null}
                </td>
                <td data-label="Sicherheitslage">
                  <StatusBadge info={softwareStatus(item.status)} />
                  <FindingLinks findings={item.findings} />
                </td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      ) : null}
      {data && data.items.length < data.total ? (
        <div className="mt-3 flex items-center gap-3">
          <span className="text-sm text-fg3" aria-live="polite">{data.items.length} von {data.total}</span>
          <Button onClick={() => setLimit(limit + PAGE)}>Mehr anzeigen</Button>
        </div>
      ) : null}
    </section>
  );
}
