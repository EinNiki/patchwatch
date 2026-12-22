"use client";

import { Link } from "@/components/Link";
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
import { useT } from "@/i18n";

const PAGE = 50;
const LIVE = ["report_received", "host_cve_status", "software_inventory"] as const;

/** Reiter „Software“ der Host-Seite: Software dieses Hosts mit Sicherheitslage und direkten Links zu den CVEs. */
export function HostSoftware({ hostId, initialUpdates = "" }: { hostId: number; initialUpdates?: "" | "updates" | "security" }) {
  const t = useT();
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
        title={data ? t("containers.hostSw.titleCount", { n: data.total }) : t("containers.hostSw.title")}
        actions={<Link href={`/software?host_id=${hostId}`} className="inline-flex min-h-8 items-center max-md:min-h-11">{t("containers.hostSw.open")}</Link>}
      />
      <label className="mb-3 flex max-w-sm flex-col gap-1 text-sm font-semibold">
        {t("containers.hostSw.search")}
        <TextInput type="search" maxLength={200} value={text} onChange={(e) => { setText(e.target.value); setLimit(PAGE); }} placeholder={t("containers.hostSw.searchPlaceholder")} />
      </label>
      <div className="mb-3 flex flex-wrap gap-x-6 gap-y-2">
        <FilterGroup label={t("containers.hostSw.secFilter")} value={status} onChange={(v) => { setStatus(v); setLimit(PAGE); }} options={[
          { id: "", label: t("containers.hostSw.fAll") },
          { id: "vulnerable", label: `${t("containers.hostSw.fVulnerable")}${data ? ` ${data.counts.vulnerable}` : ""}` },
          { id: "unknown", label: `${t("containers.hostSw.fUnknown")}${data ? ` ${data.counts.unknown}` : ""}` },
          { id: "fixed", label: `${t("containers.hostSw.fFixed")}${data ? ` ${data.counts.fixed}` : ""}` },
        ]} />
        <FilterGroup label={t("containers.hostSw.updFilter")} value={updates} onChange={(v) => { setUpdates(v); setLimit(PAGE); }} options={[
          { id: "", label: t("containers.hostSw.uAll") },
          { id: "updates", label: t("containers.hostSw.uUpdates") },
          { id: "security", label: t("containers.hostSw.uSecurity") },
        ]} />
      </div>
      {list.error && !data ? <ErrorNote message={list.error} /> : null}
      {!data && !list.error ? <Loading what={t("containers.hostSw.title")} /> : null}
      {data && data.items.length === 0 ? <Empty title={t("containers.hostSw.emptyTitle")}>{t("containers.hostSw.emptyText")}</Empty> : null}
      {data && data.items.length > 0 ? (
        <div className="@container/tbl overflow-x-auto">
          <table className="tbl stack">
            <caption>{t("containers.hostSw.caption")}</caption>
            <thead><tr>
              <th scope="col"><span className="th-pad">{t("containers.hostSw.colSoftware")}</span></th>
              <th scope="col"><span className="th-pad">{t("containers.hostSw.colVersion")}</span></th>
              <th scope="col"><span className="th-pad">{t("containers.hostSw.colSecurity")}</span></th>
            </tr></thead>
            <tbody>{data.items.map((item) => (
              <tr key={item.id}>
                <td data-label={t("containers.hostSw.colSoftware")} className="cell-primary">
                  <span className="mono font-semibold [overflow-wrap:anywhere]">{item.name}</span>
                  <span className="mt-0.5 block text-xs text-fg3">{item.context_label ?? t("containers.hostSw.systemPackage")}</span>
                </td>
                <td data-label={t("containers.hostSw.colVersion")}><span className="mono [overflow-wrap:anywhere]">{item.version ?? t("containers.hostSw.notDetermined")}</span>
                  {item.candidate ? <span className="block text-xs text-fg3">{t("containers.hostSw.update")} <span className="mono">{item.candidate}</span>{item.security_update ? <span className="font-semibold text-crit">{t("containers.hostSw.securityShort")}</span> : null}</span> : null}
                </td>
                <td data-label={t("containers.hostSw.colSecurity")} className="stacked:flex-[1_0_100%]">
                  <StatusBadge info={softwareStatus(item.status)} />
                  <FindingLinks findings={item.findings} total={item.findings_total} />
                </td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      ) : null}
      {data && data.items.length < data.total ? (
        <div className="mt-3 flex items-center gap-3">
          <span className="text-sm text-fg3" aria-live="polite">{t("containers.hostSw.of", { n: data.items.length, total: data.total })}</span>
          <Button onClick={() => setLimit(limit + PAGE)}>{t("containers.hostSw.more")}</Button>
        </div>
      ) : null}
    </section>
  );
}
