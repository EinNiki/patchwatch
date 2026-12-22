"use client";

import { Link } from "@/components/Link";
import { useState } from "react";
import { useApi } from "@/lib/useApi";
import { useDebounced } from "@/lib/useDebounced";
import { useOffset } from "@/lib/useOffset";
import { TextInput } from "@/components/Controls";
import { FilterGroup } from "@/components/FilterGroup";
import { SectionHeader } from "@/components/PageHeader";
import { Paged } from "@/components/Paged";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { Icon } from "@/components/Icons";
import { StatusBadge } from "@/components/StatusBadge";
import { FindingLinks } from "@/components/FindingLinks";
import { softwareStatus, type SoftwareResponse } from "@/lib/software";
import { listNotices } from "@/lib/packages";
import type { PackagesResponse, UpdateItem } from "@/lib/types";
import { useT } from "@/i18n";

const PAGE = 50;
const LIVE = ["report_received", "host_cve_status", "software_inventory"] as const;

/** Reiter „Software“ der Host-Seite: Software dieses Hosts mit Sicherheitslage und direkten Links zu den CVEs. */
export function HostSoftware({ hostId, windows, initialUpdates = "" }: { hostId: number; windows: boolean; initialUpdates?: "" | "updates" | "security" }) {
  const t = useT();
  const [status, setStatus] = useState("");
  const [updates, setUpdates] = useState<"" | "updates" | "security">(windows ? "" : initialUpdates);
  const [text, setText] = useState("");
  const q = useDebounced(text.trim(), 250);
  const filters = `host_id=${hostId}&limit=${PAGE}${q ? `&q=${encodeURIComponent(q)}` : ""}${status ? `&status=${status}` : ""}${updates ? `&updates=${updates}` : ""}`;
  const [offset, setOffset] = useOffset(filters);
  const list = useApi<SoftwareResponse>(`/software?${filters}&offset=${offset}`, 60_000, LIVE, undefined, { keepPrevious: true });
  const data = list.data;
  const packages = useApi<PackagesResponse>(`/hosts/${hostId}/packages?limit=1`, 0, ["report_received"], undefined, { keepPrevious: true });
  const notices = packages.data ? listNotices(packages.data.host, undefined, windows) : [];

  return (
    <section aria-labelledby="sw-h">
      <SectionHeader
        id="sw-h"
        title={data ? t("containers.hostSw.titleCount", { n: data.total }) : t("containers.hostSw.title")}
        actions={<Link href={`/software?host_id=${hostId}`} className="inline-flex min-h-8 items-center max-md:min-h-11">{t("containers.hostSw.open")}</Link>}
      />
      {notices.map((text) => (
        <p key={text} role="note" className="mb-3 flex max-w-prose items-start gap-2 text-sm text-fg2">
          <span className="mt-0.5 text-warn"><Icon name="warn" size={14} /></span>
          {text}
        </p>
      ))}
      {windows ? <WindowsUpdates hostId={hostId} /> : null}
      <label className="mb-3 flex max-w-sm flex-col gap-1 text-sm font-semibold">
        {t("containers.hostSw.search")}
        <TextInput type="search" maxLength={200} value={text} onChange={(e) => setText(e.target.value)} placeholder={windows ? undefined : t("containers.hostSw.searchPlaceholder")} />
      </label>
      <div className="mb-3 flex flex-wrap gap-x-6 gap-y-2">
        <FilterGroup label={t("containers.hostSw.secFilter")} value={status} onChange={setStatus} options={[
          { id: "", label: t("containers.hostSw.fAll") },
          { id: "vulnerable", label: `${t("containers.hostSw.fVulnerable")}${data ? ` ${data.counts.vulnerable}` : ""}` },
          { id: "unknown", label: `${t("containers.hostSw.fUnknown")}${data ? ` ${data.counts.unknown}` : ""}` },
          { id: "fixed", label: `${t("containers.hostSw.fFixed")}${data ? ` ${data.counts.fixed}` : ""}` },
        ]} />
        {windows ? null : <FilterGroup label={t("containers.hostSw.updFilter")} value={updates} onChange={setUpdates} options={[
          { id: "", label: t("containers.hostSw.uAll") },
          { id: "updates", label: t("containers.hostSw.uUpdates") },
          { id: "security", label: t("containers.hostSw.uSecurity") },
        ]} />}
      </div>
      {list.error && (list.stale || !data) ? <ErrorNote message={list.error} /> : null}
      {!data && !list.error ? <Loading what={t("containers.hostSw.title")} /> : null}
      {data ? (
        <Paged what={t("containers.hostSw.title")} offset={offset} size={PAGE} total={data.total} updating={list.stale} onChange={setOffset}>
          {data.items.length === 0 ? <Empty title={t("containers.hostSw.emptyTitle")}>{t("containers.hostSw.emptyText")}</Empty> : <div className="@container/tbl overflow-x-auto">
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
                    {windows && !item.context_label ? null : <span className="mt-0.5 block text-xs text-fg3">{item.context_label ?? t("containers.hostSw.systemPackage")}</span>}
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
          </div>}
        </Paged>
      ) : null}
    </section>
  );
}

/** Open Windows updates. They belong to the system, not to one of the listed programs, so the list below cannot show them. */
function WindowsUpdates({ hostId }: { hostId: number }) {
  const t = useT();
  const list = useApi<{ items: UpdateItem[] | null }>(`/hosts/${hostId}/updates`, 0, ["report_received"]);
  const items = list.data?.items;
  if (list.error && !list.data) return <ErrorNote message={list.error} />;
  if (!items) return null;
  return (
    <div className="mb-4">
      <h3 className="m-0 mb-1 text-sm font-semibold">{t("containers.hostSw.winUpdates", { n: items.length })}</h3>
      {items.length === 0 ? (
        <p className="m-0 text-sm text-fg2">{t("containers.hostSw.winNone")}</p>
      ) : (
        <ul className="m-0 list-none divide-y divide-line border-y border-line p-0 text-sm">
          {items.map((u) => (
            <li key={u.name} className="py-2 [overflow-wrap:anywhere]">
              {u.name}
              {u.security ? <span className="font-semibold text-crit"> · {t("containers.hostSw.uSecurity")}</span> : null}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
