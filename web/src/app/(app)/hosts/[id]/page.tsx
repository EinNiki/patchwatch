"use client";

import { translateServer } from "@/i18n/serverMessages";
import { PageHeader } from "@/components/PageHeader";
import { Link } from "@/components/Link";
import { useParams, useSearchParams } from "next/navigation";
import { useState } from "react";
import { useApi } from "@/lib/useApi";
import { absTime } from "@/lib/format";
import { HostDetails } from "@/components/HostDetails";
import { HOST_STATUS } from "@/lib/status";
import { HOST_FINDINGS_LIVE, HOST_FINDINGS_PATH, findingsOf, shownStatus, type HostFindings } from "@/lib/hostFindings";
import type { Feed, HistoryRow, Host } from "@/lib/types";
import { HostCves, parseCveFilter } from "@/components/HostCves";
import { StatusBadge } from "@/components/StatusBadge";
import { Mono } from "@/components/Version";
import { RelTime } from "@/components/RelTime";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { Tabs } from "@/components/Tabs";
import { HostSoftware } from "@/components/HostSoftware";
import { HostContainers } from "@/components/HostContainers";
import { HostChecks } from "@/components/HostChecks";
import { HostPatch } from "@/components/HostPatch";
import { useAuth } from "@/components/AuthProvider";
import { can } from "@/lib/roles";
import { useAreas } from "@/lib/areas";
import { feedNotice } from "@/lib/hostCves";
import { useT } from "@/i18n";
import type { Key } from "@/i18n/de";

const LIVE = ["report_received", "host_status", "host_cve_status", "patch_job"] as const;

// label ist ein Wörterbuch-Schlüssel (wird beim Rendern übersetzt)
const CVES_TAB = { id: "cves", label: "nav.cves" } as const;
const SOFTWARE_TAB = { id: "software", label: "nav.software" } as const;
const CONTAINER_TAB = { id: "container", label: "nav.containers" } as const;
const CHECKS_TAB = { id: "checks", label: "nav.checks" } as const;
const PATCH_TAB = { id: "patch", label: "hosts.patch.title" } as const;
type TabId = typeof CVES_TAB.id | typeof SOFTWARE_TAB.id | typeof CONTAINER_TAB.id | typeof CHECKS_TAB.id | typeof PATCH_TAB.id;

export default function HostDetailPage() {
  const t = useT();
  const { id } = useParams<{ id: string }>();
  const host = useApi<Host>(`/hosts/${id}`, 30_000, LIVE);
  const params = useSearchParams();
  const initialFilter = parseCveFilter(params.get("cve"));
  // Deep-Link: ?tab=pakete&filter=updates|security|all
  const { me } = useAuth();
  const canContainers = can(me.permissions, "containers.read");
  const canChecks = can(me.permissions, "monitoring.read");
  const { areas } = useAreas();
  const tabs: { id: TabId; label: Key }[] = [
    CVES_TAB,
    ...(areas.software ? [SOFTWARE_TAB] : []),
    ...(canContainers ? [CONTAINER_TAB] : []),
    ...(canChecks && areas.monitoring ? [CHECKS_TAB] : []),
    PATCH_TAB,
  ];
  // Alt-Links ?tab=pakete führen zur Software-Ansicht (dort Filter „Mit Update“).
  const wantedRaw = params.get("tab");
  const wanted = wantedRaw === "pakete" ? "software" : wantedRaw;
  const initialUpdates = (["updates", "security"].includes(params.get("filter") ?? "") ? params.get("filter") : "") as "" | "updates" | "security";
  const [picked, setTab] = useState<TabId | null>(null);
  // Gewählter Reiter, sonst der per Link gewünschte, sonst der erste sichtbare (ein ausgeblendeter Bereich fällt weg).
  const tab: TabId = [picked, wanted as TabId | null].find((x): x is TabId => !!x && tabs.some((y) => y.id === x)) ?? tabs[0]!.id;
  const history = useApi<HistoryRow[]>(`/hosts/${id}/history?limit=30`, 60_000, LIVE);
  const feeds = useApi<Feed[]>("/feeds", 60_000);
  const findings = useApi<HostFindings[]>(HOST_FINDINGS_PATH, 60_000, HOST_FINDINGS_LIVE);

  if (host.error && !host.data) {
    return (
      <>
        <p className="mb-3">
          <Link href="/">{t("hosts.detail.back")}</Link>
        </p>
        <ErrorNote message={host.error === t("api.404") ? t("hosts.detail.gone") : host.error} />
      </>
    );
  }
  const h = host.data;
  if (!h) return <Loading what={t("hosts.detail.loading")} />;

  const windows = h.os_id === "windows";
  const info = shownStatus(h.status, findingsOf(findings.data, h.id));
  const notice = feedNotice(feeds.data, h.os_id, h.os_codename, h.cve_source_issue ? translateServer(h.cve_source_issue) : null);

  return (
    <>
      <p className="mb-2">
        <Link href="/">{t("hosts.detail.back")}</Link>
      </p>
      <PageHeader
        title={h.name}
        badge={<StatusBadge info={info} />}
        count={
          h.status_changed_at ? (
            <span className="text-xs">
              {t("hosts.detail.statusChanged")} <RelTime iso={h.status_changed_at} />
            </span>
          ) : undefined
        }
      />

      {/* Ab 1280 px (Variante side, bei großer Schrift erst ab 60 rem Inhaltsbreite): CVE-Lage links, Host-Details rechts
          (mitlaufend). Sonst stehen die Details aufklappbar unter den Kacheln. */}
      <div className="@container/hd">
      <div className="side:grid side:grid-cols-[minmax(0,1fr)_20rem] side:items-start side:gap-x-6">
      <div className="min-w-0">
      <Tabs label={t("hosts.detail.areas")} tabs={tabs.map((x) => ({ ...x, label: t(x.label) }))} value={tab} onChange={setTab}>
        {tab === "cves" ? (
          <HostCves
            host={h}
            initialFilter={initialFilter}
            notice={notice}
            details={
              <details className="mb-2 rounded-xs border border-line bg-surface side:hidden">
                <summary className="flex min-h-8 cursor-pointer items-center px-3 text-sm font-semibold max-md:min-h-11">{t("hosts.detail.details")}</summary>
                <div className="border-t border-line px-3 py-2">
                  <HostDetails host={h} feeds={feeds.data} notice={notice} />
                </div>
              </details>
            }
          />
        ) : tab === "container" ? (
          <HostContainers hostId={h.id} />
        ) : tab === "checks" ? (
          <HostChecks hostId={h.id} hostName={h.name} />
        ) : tab === "patch" ? (
          <HostPatch host={h} />
        ) : (
          <HostSoftware hostId={h.id} windows={windows} initialUpdates={initialUpdates} />
        )}
      </Tabs>
      <div>
      <section aria-labelledby="hist" className="mt-6">
        <h2 id="hist" className="mb-2 text-lg font-semibold">
          {t("hosts.detail.history")}
        </h2>
        {history.error && !history.data ? <ErrorNote message={history.error} /> : null}
        {!history.data ? null : history.data.length === 0 ? (
          <Empty title={t("hosts.detail.noDataTitle")}>{t("hosts.detail.noDataText")}</Empty>
        ) : (
          <div className="@container/tbl max-lg:overflow-x-auto">
            <table className="tbl stack">
              <caption>{t("hosts.detail.historyCaption")}</caption>
              <thead>
                <tr>
                  <th scope="col"><span className="th-pad">{t("hosts.detail.colTime")}</span></th>
                  <th scope="col"><span className="th-pad">{t(windows ? "hosts.det.build" : "hosts.det.runningKernel")}</span></th>
                  <th scope="col" className="num"><span className="th-pad">{t("hosts.list.colUpdates")}</span></th>
                  <th scope="col"><span className="th-pad">{t("hosts.detail.colReboot")}</span></th>
                  <th scope="col"><span className="th-pad">{t("hosts.list.colStatus")}</span></th>
                </tr>
              </thead>
              <tbody>
                {history.data.map((r) => (
                  <tr key={r.id}>
                    <td className="cell-primary">
                      <time dateTime={r.received_at}>{absTime(r.received_at)}</time>
                    </td>
                    <td data-label={t(windows ? "hosts.det.build" : "hosts.list.sortKernel")}>
                      <Mono>{r.running_kernel ?? "–"}</Mono>
                    </td>
                    <td data-label={t("hosts.list.colUpdates")} className="num">
                      {r.updates_pending ?? "–"}
                      {r.updates_security ? <span className="text-crit"> ({t("hosts.list.updatesSec", { n: r.updates_security })})</span> : null}
                    </td>
                    <td data-label={t("hosts.detail.colReboot")}>{r.reboot_needed ? t("hosts.detail.needed") : <span className="text-fg3">{t("hosts.detail.no")}</span>}</td>
                    <td className="cell-status lead">
                      <StatusBadge info={HOST_STATUS[r.status]} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      </div>
      </div>
      <aside aria-labelledby="facts" className="no-side:hidden side:sticky side:top-4 side:max-h-[calc(100dvh-2rem)] side:overflow-y-auto rounded-xs border border-line bg-surface p-3">
        <h2 id="facts" className="mb-2 text-base font-semibold">
          {t("hosts.detail.details")}
        </h2>
        <HostDetails host={h} feeds={feeds.data} notice={notice} />
      </aside>
      </div>
      </div>
    </>
  );
}
