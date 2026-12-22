"use client";

import { Link } from "@/components/Link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import { GRAPH_COLORS, GRAPH_STYLES, loadLook, saveLook, type GraphColor, type GraphLook, type GraphStyle } from "@/lib/graphLook";
import { Select } from "@/components/Controls";
import { useApi } from "@/lib/useApi";
import { ChecksSummary } from "@/components/ChecksSummary";
import { FilterGroup } from "@/components/FilterGroup";
import { HostOverview } from "@/components/HostOverview";
import { MetricChart } from "@/components/MetricChart";
import { PageHeader, SectionHeader } from "@/components/PageHeader";
import { ServiceState } from "@/components/ChecksTable";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { num, useT } from "@/i18n";
import { ranges, countServices, groupByHost, parseRange, type Metric, type RangeId, type Series, type Service, type ServiceDetail, type ServiceList } from "@/lib/monitoring";

function MetricPanel({ metric, range, look }: { metric: Metric; range: RangeId; look: GraphLook }) {
  const s = useApi<Series>(`/monitoring/metrics/${metric.id}/series?range=${range}`, 60_000, ["service_state"], undefined, { keepPrevious: true });
  return <MetricChart metric={metric} series={s.data} loading={s.loading || s.stale} look={look} />;
}

/** Alle Diagramme eines Checks; Checks ohne Messwerte (z. B. Ping) zeigen nichts und blenden sich aus. */
function CheckGraphs({ service, range, look }: { service: Service; range: RangeId; look: GraphLook }) {
  const t = useT();
  const d = useApi<ServiceDetail>(`/monitoring/services/${service.id}`, 60_000, ["service_state"], undefined, { keepPrevious: true });
  if (d.error && !d.data) return <ErrorNote message={d.error} />;
  if (!d.data) return <Loading what={t("monitoring.graphs.loadingOf", { name: service.name })} />;
  if (d.data.metrics.length === 0) return null;
  return (
    <section aria-labelledby={`g-${service.id}`} className="mb-8 border-t border-line pt-4 first:border-t-0 first:pt-0">
      <h2 id={`g-${service.id}`} className="mb-3 flex flex-wrap items-center gap-2 text-base font-semibold">
        <Link href={`/checks/${service.id}`} className="font-mono">{service.name}</Link>
        <ServiceState s={service} />
      </h2>
      <div className="grid gap-4 xl:grid-cols-2">
        {d.data.metrics.map((m) => (
          <MetricPanel key={m.id} metric={m} range={range} look={look} />
        ))}
      </div>
    </section>
  );
}

/** Graphen: Hostliste wie bei den Checks; ein Klick auf einen Host zeigt die Graphen all seiner Checks, `?check=` nur einen. */
export default function GraphsPage() {
  const t = useT();
  const params = useSearchParams();
  const [range, setRange] = useState<RangeId>(parseRange(params.get("range")));
  // Aussehen: nur im Browser gemerkt (localStorage), nichts davon verlässt den Rechner.
  const [look, setLook] = useState<GraphLook>(loadLook);
  const change = (l: GraphLook) => {
    setLook(l);
    saveLook(l);
  };
  const list = useApi<ServiceList>("/monitoring/services", 60_000, ["service_state"], undefined, { keepPrevious: true });
  const items = list.data?.items ?? [];
  const checkId = params.get("check");
  const hostKey = params.get("host") ?? (checkId ? (items.find((s) => String(s.id) === checkId)?.host_id ?? "none").toString() : null);
  const group = hostKey ? groupByHost(items).find((g) => g.key === hostKey) : undefined;
  const shown = group ? group.items.filter((s) => !checkId || String(s.id) === checkId) : [];
  const groups = groupByHost(items);

  return (
    <>
      <PageHeader title={group ? t("monitoring.graphs.titleHost", { name: group.name }) : t("monitoring.graphs.title")} description={t("monitoring.graphs.description")} />
      {group ? (
        <SectionHeader
          actions={undefined}
        >
          <div className="flex flex-wrap items-center gap-3">
            <Link href="/graphs" className="text-sm">{t("monitoring.graphs.backAll")}</Link>
            <FilterGroup label={t("monitoring.graphs.range")} options={ranges()} value={range} onChange={setRange} />
            <div className="w-44 max-w-full">
              <Select value={look.style} onChange={(e) => change({ ...look, style: e.target.value as GraphStyle })} aria-label={t("monitoring.graphs.style")}>
                {GRAPH_STYLES.map((o) => (
                  <option key={o.id} value={o.id}>{t(o.label)}</option>
                ))}
              </Select>
            </div>
            <div className="w-32 max-w-full">
              <Select value={look.color} onChange={(e) => change({ ...look, color: e.target.value as GraphColor })} aria-label={t("monitoring.graphs.color")}>
                {GRAPH_COLORS.map((o) => (
                  <option key={o.id} value={o.id}>{t(o.label)}</option>
                ))}
              </Select>
            </div>
          </div>
        </SectionHeader>
      ) : null}
      {list.error && !list.data ? <ErrorNote message={list.error} /> : null}
      {!list.data ? (
        list.error ? null : <Loading what={t("monitoring.graphs.loading")} />
      ) : items.length === 0 ? (
        <Empty title={t("monitoring.graphs.emptyTitle")}>{t("monitoring.graphs.emptyText")}</Empty>
      ) : !group ? (
        <>
          <ChecksSummary
            counts={list.data.counts}
            hostCounts={countServices(groups.map((g) => ({ ...g.items[0], state: g.worst, ack: null })))}
            info={[
              [t("monitoring.graphs.infoView"), t("monitoring.graphs.infoAll")],
              [t("monitoring.graphs.infoHosts"), num(groups.length)],
              [t("monitoring.graphs.infoChecks"), num(list.data.counts.total)],
            ]}
          />
          <HostOverview groups={groups} href={(k) => `/graphs?host=${k}`} caption={t("monitoring.graphs.hostsCaption")} />
        </>
      ) : (
        <div className="mt-5">
          {shown.map((s) => (
            <CheckGraphs key={s.id} service={s} range={range} look={look} />
          ))}
        </div>
      )}
    </>
  );
}
