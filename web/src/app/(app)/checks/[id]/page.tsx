"use client";

import { Link } from "@/components/Link";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";
import { api } from "@/lib/api";
import { toast } from "@/lib/toastStore";
import { can } from "@/lib/roles";
import { useApi } from "@/lib/useApi";
import { absTime } from "@/lib/format";
import { useAuth } from "@/components/AuthProvider";
import { Button } from "@/components/Controls";
import { ServiceState } from "@/components/ChecksTable";
import { AckDialog, CheckSettingsDialog, MaintenanceDialog, PassiveToken } from "@/components/CheckDialogs";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Dialog } from "@/components/Dialog";
import { FilterGroup } from "@/components/FilterGroup";
import { MetricChart } from "@/components/MetricChart";
import { Panel, Rows } from "@/components/Panel";
import { PageHeader, SectionHeader } from "@/components/PageHeader";
import { RelTime } from "@/components/RelTime";
import { StatusBadge } from "@/components/StatusBadge";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { Mono } from "@/components/Version";
import { useT } from "@/i18n";
import type { Key } from "@/i18n/de";
import { translateServer } from "@/i18n/serverMessages";
import {
  categoryLabel,
  kindLabel,
  ranges,
  formatDuration,
  formatValue,
  freshnessText,
  maintenanceScope,
  parseRange,
  stateInfo,
  type Metric,
  type RangeId,
  type ResultRow,
  type Series,
  type ServiceDetail,
} from "@/lib/monitoring";

const SOURCE_LABEL: Record<ResultRow["source"], Key> = {
  agent: "monitoring.detail.srcAgent",
  passive: "monitoring.detail.srcPassive",
  external: "monitoring.detail.srcExternal",
  freshness: "monitoring.detail.srcFreshness",
};

function MetricPanel({ metric, range }: { metric: Metric; range: RangeId }) {
  const s = useApi<Series>(`/monitoring/metrics/${metric.id}/series?range=${range}`, 60_000, ["service_state"], undefined, { keepPrevious: true });
  return <MetricChart metric={metric} series={s.data} loading={s.loading || s.stale} />;
}

/** Ein Check: Zustand, Ausgabe, Graphen der Messwerte (Zeitraum wählbar), Verlauf und Aktionen. */
export default function CheckDetailPage() {
  const t = useT();
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const params = useSearchParams();
  const { me } = useAuth();
  const canWrite = can(me.permissions, "monitoring.write");
  const canOperate = can(me.permissions, "monitoring.operate");
  const [range, setRange] = useState<RangeId>(parseRange(params.get("range")));
  const [limit, setLimit] = useState(50);
  const [dialog, setDialog] = useState<null | "ack" | "maint" | "settings" | "rotate" | "delete">(null);
  const [token, setToken] = useState<string | null>(null);
  const svc = useApi<ServiceDetail>(`/monitoring/services/${id}`, 60_000, ["service_state"]);
  const results = useApi<{ items: ResultRow[] }>(`/monitoring/services/${id}/results?limit=${limit}`, 60_000, ["service_state"], undefined, { keepPrevious: true });

  if (svc.error && !svc.data) {
    return (
      <>
        <p className="mb-3">
          <Link href="/checks">{t("monitoring.detail.backAll")}</Link>
        </p>
        <ErrorNote message={svc.error === t("api.404") ? t("monitoring.detail.notFound") : svc.error} />
      </>
    );
  }
  const s = svc.data;
  if (!s) return <Loading what={t("monitoring.detail.loading")} />;
  const reload = () => void Promise.all([svc.reload(), results.reload()]);
  const problem = s.hard_state !== null && s.hard_state > 0;

  async function unack() {
    try {
      await api.del(`/monitoring/services/${s!.id}/ack`, { what: t("monitoring.detail.unackFailed") });
      toast.success(t("monitoring.detail.unacked"));
      reload();
    } catch {
      /* Toast kommt vom API-Client. */
    }
  }

  async function rotate() {
    setDialog(null);
    try {
      const r = await api.post<{ token: string }>(`/monitoring/services/${s!.id}/token`, {}, { what: t("monitoring.detail.rotateFailed") });
      setToken(r.token);
    } catch {
      /* Toast kommt vom API-Client. */
    }
  }

  async function remove() {
    setDialog(null);
    try {
      await api.del(`/monitoring/services/${s!.id}`, { what: t("monitoring.detail.deleteFailed") });
      toast.success(t("monitoring.detail.deleted", { name: s!.name }));
      router.push("/checks");
    } catch {
      /* Toast kommt vom API-Client. */
    }
  }

  return (
    <>
      <p className="mb-2">
        <Link href={s.host_id ? `/hosts/${s.host_id}?tab=checks` : "/checks"}>{s.host ? t("monitoring.detail.backHost", { host: s.host }) : t("monitoring.detail.backAll")}</Link>
      </p>
      <PageHeader title={s.host ? t("monitoring.detail.titleHost", { name: s.name, host: s.host }) : t("monitoring.detail.title", { name: s.name })} badge={<ServiceState s={s} />} />
      <div className="mb-4 grid gap-3 lg:grid-cols-[minmax(16rem,1fr)_minmax(0,2.4fr)_minmax(14rem,1fr)]">
        <Panel title={t("monitoring.detail.info")}>
          <Rows
            rows={[
              [t("monitoring.detail.rKind"), kindLabel(s.kind)],
              [t("monitoring.detail.rCategory"), categoryLabel(s.category)],
              [t("monitoring.detail.rHost"), s.host ?? "–"],
              [t("monitoring.detail.rInterval"), formatDuration(s.interval_secs)],
              [t("monitoring.detail.rMissing"), freshnessText(s)],
              [t("monitoring.detail.rNotify"), s.notify ? t("monitoring.detail.on") : t("monitoring.detail.off")],
              ...(s.external
                ? ([[t("monitoring.detail.rTarget"), <Mono key="t">{s.external.type.toUpperCase()} {s.external.target}{s.external.port ? `:${s.external.port}` : ""}</Mono>]] as [string, React.ReactNode][])
                : []),
            ]}
          />
        </Panel>
        <Panel title={s.host ? t("monitoring.detail.titleHost", { name: s.name, host: s.host }) : t("monitoring.detail.title", { name: s.name })}>
          <Rows
            rows={[
              [t("monitoring.detail.rState"), <ServiceState key="s" s={s} />],
              [t("monitoring.detail.rOutput"), <Mono key="o">{s.output ? translateServer(s.output) : t("monitoring.detail.noResult")}</Mono>],
              ...(s.metrics.length
                ? ([[t("monitoring.detail.rMetrics"), <span key="m" className="flex flex-wrap gap-x-4 gap-y-0.5 tabular-nums">{s.metrics.map((m) => <span key={m.id}><span className="text-fg3">{m.label}</span> {formatValue(m.last_value, m.unit)}</span>)}</span>]] as [string, React.ReactNode][])
                : []),
              [t("monitoring.detail.rAttempt"), `${s.attempt}/${s.max_attempts} (${s.state_type === "hard" ? t("monitoring.detail.hard") : t("monitoring.detail.soft")})`],
              [t("monitoring.detail.rLastRun"), <RelTime key="l" iso={s.last_check_at} />],
              [t("monitoring.detail.rSince"), <RelTime key="c" iso={s.last_change_at} />],
              [t("monitoring.detail.rLastOk"), <RelTime key="k" iso={s.last_ok_at} />],
              [t("monitoring.detail.rDuration"), s.duration_ms !== null ? formatDuration(s.duration_ms / 1000) : "–"],
              [t("monitoring.detail.rFlapping"), s.flapping ? t("monitoring.detail.yes", { p: Math.round(s.flap_percent) }) : t("monitoring.detail.no")],
              ...(s.ack
                ? ([[t("monitoring.detail.rAck"), <span key="a">{t("monitoring.detail.ackBy", { by: s.ack.by ?? "" })} <RelTime iso={s.ack.at} />{s.ack.comment ? `: ${s.ack.comment}` : ""}</span>]] as [string, React.ReactNode][])
                : []),
              ...s.maintenance.filter((m) => !m.past).map((m): [string, React.ReactNode] => [
                m.active ? t("monitoring.detail.maintActive") : t("monitoring.detail.maintPlanned"),
                <span key={m.id}>{maintenanceScope(m)} {t("monitoring.detail.until")} <time dateTime={m.ends_at}>{absTime(m.ends_at)}</time>{m.comment ? `: ${m.comment}` : ""}</span>,
              ]),
            ]}
          />
          {s.long_output ? <pre data-selectable className="m-0 max-h-48 overflow-auto border-t border-line bg-sunk px-3 py-2 text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">{s.long_output}</pre> : null}
        </Panel>
        <Panel title={t("monitoring.detail.actions")}>
          <div className="flex flex-col items-stretch gap-2 p-3 [&>button]:w-full">
            {canOperate && problem && !s.ack ? <Button onClick={() => setDialog("ack")}>{t("monitoring.detail.ack")}</Button> : null}
            {canOperate && s.ack ? <Button onClick={() => void unack()}>{t("monitoring.detail.unack")}</Button> : null}
            {canOperate ? <Button onClick={() => setDialog("maint")}>{t("monitoring.detail.maint")}</Button> : null}
            {canWrite ? <Button onClick={() => setDialog("settings")}>{t("monitoring.detail.settings")}</Button> : null}
            {canWrite && s.kind === "passive" ? <Button onClick={() => setDialog("rotate")}>{t("monitoring.detail.rotate")}</Button> : null}
            {canWrite ? (
              <Button variant="danger" onClick={() => setDialog("delete")}>
                {t("monitoring.detail.delete")}
              </Button>
            ) : null}
            {!canOperate && !canWrite ? <p className="m-0 text-sm text-fg3">{t("monitoring.detail.readOnly")}</p> : null}
          </div>
        </Panel>
      </div>

      <section aria-labelledby="mx-h" className="mt-2">
        <SectionHeader id="mx-h" title={t("monitoring.detail.metricsTitle")}>
          <FilterGroup label={t("monitoring.detail.range")} options={ranges()} value={range} onChange={setRange} />
        </SectionHeader>
        {s.metrics.length === 0 ? (
          <Empty title={t("monitoring.detail.noMetrics")}>{t("monitoring.detail.noMetricsText")}</Empty>
        ) : (
          <div className="grid gap-6 xl:grid-cols-2">
            {s.metrics.map((m) => (
              <MetricPanel key={m.id} metric={m} range={range} />
            ))}
          </div>
        )}
      </section>

      <section aria-labelledby="rs-h" className="mt-6">
        <SectionHeader id="rs-h" title={t("monitoring.detail.history")} />
        {results.error && !results.data ? <ErrorNote message={results.error} /> : null}
        {!results.data ? null : results.data.items.length === 0 ? (
          <Empty title={t("monitoring.detail.noResults")} />
        ) : (
          <div className="@container/tbl max-lg:overflow-x-auto">
            <table className="tbl stack">
              <caption>{t("monitoring.detail.resultsCaption", { name: s.name })}</caption>
              <thead>
                <tr>
                  <th scope="col"><span className="th-pad">{t("monitoring.detail.colTime")}</span></th>
                  <th scope="col"><span className="th-pad">{t("monitoring.detail.colStatus")}</span></th>
                  <th scope="col"><span className="th-pad">{t("monitoring.detail.colOutput")}</span></th>
                  <th scope="col"><span className="th-pad">{t("monitoring.detail.colSource")}</span></th>
                </tr>
              </thead>
              <tbody>
                {results.data.items.map((r) => (
                  <tr key={r.id}>
                    <td className="cell-primary whitespace-nowrap">
                      <time dateTime={r.at}>{absTime(r.at)}</time>
                    </td>
                    <td data-label={t("monitoring.detail.colStatus")} className="cell-status">
                      <span className="inline-flex items-center gap-1">
                        <StatusBadge info={stateInfo(r.state)} />
                        {r.state > 0 && r.state_type === "soft" ? <span className="text-xs text-fg3">{t("monitoring.detail.softLabel")}</span> : null}
                      </span>
                    </td>
                    <td data-label={t("monitoring.detail.colOutput")} className="stacked:flex-[1_0_100%] [overflow-wrap:anywhere]">
                      <Mono>{translateServer(r.output)}</Mono>
                    </td>
                    <td data-label={t("monitoring.detail.colSource")} className="whitespace-nowrap">
                      {t(SOURCE_LABEL[r.source])}
                      {r.duration_ms !== null ? <span className="block text-xs text-fg3">{formatDuration(r.duration_ms / 1000)}</span> : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {results.data.items.length >= limit && limit < 500 ? (
              <Button variant="ghost" className="mt-1" onClick={() => setLimit((l) => Math.min(500, l + 100))}>
                {t("monitoring.detail.older")}
              </Button>
            ) : null}
          </div>
        )}
      </section>

      {dialog === "ack" ? <AckDialog open onClose={() => setDialog(null)} onDone={reload} service={s} /> : null}
      {dialog === "maint" ? (
        <MaintenanceDialog open onClose={() => setDialog(null)} onDone={reload} scope={{ service_id: s.id }} label={t("monitoring.scope.check", { name: s.name })} />
      ) : null}
      {dialog === "settings" ? <CheckSettingsDialog open onClose={() => setDialog(null)} onDone={reload} service={s} /> : null}
      <ConfirmDialog
        open={dialog === "rotate"}
        title={t("monitoring.detail.rotateTitle")}
        confirmLabel={t("monitoring.detail.rotateTitle")}
        onConfirm={() => void rotate()}
        onCancel={() => setDialog(null)}
      >
        {t("monitoring.detail.rotatePre")} <strong>{s.name}</strong> {t("monitoring.detail.rotatePost")}
      </ConfirmDialog>
      <ConfirmDialog
        open={dialog === "delete"}
        title={t("monitoring.detail.deleteTitle")}
        confirmLabel={t("monitoring.detail.deleteTitle")}
        danger
        onConfirm={() => void remove()}
        onCancel={() => setDialog(null)}
      >
        <strong>{s.name}</strong> {t("monitoring.detail.deleteText")}
        {s.kind === "agent" ? t("monitoring.detail.deleteAgent") : ""}
      </ConfirmDialog>
      <Dialog open={token !== null} title={t("monitoring.detail.newToken", { name: s.name })} onClose={() => setToken(null)} dismissible={false}>
        {token ? <PassiveToken name={s.name} token={token} onDone={() => setToken(null)} /> : null}
      </Dialog>
    </>
  );
}
