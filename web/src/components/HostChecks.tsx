"use client";

import { useState } from "react";
import { useApi } from "@/lib/useApi";
import { can } from "@/lib/roles";
import { useAuth } from "@/components/AuthProvider";
import { Button } from "@/components/Controls";
import { ChecksTable } from "@/components/ChecksTable";
import { ChecksSummary } from "@/components/ChecksSummary";
import { MaintenanceDialog, NewCheckDialog } from "@/components/CheckDialogs";
import { FilterGroup } from "@/components/FilterGroup";
import { NavIcon } from "@/components/Icons";
import { SectionHeader } from "@/components/PageHeader";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { Mono } from "@/components/Version";
import { RelTime } from "@/components/RelTime";
import { num, useT } from "@/i18n";
import { problemFilters, isProblem, type ProblemFilter, type ServiceList } from "@/lib/monitoring";

/** Reiter „Checks“ der Host-Seite: alle Checks des Hosts (Agent, passiv oder extern zugeordnet) mit Zustand und Ausgabe. */
export function HostChecks({ hostId, hostName }: { hostId: number; hostName: string }) {
  const t = useT();
  const { me } = useAuth();
  const canWrite = can(me.permissions, "monitoring.write");
  const canOperate = can(me.permissions, "monitoring.operate");
  const [filter, setFilter] = useState<ProblemFilter>("all");
  const [adding, setAdding] = useState(false);
  const [maint, setMaint] = useState(false);
  const list = useApi<ServiceList>(`/monitoring/services?host_id=${hostId}`, 60_000, ["service_state"], undefined, { keepPrevious: true });
  const data = list.data;
  const rows = (data?.items ?? []).filter((s) => filter === "all" || isProblem(s.state));
  const items = data?.items ?? [];
  const lastRun = items.reduce<string | null>((m, s) => (s.last_check_at && (!m || s.last_check_at > m) ? s.last_check_at : m), null);
  const facts: [string, React.ReactNode][] = [
    [t("monitoring.host.checks"), num(items.length)],
    [t("monitoring.host.factProblems"), num(items.filter((s) => isProblem(s.state)).length)],
    [t("monitoring.host.factLastRun"), lastRun ? <RelTime iso={lastRun} /> : "–"],
    [t("monitoring.host.factMaint"), num(items.filter((s) => s.in_maintenance).length)],
    [t("monitoring.host.factAck"), num(items.filter((s) => s.ack).length)],
  ];

  return (
    <section aria-labelledby="chk-h" className="min-w-0">
      <SectionHeader
        id="chk-h"
        title={t("monitoring.host.title")}
        actions={
          <>
            {canOperate && data && data.items.length > 0 ? (
              <Button onClick={() => setMaint(true)}>{t("monitoring.host.maintPlan")}</Button>
            ) : null}
            {canWrite ? (
              <Button variant="primary" onClick={() => setAdding(true)}>
                <NavIcon name="plus" />
                {t("monitoring.host.addCheck")}
              </Button>
            ) : null}
          </>
        }
      />
      {list.error && !data ? <ErrorNote message={list.error} /> : null}
      {!data ? (
        list.error ? null : <Loading what={t("monitoring.host.loading")} />
      ) : data.items.length === 0 ? (
        <Empty title={t("monitoring.host.emptyTitle")}>
          {t("monitoring.host.emptyPre")} <Mono>/etc/patchwatch/checks.d/*.toml</Mono> {t("monitoring.host.emptyMid")} <Mono>.example</Mono>
          {t("monitoring.host.emptyPost")}
        </Empty>
      ) : (
        <>
          {/* Eckdaten in einer Zeile statt eines fast leeren Übersichtskastens. */}
          <dl className="mb-3 flex flex-wrap gap-x-6 gap-y-1 text-sm" aria-label={t("monitoring.sum.overview")}>
            {facts.map(([k, v]) => (
              <div key={k} className="flex items-center gap-1.5">
                <dt className="text-fg3">{k}</dt>
                <dd className="tabular-nums">{v}</dd>
              </div>
            ))}
          </dl>
          <ChecksSummary counts={data.counts} />
          <div className="mb-2">
            <FilterGroup label={t("monitoring.host.filter")} options={problemFilters()} value={filter} onChange={setFilter} />
          </div>
          {rows.length === 0 ? (
            <Empty title={t("monitoring.host.noProblems")}>{t("monitoring.host.noProblemsText")}</Empty>
          ) : (
            <ChecksTable items={rows} caption={t("monitoring.host.caption", { host: hostName, n: rows.length, total: data.items.length })} showHost={false} />
          )}
        </>
      )}
      {adding ? <NewCheckDialog open onClose={() => setAdding(false)} onCreated={() => void list.reload()} hostId={hostId} /> : null}
      {maint ? <MaintenanceDialog open onClose={() => setMaint(false)} onDone={() => void list.reload()} scope={{ host_id: hostId }} label={t("monitoring.host.scopeHost", { name: hostName })} /> : null}
    </section>
  );
}
