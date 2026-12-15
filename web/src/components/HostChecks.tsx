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
          <ChecksSummary counts={data.counts} info={[[t("monitoring.host.checks"), num(data.counts.total)]]} />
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
