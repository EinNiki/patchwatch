"use client";

import { Link } from "@/components/Link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import { api } from "@/lib/api";
import { toast } from "@/lib/toastStore";
import { can } from "@/lib/roles";
import { useApi } from "@/lib/useApi";
import { useDebounced } from "@/lib/useDebounced";
import { useAuth } from "@/components/AuthProvider";
import { Button, Select } from "@/components/Controls";
import { ChecksSummary } from "@/components/ChecksSummary";
import { Panel } from "@/components/Panel";
import { HostOverview } from "@/components/HostOverview";
import { ChecksTable } from "@/components/ChecksTable";
import { MaintenanceDialog, NewCheckDialog } from "@/components/CheckDialogs";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { FilterGroup } from "@/components/FilterGroup";
import { NavIcon } from "@/components/Icons";
import { PageHeader, SectionHeader } from "@/components/PageHeader";
import { RelTime } from "@/components/RelTime";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { Mono } from "@/components/Version";
import { CATEGORIES, categoryLabel, problemFilters, countServices, groupByHost, maintenanceScope, pickHost, type Category, type Maintenance, type ProblemFilter, type ServiceList } from "@/lib/monitoring";
import { num, useT } from "@/i18n";

/** Alle Checks über alle Hosts (Probleme zuerst), Filter und Wartungsfenster. */
export default function ChecksPage() {
  const t = useT();
  const params = useSearchParams();
  const { me } = useAuth();
  const canWrite = can(me.permissions, "monitoring.write");
  const canOperate = can(me.permissions, "monitoring.operate");
  const [filter, setFilter] = useState<ProblemFilter>(params.get("filter") === "problems" ? "problems" : "all");
  const [category, setCategory] = useState<"" | Category>("");
  const [text, setText] = useState("");
  const q = useDebounced(text.trim(), 250);
  const [adding, setAdding] = useState(false);
  const [maint, setMaint] = useState(false);
  const [removing, setRemoving] = useState<Maintenance | null>(null);
  const path = `/monitoring/services?${filter === "problems" ? "problems=1&" : ""}${category ? `category=${category}&` : ""}${q ? `q=${encodeURIComponent(q)}` : ""}`;
  const list = useApi<ServiceList>(path, 60_000, ["service_state"], undefined, { keepPrevious: true });
  const windows = useApi<{ items: Maintenance[] }>("/monitoring/maintenance", 60_000);
  const data = list.data;
  const hostKey = params.get("host");
  const picked = data ? pickHost(data.items, hostKey) : null;
  const upcoming = (windows.data?.items ?? []).filter((m) => !m.past);

  async function removeWindow(m: Maintenance) {
    setRemoving(null);
    try {
      await api.del(`/monitoring/maintenance/${m.id}`, { what: t("monitoring.checks.mwEndFailed") });
      toast.success(t("monitoring.checks.mwEnded"));
      await Promise.all([windows.reload(), list.reload()]);
    } catch {
      /* Der API-Client hat den Fehler als Toast gemeldet. */
    }
  }

  return (
    <>
      <PageHeader
        title={picked ? t("monitoring.checks.titleHost", { title: picked.title }) : t("monitoring.checks.title")}
        count={data ? num(picked ? picked.items.length : data.counts.total) : undefined}
        description={t("monitoring.checks.description")}
      />
      <SectionHeader
        actions={
          <>
            {canOperate ? <Button onClick={() => setMaint(true)}>{t("monitoring.checks.maintPlan")}</Button> : null}
            {canWrite ? (
              <Button variant="primary" onClick={() => setAdding(true)}>
                <NavIcon name="plus" />
                {t("monitoring.checks.addCheck")}
              </Button>
            ) : null}
          </>
        }
      >
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="search"
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder={t("monitoring.checks.searchPlaceholder")}
            aria-label={t("monitoring.checks.searchLabel")}
            className="min-h-8 w-64 max-w-full rounded-[3px] border border-control bg-sunk px-2 py-1 text-sm text-fg placeholder:text-fg3 max-md:min-h-11"
          />
          <FilterGroup label={t("monitoring.checks.filter")} options={problemFilters()} value={filter} onChange={setFilter} />
          <div className="w-44 max-w-full">
            <Select value={category} onChange={(e) => setCategory(e.target.value as "" | Category)} aria-label={t("monitoring.checks.category")}>
            <option value="">{t("monitoring.checks.allCategories")}</option>
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {categoryLabel(c)}
              </option>
            ))}
          </Select>
          </div>
        </div>
      </SectionHeader>
      {list.error && !data ? <ErrorNote message={list.error} /> : null}
      {!data ? (
        list.error ? null : <Loading what={t("monitoring.checks.loading")} />
      ) : (
        <>
          <ChecksSummary
            counts={picked ? countServices(picked.items) : data.counts}
            hostCounts={picked ? undefined : countServices(groupByHost(data.items).map((g) => ({ ...g.items[0], state: g.worst, ack: null })))}
            info={[
              [t("monitoring.checks.infoView"), picked ? t("monitoring.checks.infoViewHost", { name: picked.title }) : t("monitoring.checks.infoViewAll")],
              [t("monitoring.checks.infoHosts"), num(groupByHost(data.items).length)],
              [t("monitoring.checks.infoChecks"), num(picked ? picked.items.length : data.counts.total)],
              [t("monitoring.checks.infoUser"), me.display_name || me.username],
            ]}
          />
          {picked ? (
            <p className="mb-2 text-sm">
              <Link href="/checks">{t("monitoring.checks.backAll")}</Link>
            </p>
          ) : null}
          {data.items.length === 0 ? (
            <Empty title={filter === "problems" && !q && !category ? t("monitoring.checks.emptyNoProblems") : data.counts.total === 0 && !q && !category ? t("monitoring.checks.emptyNone") : t("monitoring.checks.emptyNoHits")}>
              {data.counts.total === 0 && !q && !category ? (
                <>
                  {t("monitoring.checks.emptyNonePre")} <Mono>/etc/patchwatch/checks.d/</Mono> {t("monitoring.checks.emptyNoneMid")} <Mono>.example</Mono>
                  {t("monitoring.checks.emptyNonePost")}
                </>
              ) : filter === "problems" ? (
                t("monitoring.checks.emptyAllOk")
              ) : (
                t("monitoring.checks.emptySearch")
              )}
            </Empty>
          ) : picked ? (
            <Panel title={t("monitoring.checks.detailsFor", { title: picked.title })} footer={t("monitoring.checks.entries", { n: picked.items.length, total: picked.items.length })}>
              <ChecksTable items={picked.items} caption={t("monitoring.checks.tableCaption", { n: picked.items.length })} showHost={hostKey === "all"} />
            </Panel>
          ) : (
            <Panel title={t("monitoring.checks.hostDetails")} footer={t("monitoring.checks.entries", { n: groupByHost(data.items).length, total: groupByHost(data.items).length })}>
              <HostOverview groups={groupByHost(data.items)} href={(k) => `/checks?host=${k}`} caption={t("monitoring.checks.hostsCaption")} />
            </Panel>
          )}
        </>
      )}

      {upcoming.length > 0 ? (
        <section aria-labelledby="mw-h" className="mt-6">
          <SectionHeader id="mw-h" title={t("monitoring.checks.mwTitle")} />
          <div className="@container/tbl max-lg:overflow-x-auto">
            <table className="tbl stack">
              <caption>{t("monitoring.checks.mwCaption")}</caption>
              <thead>
                <tr>
                  <th scope="col"><span className="th-pad">{t("monitoring.checks.mwFor")}</span></th>
                  <th scope="col"><span className="th-pad">{t("monitoring.checks.mwPeriod")}</span></th>
                  <th scope="col"><span className="th-pad">{t("monitoring.checks.mwComment")}</span></th>
                  <th scope="col"><span className="th-pad">{t("monitoring.checks.mwAction")}</span></th>
                </tr>
              </thead>
              <tbody>
                {upcoming.map((m) => (
                  <tr key={m.id}>
                    <td className="cell-primary">
                      {maintenanceScope(m)}
                      <span className="block text-xs text-fg3">{t(m.active ? "monitoring.checks.mwActive" : "monitoring.checks.mwPlanned", { by: m.created_by })}</span>
                    </td>
                    <td data-label={t("monitoring.checks.mwPeriod")}>
                      <RelTime iso={m.starts_at} /> {t("monitoring.checks.mwTo")} <RelTime iso={m.ends_at} />
                    </td>
                    <td data-label={t("monitoring.checks.mwComment")} className="[overflow-wrap:anywhere]">
                      {m.comment || <span className="text-fg3">–</span>}
                    </td>
                    <td data-label={t("monitoring.checks.mwAction")}>
                      {canOperate ? (
                        <Button variant="danger" onClick={() => setRemoving(m)}>
                          {t("monitoring.checks.mwEnd")}
                        </Button>
                      ) : (
                        <span className="text-fg3">–</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}

      {adding ? <NewCheckDialog open onClose={() => setAdding(false)} onCreated={() => void list.reload()} /> : null}
{maint ? (
      <MaintenanceDialog
        open
        onClose={() => setMaint(false)}
        onDone={() => void Promise.all([windows.reload(), list.reload()])}
        scope={{}}
        label={t("monitoring.scope.all")}
      />
      ) : null}
      <ConfirmDialog
        open={removing !== null}
        title={t("monitoring.checks.mwEndTitle")}
        confirmLabel={t("monitoring.checks.mwEndTitle")}
        danger
        onConfirm={() => removing && void removeWindow(removing)}
        onCancel={() => setRemoving(null)}
      >
        {t("monitoring.checks.mwEndPre")} <strong>{removing ? maintenanceScope(removing) : ""}</strong> {t("monitoring.checks.mwEndPost")}
      </ConfirmDialog>
    </>
  );
}
