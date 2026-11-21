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
import { PROBLEM_FILTERS, isProblem, type ProblemFilter, type ServiceList } from "@/lib/monitoring";

/** Reiter „Checks“ der Host-Seite: alle Checks des Hosts (Agent, passiv oder extern zugeordnet) mit Zustand und Ausgabe. */
export function HostChecks({ hostId, hostName }: { hostId: number; hostName: string }) {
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
        title="Checks"
        actions={
          <>
            {canOperate && data && data.items.length > 0 ? (
              <Button onClick={() => setMaint(true)}>Wartung planen</Button>
            ) : null}
            {canWrite ? (
              <Button variant="primary" onClick={() => setAdding(true)}>
                <NavIcon name="plus" />
                Check hinzufügen
              </Button>
            ) : null}
          </>
        }
      />
      {list.error && !data ? <ErrorNote message={list.error} /> : null}
      {!data ? (
        list.error ? null : <Loading what="Checks" />
      ) : data.items.length === 0 ? (
        <Empty title="Noch keine Checks">
          Checks dieses Hosts stehen auf dem Host in <Mono>/etc/patchwatch/checks.d/*.toml</Mono> (Beispiele liegen dort als <Mono>.example</Mono>).
          Skripte ohne Agent melden als passiver Check, Erreichbarkeit prüft der Server als externer Check.
        </Empty>
      ) : (
        <>
          <ChecksSummary counts={data.counts} info={[["Checks", data.counts.total.toLocaleString("de-DE")]]} />
          <div className="mb-2">
            <FilterGroup label="Checkfilter" options={PROBLEM_FILTERS} value={filter} onChange={setFilter} />
          </div>
          {rows.length === 0 ? (
            <Empty title="Keine Probleme">Alle Checks dieses Hosts sind OK oder warten auf ihr erstes Ergebnis.</Empty>
          ) : (
            <ChecksTable items={rows} caption={`Checks von ${hostName} (${rows.length} von ${data.items.length})`} showHost={false} />
          )}
        </>
      )}
      {adding ? <NewCheckDialog open onClose={() => setAdding(false)} onCreated={() => void list.reload()} hostId={hostId} /> : null}
      {maint ? <MaintenanceDialog open onClose={() => setMaint(false)} onDone={() => void list.reload()} scope={{ host_id: hostId }} label={`Host ${hostName}`} /> : null}
    </section>
  );
}
