"use client";

import Link from "next/link";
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
import { CATEGORIES, CATEGORY_LABEL, PROBLEM_FILTERS, countServices, groupByHost, maintenanceScope, pickHost, type Category, type Maintenance, type ProblemFilter, type ServiceList } from "@/lib/monitoring";

/** Alle Checks über alle Hosts (Probleme zuerst), Filter und Wartungsfenster. */
export default function ChecksPage() {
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
      await api.del(`/monitoring/maintenance/${m.id}`, { what: "Wartung konnte nicht beendet werden" });
      toast.success("Wartung beendet.");
      await Promise.all([windows.reload(), list.reload()]);
    } catch {
      /* Der API-Client hat den Fehler als Toast gemeldet. */
    }
  }

  return (
    <>
      <PageHeader
        title={picked ? `Checks für ${picked.title}` : "Checks"}
        count={data ? (picked ? picked.items.length : data.counts.total).toLocaleString("de-DE") : undefined}
        description="Zustände im Nagios-Format: Agent-Checks aus /etc/patchwatch/checks.d der Hosts, passive Meldungen von Skripten und Erreichbarkeit, die der Server prüft. Der Server bewertet nur; was ein Host ausführt, steht ausschließlich auf dem Host."
      />
      <SectionHeader
        actions={
          <>
            {canOperate ? <Button onClick={() => setMaint(true)}>Wartung planen</Button> : null}
            {canWrite ? (
              <Button variant="primary" onClick={() => setAdding(true)}>
                <NavIcon name="plus" />
                Check hinzufügen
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
            placeholder="Check, Host oder Ausgabe suchen"
            aria-label="Checks durchsuchen"
            className="min-h-8 w-64 max-w-full rounded-[3px] border border-control bg-sunk px-2 py-1 text-sm text-fg placeholder:text-fg3 max-md:min-h-11"
          />
          <FilterGroup label="Checkfilter" options={PROBLEM_FILTERS} value={filter} onChange={setFilter} />
          <div className="w-44 max-w-full">
            <Select value={category} onChange={(e) => setCategory(e.target.value as "" | Category)} aria-label="Kategorie">
            <option value="">Alle Kategorien</option>
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {CATEGORY_LABEL[c]}
              </option>
            ))}
          </Select>
          </div>
        </div>
      </SectionHeader>
      {list.error && !data ? <ErrorNote message={list.error} /> : null}
      {!data ? (
        list.error ? null : <Loading what="Checks" />
      ) : (
        <>
          <ChecksSummary
            counts={picked ? countServices(picked.items) : data.counts}
            hostCounts={picked ? undefined : countServices(groupByHost(data.items).map((g) => ({ ...g.items[0], state: g.worst, ack: null })))}
            info={[
              ["Ansicht", picked ? `Host ${picked.title}` : "Alle Hosts"],
              ["Hosts", groupByHost(data.items).length.toLocaleString("de-DE")],
              ["Checks", (picked ? picked.items.length : data.counts.total).toLocaleString("de-DE")],
              ["Benutzer", me.display_name || me.username],
            ]}
          />
          {picked ? (
            <p className="mb-2 text-sm">
              <Link href="/checks">← Alle Hosts</Link>
            </p>
          ) : null}
          {data.items.length === 0 ? (
            <Empty title={filter === "problems" && !q && !category ? "Keine Probleme" : data.counts.total === 0 && !q && !category ? "Noch keine Checks" : "Keine Treffer"}>
              {data.counts.total === 0 && !q && !category ? (
                <>
                  Auf einem Host mit Agent: Definition nach <Mono>/etc/patchwatch/checks.d/</Mono> legen (Beispiele dort als <Mono>.example</Mono>).
                  Ohne Agent: „Check hinzufügen“ für ein Skript (passiv) oder eine Erreichbarkeitsprüfung (extern).
                </>
              ) : filter === "problems" ? (
                "Alle Checks sind OK oder warten auf ihr erstes Ergebnis."
              ) : (
                "Für diese Suche gibt es keine Checks."
              )}
            </Empty>
          ) : picked ? (
            <Panel title={`Check-Details für ${picked.title}`} footer={`${picked.items.length} von ${picked.items.length} Einträgen`}>
              <ChecksTable items={picked.items} caption={`Checks (${picked.items.length})`} showHost={hostKey === "all"} />
            </Panel>
          ) : (
            <Panel title="Host-Details" footer={`${groupByHost(data.items).length} von ${groupByHost(data.items).length} Einträgen`}>
              <HostOverview groups={groupByHost(data.items)} href={(k) => `/checks?host=${k}`} caption="Hosts" />
            </Panel>
          )}
        </>
      )}

      {upcoming.length > 0 ? (
        <section aria-labelledby="mw-h" className="mt-6">
          <SectionHeader id="mw-h" title="Wartungsfenster" />
          <div className="@container/tbl max-lg:overflow-x-auto">
            <table className="tbl stack">
              <caption>Aktuelle und geplante Wartungsfenster</caption>
              <thead>
                <tr>
                  <th scope="col"><span className="th-pad">Für</span></th>
                  <th scope="col"><span className="th-pad">Zeitraum</span></th>
                  <th scope="col"><span className="th-pad">Kommentar</span></th>
                  <th scope="col"><span className="th-pad">Aktion</span></th>
                </tr>
              </thead>
              <tbody>
                {upcoming.map((m) => (
                  <tr key={m.id}>
                    <td className="cell-primary">
                      {maintenanceScope(m)}
                      <span className="block text-xs text-fg3">{m.active ? "läuft" : "geplant"}, von {m.created_by}</span>
                    </td>
                    <td data-label="Zeitraum">
                      <RelTime iso={m.starts_at} /> bis <RelTime iso={m.ends_at} />
                    </td>
                    <td data-label="Kommentar" className="[overflow-wrap:anywhere]">
                      {m.comment || <span className="text-fg3">–</span>}
                    </td>
                    <td data-label="Aktion">
                      {canOperate ? (
                        <Button variant="danger" onClick={() => setRemoving(m)}>
                          Beenden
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
        label="alle Checks"
      />
      ) : null}
      <ConfirmDialog
        open={removing !== null}
        title="Wartung beenden"
        confirmLabel="Wartung beenden"
        danger
        onConfirm={() => removing && void removeWindow(removing)}
        onCancel={() => setRemoving(null)}
      >
        Die Wartung für <strong>{removing ? maintenanceScope(removing) : ""}</strong> endet sofort. Danach werden Probleme wieder gemeldet.
      </ConfirmDialog>
    </>
  );
}
