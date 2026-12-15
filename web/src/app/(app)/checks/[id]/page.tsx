"use client";

import Link from "next/link";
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
import {
  CATEGORY_LABEL,
  KIND_LABEL,
  RANGES,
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

const SOURCE_LABEL: Record<ResultRow["source"], string> = {
  agent: "Agent",
  passive: "Passiv",
  external: "Server",
  freshness: "Frist abgelaufen",
};

function MetricPanel({ metric, range }: { metric: Metric; range: RangeId }) {
  const s = useApi<Series>(`/monitoring/metrics/${metric.id}/series?range=${range}`, 60_000, ["service_state"], undefined, { keepPrevious: true });
  return <MetricChart metric={metric} series={s.data} loading={s.loading || s.stale} />;
}

/** Ein Check: Zustand, Ausgabe, Graphen der Messwerte (Zeitraum wählbar), Verlauf und Aktionen. */
export default function CheckDetailPage() {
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
          <Link href="/checks">← Alle Checks</Link>
        </p>
        <ErrorNote message={svc.error === "nicht gefunden" ? "Diesen Check gibt es nicht (mehr)." : svc.error} />
      </>
    );
  }
  const s = svc.data;
  if (!s) return <Loading what="Check" />;
  const reload = () => void Promise.all([svc.reload(), results.reload()]);
  const problem = s.hard_state !== null && s.hard_state > 0;

  async function unack() {
    try {
      await api.del(`/monitoring/services/${s!.id}/ack`, { what: "Bestätigung konnte nicht aufgehoben werden" });
      toast.success("Bestätigung aufgehoben.");
      reload();
    } catch {
      /* Toast kommt vom API-Client. */
    }
  }

  async function rotate() {
    setDialog(null);
    try {
      const r = await api.post<{ token: string }>(`/monitoring/services/${s!.id}/token`, {}, { what: "Token konnte nicht erneuert werden" });
      setToken(r.token);
    } catch {
      /* Toast kommt vom API-Client. */
    }
  }

  async function remove() {
    setDialog(null);
    try {
      await api.del(`/monitoring/services/${s!.id}`, { what: "Check konnte nicht gelöscht werden" });
      toast.success(`Check ${s!.name} gelöscht.`);
      router.push("/checks");
    } catch {
      /* Toast kommt vom API-Client. */
    }
  }

  return (
    <>
      <p className="mb-2">
        <Link href={s.host_id ? `/hosts/${s.host_id}?tab=checks` : "/checks"}>← {s.host ? `Checks von ${s.host}` : "Alle Checks"}</Link>
      </p>
      <PageHeader title={`Check ${s.name}${s.host ? ` auf ${s.host}` : ""}`} badge={<ServiceState s={s} />} />
      <div className="mb-4 grid gap-3 lg:grid-cols-[minmax(16rem,1fr)_minmax(0,2.4fr)_minmax(14rem,1fr)]">
        <Panel title="Check-Information">
          <Rows
            rows={[
              ["Art", KIND_LABEL[s.kind]],
              ["Kategorie", CATEGORY_LABEL[s.category]],
              ["Host", s.host ?? "–"],
              ["Intervall", formatDuration(s.interval_secs)],
              ["Ausbleiben", freshnessText(s)],
              ["Benachrichtigung", s.notify ? "an" : "aus"],
              ...(s.external
                ? ([["Ziel", <Mono key="t">{s.external.type.toUpperCase()} {s.external.target}{s.external.port ? `:${s.external.port}` : ""}</Mono>]] as [string, React.ReactNode][])
                : []),
            ]}
          />
        </Panel>
        <Panel title={`Check ${s.name}${s.host ? ` auf ${s.host}` : ""}`}>
          <Rows
            rows={[
              ["Aktueller Status", <ServiceState key="s" s={s} />],
              ["Statusinformation", <Mono key="o">{s.output ?? "Noch kein Ergebnis"}</Mono>],
              ...(s.metrics.length
                ? ([["Messwerte", <span key="m" className="flex flex-wrap gap-x-4 gap-y-0.5 tabular-nums">{s.metrics.map((m) => <span key={m.id}><span className="text-fg3">{m.label}</span> {formatValue(m.last_value, m.unit)}</span>)}</span>]] as [string, React.ReactNode][])
                : []),
              ["Versuch", `${s.attempt}/${s.max_attempts} (${s.state_type === "hard" ? "hart" : "weich"})`],
              ["Letzter Lauf", <RelTime key="l" iso={s.last_check_at} />],
              ["Zustand seit", <RelTime key="c" iso={s.last_change_at} />],
              ["Zuletzt OK", <RelTime key="k" iso={s.last_ok_at} />],
              ["Laufzeit", s.duration_ms !== null ? formatDuration(s.duration_ms / 1000) : "–"],
              ["Flattert", s.flapping ? `ja (${Math.round(s.flap_percent)} %)` : "nein"],
              ...(s.ack
                ? ([["Bestätigt", <span key="a">von {s.ack.by} <RelTime iso={s.ack.at} />{s.ack.comment ? `: ${s.ack.comment}` : ""}</span>]] as [string, React.ReactNode][])
                : []),
              ...s.maintenance.filter((m) => !m.past).map((m): [string, React.ReactNode] => [
                m.active ? "Wartung läuft" : "Wartung geplant",
                <span key={m.id}>{maintenanceScope(m)} bis <time dateTime={m.ends_at}>{absTime(m.ends_at)}</time>{m.comment ? `: ${m.comment}` : ""}</span>,
              ]),
            ]}
          />
          {s.long_output ? <pre data-selectable className="m-0 max-h-48 overflow-auto border-t border-line bg-sunk px-3 py-2 text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">{s.long_output}</pre> : null}
        </Panel>
        <Panel title="Aktionen">
          <div className="flex flex-col items-stretch gap-2 p-3 [&>button]:w-full">
            {canOperate && problem && !s.ack ? <Button onClick={() => setDialog("ack")}>Problem bestätigen</Button> : null}
            {canOperate && s.ack ? <Button onClick={() => void unack()}>Bestätigung aufheben</Button> : null}
            {canOperate ? <Button onClick={() => setDialog("maint")}>Wartung planen</Button> : null}
            {canWrite ? <Button onClick={() => setDialog("settings")}>Bewertung ändern</Button> : null}
            {canWrite && s.kind === "passive" ? <Button onClick={() => setDialog("rotate")}>Token erneuern</Button> : null}
            {canWrite ? (
              <Button variant="danger" onClick={() => setDialog("delete")}>
                Löschen
              </Button>
            ) : null}
            {!canOperate && !canWrite ? <p className="m-0 text-sm text-fg3">Dein Konto darf hier nichts ändern.</p> : null}
          </div>
        </Panel>
      </div>

      <section aria-labelledby="mx-h" className="mt-2">
        <SectionHeader id="mx-h" title="Messwerte">
          <FilterGroup label="Zeitraum" options={RANGES} value={range} onChange={setRange} />
        </SectionHeader>
        {s.metrics.length === 0 ? (
          <Empty title="Keine Messwerte">Das Plugin liefert keine Performance-Daten (Teil nach „|“ in der Ausgabe).</Empty>
        ) : (
          <div className="grid gap-6 xl:grid-cols-2">
            {s.metrics.map((m) => (
              <MetricPanel key={m.id} metric={m} range={range} />
            ))}
          </div>
        )}
      </section>

      <section aria-labelledby="rs-h" className="mt-6">
        <SectionHeader id="rs-h" title="Verlauf" />
        {results.error && !results.data ? <ErrorNote message={results.error} /> : null}
        {!results.data ? null : results.data.items.length === 0 ? (
          <Empty title="Noch keine Ergebnisse" />
        ) : (
          <div className="@container/tbl max-lg:overflow-x-auto">
            <table className="tbl stack">
              <caption>Ergebnisse von {s.name}, neueste zuerst</caption>
              <thead>
                <tr>
                  <th scope="col"><span className="th-pad">Zeitpunkt</span></th>
                  <th scope="col"><span className="th-pad">Status</span></th>
                  <th scope="col"><span className="th-pad">Ausgabe</span></th>
                  <th scope="col"><span className="th-pad">Quelle</span></th>
                </tr>
              </thead>
              <tbody>
                {results.data.items.map((r) => (
                  <tr key={r.id}>
                    <td className="cell-primary whitespace-nowrap">
                      <time dateTime={r.at}>{absTime(r.at)}</time>
                    </td>
                    <td data-label="Status" className="cell-status">
                      <span className="inline-flex items-center gap-1">
                        <StatusBadge info={stateInfo(r.state)} />
                        {r.state > 0 && r.state_type === "soft" ? <span className="text-xs text-fg3">soft</span> : null}
                      </span>
                    </td>
                    <td data-label="Ausgabe" className="stacked:flex-[1_0_100%] [overflow-wrap:anywhere]">
                      <Mono>{r.output}</Mono>
                    </td>
                    <td data-label="Quelle" className="whitespace-nowrap">
                      {SOURCE_LABEL[r.source]}
                      {r.duration_ms !== null ? <span className="block text-xs text-fg3">{formatDuration(r.duration_ms / 1000)}</span> : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {results.data.items.length >= limit && limit < 500 ? (
              <Button variant="ghost" className="mt-1" onClick={() => setLimit((l) => Math.min(500, l + 100))}>
                Ältere Ergebnisse anzeigen
              </Button>
            ) : null}
          </div>
        )}
      </section>

      {dialog === "ack" ? <AckDialog open onClose={() => setDialog(null)} onDone={reload} service={s} /> : null}
      {dialog === "maint" ? (
        <MaintenanceDialog open onClose={() => setDialog(null)} onDone={reload} scope={{ service_id: s.id }} label={`Check ${s.name}`} />
      ) : null}
      {dialog === "settings" ? <CheckSettingsDialog open onClose={() => setDialog(null)} onDone={reload} service={s} /> : null}
      <ConfirmDialog
        open={dialog === "rotate"}
        title="Token erneuern"
        confirmLabel="Token erneuern"
        onConfirm={() => void rotate()}
        onCancel={() => setDialog(null)}
      >
        Der bisherige Token von <strong>{s.name}</strong> gilt sofort nicht mehr. Das meldende Skript braucht den neuen.
      </ConfirmDialog>
      <ConfirmDialog
        open={dialog === "delete"}
        title="Check löschen"
        confirmLabel="Check löschen"
        danger
        onConfirm={() => void remove()}
        onCancel={() => setDialog(null)}
      >
        <strong>{s.name}</strong> wird mit Verlauf und Messwerten gelöscht.
        {s.kind === "agent" ? " Steht die Definition noch in checks.d des Hosts, legt die nächste Meldung den Check neu an." : ""}
      </ConfirmDialog>
      <Dialog open={token !== null} title={`Neuer Token für ${s.name}`} onClose={() => setToken(null)} dismissible={false}>
        {token ? <PassiveToken name={s.name} token={token} onDone={() => setToken(null)} /> : null}
      </Dialog>
    </>
  );
}
