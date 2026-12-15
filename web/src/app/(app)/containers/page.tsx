"use client";

import Link from "next/link";
import { useState } from "react";
import { api } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { useDebounced } from "@/lib/useDebounced";
import { toast } from "@/lib/toastStore";
import { can } from "@/lib/roles";
import { stateInfo, verdictView } from "@/lib/containers";
import { useAuth } from "@/components/AuthProvider";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/Controls";
import { ContainerDialog } from "@/components/ContainerDialog";
import { ContainerSecurity } from "@/components/ContainerSecurity";
import { FilterGroup } from "@/components/FilterGroup";
import { NavIcon } from "@/components/Icons";
import { RelTime } from "@/components/RelTime";
import { StatusBadge } from "@/components/StatusBadge";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { Mono } from "@/components/Version";
import type { ContainerItem, ContainersOverview } from "@/lib/types";

const PAGE = 50;
type Filter = "all" | "running" | "updates" | "cve";

/** Alle Docker-Container aller Hosts mit Zustand, Version gegen die Registry und CVEs aus zugeordneten SBOMs. Nur Anzeige. */
export default function ContainersPage() {
  const { me } = useAuth();
  const canCheck = can(me.permissions, "containers.check");
  const [filter, setFilter] = useState<Filter>("all");
  const [text, setText] = useState("");
  const q = useDebounced(text.trim(), 250);
  const [limit, setLimit] = useState(PAGE);
  const [popout, setPopout] = useState<ContainerItem | null>(null);
  const [busy, setBusy] = useState(false);
  const flags = filter === "running" ? "&running=1" : filter === "updates" ? "&update=1" : filter === "cve" ? "&cve=1" : "";
  const path = `/containers?limit=${limit}${flags}${q ? `&q=${encodeURIComponent(q)}` : ""}`;
  const list = useApi<ContainersOverview>(path, 60_000, ["report_received", "software_inventory"], undefined, { keepPrevious: true });
  const rows = list.data?.items ?? [];
  const rest = (list.data?.total ?? 0) - rows.length;
  const c = list.data?.counts;
  const reset = () => setLimit(PAGE);

  async function check() {
    setBusy(true);
    try {
      const r = await api.post<{ started: number; skipped_recent: number }>("/containers/check", {}, { what: "Prüfung konnte nicht angestoßen werden" });
      if (r.started > 0) toast.success("Prüfung angestoßen. Das Ergebnis erscheint in wenigen Minuten.");
      else toast.info("Nichts angestoßen: alle Images wurden in den letzten 5 Minuten geprüft oder sind nicht prüfbar.");
      await list.reload();
    } catch {
      /* Der API-Client hat den Fehler als Toast gemeldet. */
    } finally {
      setBusy(false);
    }
  }

  const options = [
    { id: "all", label: c ? `Alle (${c.all})` : "Alle" },
    { id: "running", label: c ? `Laufend (${c.running})` : "Laufend" },
    { id: "updates", label: c ? `Mit Update (${c.updates})` : "Mit Update" },
    { id: "cve", label: c ? `Mit CVEs (${c.vulnerable})` : "Mit CVEs" },
  ] as const;

  return (
    <>
      <PageHeader
        title="Container"
        count={c ? `${c.all} auf ${c.hosts} ${c.hosts === 1 ? "Host" : "Hosts"} · ${c.running} laufen · ${c.updates} mit neuerem Stand · ${c.vulnerable} mit CVEs` : undefined}
      />
      <ContainerDialog item={popout} onClose={() => setPopout(null)} />
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <input
          type="search"
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            reset();
          }}
          placeholder="Container, Image oder Host suchen"
          aria-label="Container durchsuchen"
          className="min-h-8 w-64 max-w-full rounded-[3px] border border-control bg-sunk px-2 py-1 text-sm text-fg placeholder:text-fg3 max-md:min-h-11"
        />
        <FilterGroup
          label="Containerfilter"
          options={options}
          value={filter}
          onChange={(f) => {
            setFilter(f);
            reset();
          }}
        />
        {canCheck ? (
          <Button className="ml-auto" onClick={() => void check()} busy={busy} title="Image-Versionen jetzt bei den Registries prüfen">
            {busy ? null : <NavIcon name="refresh" />}
            Jetzt prüfen
          </Button>
        ) : null}
      </div>
      {list.error && !list.data ? <ErrorNote message={list.error} /> : null}
      {!list.data ? (
        list.error ? null : <Loading what="Container" />
      ) : rows.length === 0 ? (
        <Empty title={filter === "all" && !q ? "Keine Container gefunden" : "Keine passenden Container"}>
          {filter === "all" && !q
            ? "Es meldet noch kein Host Container. Die Erfassung ist pro Host ausdrücklich einzuschalten (Abschnitt „Docker-Container“ der README)."
            : "Für diese Suche und diesen Filter gibt es keine Container."}
        </Empty>
      ) : (
        <div className="@container/tbl max-lg:overflow-x-auto">
          <table className="tbl stack">
            <caption>Docker-Container</caption>
            <thead>
              <tr>
                <th scope="col"><span className="th-pad">Container</span></th>
                <th scope="col"><span className="th-pad">Image</span></th>
                <th scope="col"><span className="th-pad">Zustand</span></th>
                <th scope="col"><span className="th-pad">Version</span></th>
                <th scope="col"><span className="th-pad">Sicherheit</span></th>
              </tr>
            </thead>
            <tbody>
              {rows.map((it) => {
                const v = verdictView(it.verdict);
                return (
                  <tr key={`${it.host_id}/${it.name}`}>
                    <td className="cell-primary">
                      <Mono className="whitespace-nowrap font-medium">{it.name}</Mono>
                      <span className="block whitespace-nowrap text-xs text-fg3">
                        <Link href={`/hosts/${it.host_id}?tab=container`}>{it.host_name}</Link>
                        {it.compose_service ? <> · {it.compose_service}</> : null}
                      </span>
                    </td>
                    <td data-label="Image" className="stacked:flex-[1_0_100%]">
                      <Mono className="break-all">{it.image}</Mono>
                    </td>
                    <td data-label="Zustand">
                      <StatusBadge info={stateInfo(it.state)} />
                    </td>
                    <td data-label="Version" className="stacked:flex-[1_0_100%]">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <StatusBadge info={v.info} />
                        {it.command ? (
                          <Button size="icon" className="w-auto! min-w-10 px-2!" aria-haspopup="dialog" aria-label={`Befehl zum Aktualisieren von ${it.name} anzeigen`} title="Befehl zum Aktualisieren anzeigen" onClick={() => setPopout(it)}>
                            Befehl
                          </Button>
                        ) : null}
                      </div>
                      {it.checked_at ? (
                        <span className="block text-xs text-fg3">
                          geprüft <RelTime iso={it.checked_at} />
                        </span>
                      ) : v.detail ? (
                        <span className="block max-w-[28ch] text-xs text-fg3">{v.detail}</span>
                      ) : null}
                    </td>
                    <td data-label="Sicherheit" className="stacked:flex-[1_0_100%]">
                      <ContainerSecurity item={it} onOpen={setPopout} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {rest > 0 ? (
            <Button variant="ghost" onClick={() => setLimit((l) => l + PAGE)} className="mt-1">
              {rest.toLocaleString("de-DE")} weitere anzeigen
            </Button>
          ) : null}
        </div>
      )}
      <p className="mt-3 text-xs text-fg3">
        Die Image-Versionen prüft der Server bei den Registries (Docker Hub, ghcr.io, quay.io); patchwatch zieht nie ein Image und startet nie einen Container.
        CVEs gibt es für Container mit importiertem SBOM, und nur für Komponenten, die bei OSV prüfbar sind. Fehlende Meldungen sind kein Nachweis für Sicherheit.
      </p>
    </>
  );
}
