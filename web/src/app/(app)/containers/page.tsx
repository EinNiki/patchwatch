"use client";

import { useState } from "react";
import { api } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { useDebounced } from "@/lib/useDebounced";
import { toast } from "@/lib/toastStore";
import { can } from "@/lib/roles";
import { useAuth } from "@/components/AuthProvider";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/Controls";
import { ContainerTable } from "@/components/ContainerTable";
import { FilterGroup } from "@/components/FilterGroup";
import { NavIcon } from "@/components/Icons";
import { Empty, ErrorNote, Loading } from "@/components/States";
import type { ContainersOverview } from "@/lib/types";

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
  const [busy, setBusy] = useState(false);
  const flags = filter === "running" ? "&running=1" : filter === "updates" ? "&update=1" : filter === "cve" ? "&cve=1" : "";
  const path = `/containers?limit=${limit}${flags}${q ? `&q=${encodeURIComponent(q)}` : ""}`;
  const list = useApi<ContainersOverview>(path, 60_000, ["report_received", "software_inventory", "sbom_job"], undefined, { keepPrevious: true });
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
        <>
          <ContainerTable items={rows} caption="Docker-Container" showHost worker={list.data.sbom_worker} onChanged={() => void list.reload()} />
          {rest > 0 ? (
            <Button variant="ghost" onClick={() => setLimit((l) => l + PAGE)} className="mt-1">
              {rest.toLocaleString("de-DE")} weitere anzeigen
            </Button>
          ) : null}
        </>
      )}
      <p className="mt-3 text-xs text-fg3">
        Die Image-Versionen prüft der Server bei den Registries (Docker Hub, ghcr.io, quay.io); patchwatch startet nie einen Container und zieht Images nur, wenn du ausdrücklich ein SBOM erzeugen lässt.
        CVEs gibt es für Container mit importiertem SBOM, und nur für Komponenten, die bei OSV prüfbar sind. Fehlende Meldungen sind kein Nachweis für Sicherheit.
      </p>
    </>
  );
}
