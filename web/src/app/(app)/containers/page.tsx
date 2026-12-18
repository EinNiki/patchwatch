"use client";

import { useState } from "react";
import { useSearchParams } from "next/navigation";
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
import { num, useT } from "@/i18n";

const PAGE = 50;
type Filter = "all" | "running" | "updates" | "cve";

/** Alle Docker-Container aller Hosts mit Zustand, Version gegen die Registry und CVEs aus zugeordneten SBOMs. Nur Anzeige. */
export default function ContainersPage() {
  const t = useT();
  const { me } = useAuth();
  const canCheck = can(me.permissions, "containers.check");
  const [filter, setFilter] = useState<Filter>("all");
  // Suche aus der Adresse (z. B. aus der Schnellsuche „Container durchsuchen nach …“); ändert sie sich, gilt die neue.
  const urlQ = useSearchParams().get("q") ?? "";
  const [text, setText] = useState(urlQ);
  const [seenQ, setSeenQ] = useState(urlQ);
  if (urlQ !== seenQ) {
    setSeenQ(urlQ);
    setText(urlQ);
  }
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
      const r = await api.post<{ started: number; skipped_recent: number }>("/containers/check", {}, { what: t("containers.page.checkFailed") });
      if (r.started > 0) toast.success(t("containers.page.checkStarted"));
      else toast.info(t("containers.page.checkNothing"));
      await list.reload();
    } catch {
      /* Der API-Client hat den Fehler als Toast gemeldet. */
    } finally {
      setBusy(false);
    }
  }

  const options = [
    { id: "all", label: c ? `${t("containers.page.fAll")} (${c.all})` : t("containers.page.fAll") },
    { id: "running", label: c ? `${t("containers.page.fRunning")} (${c.running})` : t("containers.page.fRunning") },
    { id: "updates", label: c ? `${t("containers.page.fUpdates")} (${c.updates})` : t("containers.page.fUpdates") },
    { id: "cve", label: c ? `${t("containers.page.fCve")} (${c.vulnerable})` : t("containers.page.fCve") },
  ] as const;

  return (
    <>
      <PageHeader
        title={t("containers.page.title")}
        count={c ? t(c.hosts === 1 ? "containers.page.countOne" : "containers.page.countOther", { all: c.all, hosts: c.hosts, running: c.running, updates: c.updates, vulnerable: c.vulnerable }) : undefined}
      />
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <input
          type="search"
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            reset();
          }}
          placeholder={t("containers.page.searchPlaceholder")}
          aria-label={t("containers.page.searchLabel")}
          className="min-h-8 w-64 max-w-full rounded-[3px] border border-control bg-sunk px-2 py-1 text-sm text-fg placeholder:text-fg3 max-md:min-h-11"
        />
        <FilterGroup
          label={t("containers.page.filterLabel")}
          options={options}
          value={filter}
          onChange={(f) => {
            setFilter(f);
            reset();
          }}
        />
        {canCheck ? (
          <Button className="ml-auto" onClick={() => void check()} busy={busy} title={t("containers.page.checkTitle")}>
            {busy ? null : <NavIcon name="refresh" />}
            {t("containers.page.checkNow")}
          </Button>
        ) : null}
      </div>
      {list.error && !list.data ? <ErrorNote message={list.error} /> : null}
      {!list.data ? (
        list.error ? null : <Loading what={t("containers.page.loading")} />
      ) : rows.length === 0 ? (
        <Empty title={filter === "all" && !q ? t("containers.page.emptyNoneTitle") : t("containers.page.emptyNoMatchTitle")}>
          {filter === "all" && !q
            ? t("containers.page.emptyNoneText")
            : t("containers.page.emptyNoMatchText")}
        </Empty>
      ) : (
        <>
          <ContainerTable items={rows} caption={t("containers.page.caption")} showHost worker={list.data.sbom_worker} onChanged={() => void list.reload()} />
          {rest > 0 ? (
            <Button variant="ghost" onClick={() => setLimit((l) => l + PAGE)} className="mt-1">
              {t("containers.page.more", { n: num(rest) })}
            </Button>
          ) : null}
        </>
      )}
      <p className="mt-3 text-xs text-fg3">
        {t("containers.page.note1")} {t("containers.page.note2")}
      </p>
    </>
  );
}
