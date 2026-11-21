"use client";

import { useState } from "react";
import { grafanaBase, useGrafana } from "@/lib/grafana";
import { Empty, Loading } from "@/components/States";
import { FilterGroup } from "@/components/FilterGroup";
import { PageHeader, SectionHeader } from "@/components/PageHeader";

const BOARDS = [
  { id: "pw-overview/ueberblick", label: "Überblick" },
  { id: "pw-host/host", label: "Host" },
] as const;
type Board = (typeof BOARDS)[number]["id"];

/**
 * Grafana, eingebettet unter /grafana (Reverse-Proxy prüft vorher die Anmeldung bei patchwatch). Datenquelle und
 * Dashboards legt patchwatch selbst an; neue Hosts und Checks erscheinen von allein.
 */
export default function DashboardsPage() {
  const [board, setBoard] = useState<Board>("pw-overview/ueberblick");
  const g = useGrafana();
  const base = grafanaBase(g.data);
  return (
    <>
      <PageHeader title="Grafana" description="Messwerte und Zustände der Checks in Grafana. Hosts und Checks kommen automatisch aus patchwatch." />
      {!g.data ? (
        <Loading what="Grafana" />
      ) : !base ? (
        <Empty title="Grafana ist nicht eingerichtet">Unter Einstellungen → Grafana lässt sich das mitgelieferte oder ein eigener Grafana-Server wählen.</Empty>
      ) : (
        <>
          <SectionHeader
            actions={
              <a href={`${base}/`} target="_blank" rel="noreferrer">
                In Grafana öffnen
              </a>
            }
          >
            <FilterGroup label="Dashboard" options={BOARDS} value={board} onChange={setBoard} />
          </SectionHeader>
          <iframe
            key={`${base}${board}`}
            title="Grafana"
            src={`${base}/d/${board}?orgId=1&kiosk`}
            className="block h-[calc(100dvh-13rem)] min-h-[32rem] w-full rounded-sm border border-line bg-surface"
          />
          {g.data.mode === "external" ? (
            <p className="mt-2 text-xs text-fg3">Bleibt der Bereich leer, erlaubt dein Server das Einbetten nicht (allow_embedding): dann „In Grafana öffnen“ nutzen.</p>
          ) : null}
        </>
      )}
    </>
  );
}
