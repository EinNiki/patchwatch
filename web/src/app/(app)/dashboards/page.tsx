"use client";

import { useState } from "react";
import { grafanaBase, useGrafana } from "@/lib/grafana";
import { Empty, Loading } from "@/components/States";
import { FilterGroup } from "@/components/FilterGroup";
import { PageHeader, SectionHeader } from "@/components/PageHeader";
import { useT } from "@/i18n";
import { useDarkMode } from "@/lib/useDarkMode";

type Board = "pw-overview/ueberblick" | "pw-host/host";

/**
 * Grafana, eingebettet unter /grafana (Reverse-Proxy prüft vorher die Anmeldung bei patchwatch). Datenquelle und
 * Dashboards legt patchwatch selbst an; neue Hosts und Checks erscheinen von allein.
 */
export default function DashboardsPage() {
  const t = useT();
  const boards: readonly { id: Board; label: string }[] = [
    { id: "pw-overview/ueberblick", label: t("monitoring.dash.overview") },
    { id: "pw-host/host", label: t("monitoring.dash.host") },
  ];
  const [board, setBoard] = useState<Board>("pw-overview/ueberblick");
  const g = useGrafana();
  const base = grafanaBase(g.data);
  // Grafana im selben Design wie patchwatch (sonst ein heller Kasten im dunklen Modus und umgekehrt).
  const theme = useDarkMode() ? "dark" : "light";
  return (
    <>
      <PageHeader title={t("monitoring.dash.title")} description={t("monitoring.dash.description")} />
      {!g.data ? (
        <Loading what={t("monitoring.dash.title")} />
      ) : !base ? (
        <Empty title={t("monitoring.dash.notSet")}>{t("monitoring.dash.notSetText")}</Empty>
      ) : (
        <>
          <SectionHeader
            actions={
              <a href={`${base}/`} target="_blank" rel="noreferrer" className="inline-flex min-h-8 items-center max-md:min-h-11">
                {t("monitoring.dash.open")}
              </a>
            }
          >
            <FilterGroup label={t("monitoring.dash.dashboard")} options={boards} value={board} onChange={setBoard} />
          </SectionHeader>
          <iframe
            key={`${base}${board}${theme}`}
            title={t("monitoring.dash.title")}
            src={`${base}/d/${board}?orgId=1&kiosk&theme=${theme}`}
            className="block h-[calc(100dvh-13rem)] min-h-[32rem] w-full rounded-sm border border-line bg-surface"
          />
          {g.data.mode === "external" ? (
            <p className="mt-2 text-xs text-fg3">{t("monitoring.dash.external")}</p>
          ) : null}
        </>
      )}
    </>
  );
}
