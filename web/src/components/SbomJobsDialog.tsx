"use client";

import { useApi } from "@/lib/useApi";
import type { SbomJob, SbomWorker } from "@/lib/types";
import type { StatusInfo } from "@/lib/status";
import { useT } from "@/i18n";
import { translateServer } from "@/i18n/serverMessages";
import { Dialog } from "./Dialog";
import { RelTime } from "./RelTime";
import { StatusBadge } from "./StatusBadge";
import { Mono } from "./Version";
import { ErrorNote, Loading } from "./States";

interface JobsResponse {
  items: SbomJob[];
  hosts: Record<string, string>;
  worker: SbomWorker;
}

/** Zustand eines Auftrags als Chip (Symbol plus Text, nie nur Farbe). */
function jobInfo(status: SbomJob["status"], t: ReturnType<typeof useT>): StatusInfo {
  switch (status) {
    case "queued":
      return { label: t("containers.jobs.queued"), tone: "unknown", icon: "pending", rank: 1 };
    case "running":
      return { label: t("containers.jobs.running"), tone: "warn", icon: "clock", rank: 0 };
    case "done":
      return { label: t("containers.jobs.done"), tone: "ok", icon: "ok", rank: 2 };
    default:
      return { label: t("containers.jobs.failed"), tone: "crit", icon: "crit", rank: 0 };
  }
}

/**
 * Übersicht der SBOM-Aufträge (die letzten 100): was läuft, was wartet, was fertig oder fehlgeschlagen ist, mit Schritt
 * bzw. Fehlermeldung und Ergebnis. Aktualisiert sich live (Ereignis `sbom_job`) und alle 10 Sekunden, solange offen.
 */
export function SbomJobsDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const t = useT();
  const res = useApi<JobsResponse>(open ? "/containers/sbom" : null, 10_000, ["sbom_job"]);
  const data = res.data;
  return (
    <Dialog open={open} wide tall sizeKey="sbom-jobs" title={t("containers.jobs.title")} onClose={onClose}>
      {res.error && !data ? <ErrorNote message={res.error} /> : null}
      {!data ? (
        res.error ? null : <Loading what={t("containers.jobs.title")} />
      ) : (
        <>
          <p className="mb-3 text-sm text-fg2">
            {data.worker.configured ? (data.worker.online ? t("containers.jobs.workerOnline") : t("containers.jobs.workerOffline")) : t("containers.jobs.workerMissing")}
          </p>
          {data.items.length === 0 ? (
            <p className="text-sm text-fg2">{t("containers.jobs.empty")}</p>
          ) : (
            <div className="@container/tbl overflow-x-auto">
              <table className="tbl stack">
                <caption>{t("containers.jobs.title")}</caption>
                <thead>
                  <tr>
                    <th scope="col"><span className="th-pad">{t("containers.jobs.colContainer")}</span></th>
                    <th scope="col"><span className="th-pad">{t("containers.jobs.colStatus")}</span></th>
                    <th scope="col"><span className="th-pad">{t("containers.jobs.colStep")}</span></th>
                    <th scope="col"><span className="th-pad">{t("containers.jobs.colRequested")}</span></th>
                    <th scope="col"><span className="th-pad">{t("containers.jobs.colResult")}</span></th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((j) => (
                    <tr key={j.id}>
                      <td className="cell-primary">
                        <span className="block font-medium"><Mono>{j.container_name}</Mono></span>
                        <span className="block text-xs text-fg3">
                          {data.hosts[String(j.host_id)] ?? `#${j.host_id}`} · <Mono>{j.image_ref}</Mono>
                        </span>
                      </td>
                      <td className="cell-status">
                        <StatusBadge info={jobInfo(j.status, t)} />
                      </td>
                      <td data-label={t("containers.jobs.colStep")} className="text-xs stacked:flex-[1_0_100%]">
                        {j.status === "failed" && j.error ? <span className="text-crit">{translateServer(j.error)}</span> : <span className="text-fg2">{translateServer(j.step)}</span>}
                      </td>
                      <td data-label={t("containers.jobs.colRequested")} className="whitespace-nowrap text-xs">
                        <RelTime iso={j.created_at} /> <span className="text-fg3">· {j.requested_by}</span>
                      </td>
                      <td data-label={t("containers.jobs.colResult")} className="whitespace-nowrap text-xs">
                        {j.status === "done" && j.components !== null ? (
                          <>
                            {t("containers.jobs.components", { n: j.components })}
                            {j.vulnerable !== null ? <span className={j.vulnerable > 0 ? "text-crit" : "text-fg3"}> · {t("containers.jobs.vulnerable", { n: j.vulnerable })}</span> : null}
                          </>
                        ) : (
                          <span className="text-fg3">–</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </Dialog>
  );
}
