"use client";

import { useState } from "react";
import { api } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/Controls";
import { Icon } from "@/components/Icons";
import { Mono } from "@/components/Version";
import { RelTime } from "@/components/RelTime";
import { sbomSteps } from "@/lib/containers";
import type { ContainerItem, SbomJob, SbomWorker } from "@/lib/types";
import type { Key } from "@/i18n/de";
import { useT } from "@/i18n";
import { translateServer } from "@/i18n/serverMessages";

/** Was beim Erzeugen passiert. Steht vor dem Start im Fenster, damit niemand ahnungslos einen Abruf auslöst. */
const WARNINGS: { title: Key; text: Key }[] = [
  { title: "containers.sbom.warn1.title", text: "containers.sbom.warn1.text" },
  { title: "containers.sbom.warn2.title", text: "containers.sbom.warn2.text" },
  { title: "containers.sbom.warn3.title", text: "containers.sbom.warn3.text" },
  { title: "containers.sbom.warn4.title", text: "containers.sbom.warn4.text" },
];

/**
 * Fenster zum Erzeugen eines SBOMs: erst die Warnung mit Bestätigung, danach der laufende Stand (Schritte, Fehler,
 * Ergebnis). Ein bereits laufender Auftrag öffnet gleich den Stand.
 */
export function SbomDialog({
  item,
  worker,
  onClose,
  onResult,
  onChanged,
}: {
  item: ContainerItem | null;
  worker: SbomWorker | undefined;
  onClose: () => void;
  /** „Ergebnis ansehen“: das Container-Fenster mit den CVEs öffnen. */
  onResult: (item: ContainerItem) => void;
  onChanged: () => void;
}) {
  const t = useT();
  // Auftrag, den dieses Fenster angestoßen hat; sonst der laufende Auftrag aus der Liste.
  const [started, setStarted] = useState<{ key: string; id: number } | null>(null);
  const [busy, setBusy] = useState(false);
  const key = item ? `${item.host_id}/${item.name}` : "";
  const active = item?.sbom_job && (item.sbom_job.status === "queued" || item.sbom_job.status === "running") ? item.sbom_job.id : null;
  const jobId = started && started.key === key ? started.id : active;
  const poll = useApi<{ job: SbomJob; worker: SbomWorker }>(jobId ? `/containers/sbom/${jobId}` : null, 2000, ["sbom_job"], undefined, { keepPrevious: true });
  const job = poll.data?.job ?? null;
  const online = poll.data?.worker.online ?? worker?.online ?? false;

  async function start() {
    if (!item) return;
    setBusy(true);
    try {
      const r = await api.post<{ id: number }>("/containers/sbom", { host_id: item.host_id, name: item.name }, { what: t("containers.sbom.startFailed") });
      setStarted({ key, id: r.id });
      onChanged();
    } catch {
      /* Der API-Client hat den Fehler als Toast gemeldet. */
    } finally {
      setBusy(false);
    }
  }

  const close = () => {
    setStarted(null);
    onClose();
  };
  const finished = job?.status === "done" || job?.status === "failed";
  const title = item ? t("containers.sbom.title", { name: item.name }) : t("containers.sbom.titleBare");
  const steps = job ? sbomSteps(job) : [];

  return (
    <Dialog open={!!item} sizeKey="sbom-job" title={title} onClose={close}>
      {item ? (
        jobId === null ? (
          <div className="flex flex-col gap-4">
            <p className="text-sm text-fg2">
              {t("containers.sbom.introPre")} <Mono>{item.image}</Mono> {t("containers.sbom.introPost")}
            </p>
            <div role="note" className="rounded-[3px] border border-warn bg-sunk p-3">
              <p className="mb-2 flex items-center gap-1.5 text-sm font-semibold text-warn">
                <Icon name="warn" size={16} />
                {t("containers.sbom.whatHappens")}
              </p>
              <ul className="flex flex-col gap-2 text-sm">
                {WARNINGS.map((w) => (
                  <li key={w.title}>
                    <span className="font-medium">{t(w.title)}</span> <span className="text-fg2">{t(w.text)}</span>
                  </li>
                ))}
              </ul>
            </div>
            {worker && !worker.online ? (
              <p className="text-sm text-warn">{t("containers.sbom.workerDown")}</p>
            ) : null}
            <div className="flex flex-wrap justify-end gap-2">
              <Button onClick={close}>{t("containers.sbom.cancel")}</Button>
              <Button variant="primary" busy={busy} onClick={() => void start()}>
                {t("containers.sbom.generate")}
              </Button>
            </div>
          </div>
        ) : (
          <div className="flex flex-col gap-4" aria-live="polite">
            <ol className="flex flex-col gap-2" aria-label={t("containers.sbom.progress")}>
              {steps.map((s) => (
                <li key={s.label} className="flex items-center gap-2 text-sm">
                  <span className={s.state === "done" ? "text-ok" : s.state === "failed" ? "text-crit" : s.state === "active" ? "text-accent" : "text-fg3"}>
                    <Icon name={s.state === "done" ? "ok" : s.state === "failed" ? "crit" : "pending"} size={16} />
                  </span>
                  <span className={s.state === "todo" ? "text-fg3" : s.state === "active" ? "font-medium" : ""}>{s.label}</span>
                  <span className="sr-only">{s.state === "done" ? t("containers.sbom.srDone") : s.state === "active" ? t("containers.sbom.srActive") : s.state === "failed" ? t("containers.sbom.srFailed") : t("containers.sbom.srTodo")}</span>
                </li>
              ))}
            </ol>
            {!job ? <p className="text-sm text-fg3">{t("containers.sbom.loading")}</p> : null}
            {job?.status === "queued" && !online ? (
              <p className="text-sm text-warn">{t("containers.sbom.noWorkerPre")} <Mono>sbom-worker</Mono> {t("containers.sbom.noWorkerPost")}</p>
            ) : null}
            {job?.status === "failed" ? <p className="text-sm text-crit">{job.error ? translateServer(job.error) : t("containers.sbom.failed")}</p> : null}
            {job?.status === "done" ? (
              <div className="flex flex-col gap-1 text-sm">
                <p>
                  {job.vulnerable === null
                    ? t("containers.sbom.foundPlain", { n: job.components ?? 0 })
                    : job.vulnerable > 0
                      ? t("containers.sbom.foundVuln", { n: job.components ?? 0, v: job.vulnerable })
                      : t("containers.sbom.foundClean", { n: job.components ?? 0 })}
                </p>
                {job.error ? <p className="text-warn">{translateServer(job.error)}</p> : null}
              </div>
            ) : null}
            {job ? (
              <p className="text-xs text-fg3">
                {t("containers.sbom.requestedBy", { by: job.requested_by })} <RelTime iso={job.created_at} />
              </p>
            ) : null}
            <div className="flex flex-wrap justify-end gap-2">
              {job?.status === "failed" ? (
                <Button
                  onClick={() => {
                    setStarted(null);
                    onChanged();
                  }}
                >
                  {t("containers.sbom.retry")}
                </Button>
              ) : null}
              {job?.status === "done" ? (
                <Button variant="primary" onClick={() => onResult(item)}>
                  {t("containers.sbom.result")}
                </Button>
              ) : null}
              <Button onClick={close}>{finished ? t("containers.sbom.close") : t("containers.sbom.background")}</Button>
            </div>
          </div>
        )
      ) : null}
    </Dialog>
  );
}
