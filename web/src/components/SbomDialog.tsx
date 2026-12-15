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

/** Was beim Erzeugen passiert. Steht vor dem Start im Fenster, damit niemand ahnungslos einen Abruf auslöst. */
const WARNINGS: { title: string; text: string }[] = [
  { title: "Das Image wird bei der Registry gelesen.", text: "Der SBOM-Worker lädt die Schichten des Images (oft mehrere hundert MB). Beim Docker Hub zählt das gegen das anonyme Abruflimit." },
  { title: "Nichts wird gestartet oder verändert.", text: "Das Image wird nur ausgelesen, nie ausgeführt. Auf dem Host passiert nichts." },
  { title: "Paketnamen und Versionen gehen an OSV.", text: "Das SBOM wird zum Inventar des Hosts und bei osv.dev auf bekannte Meldungen geprüft. Nur Alpine, Debian und Pakete aus Sprachen sind prüfbar." },
  { title: "Es dauert meist 1 bis 5 Minuten.", text: "Das Fenster kann offen bleiben oder geschlossen werden; der Stand steht danach wieder hier." },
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
      const r = await api.post<{ id: number }>("/containers/sbom", { host_id: item.host_id, name: item.name }, { what: "SBOM-Erzeugung konnte nicht gestartet werden" });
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
  const title = item ? `SBOM erzeugen für ${item.name}` : "SBOM erzeugen";
  const steps = job ? sbomSteps(job) : [];

  return (
    <Dialog open={!!item} sizeKey="sbom-job" title={title} onClose={close}>
      {item ? (
        jobId === null ? (
          <div className="flex flex-col gap-4">
            <p className="text-sm text-fg2">
              Für <Mono>{item.image}</Mono> wird eine Stückliste (SBOM) erzeugt, damit CVEs zu diesem Container angezeigt werden können.
            </p>
            <div role="note" className="rounded-[3px] border border-warn bg-sunk p-3">
              <p className="mb-2 flex items-center gap-1.5 text-sm font-semibold text-warn">
                <Icon name="warn" size={16} />
                Das passiert, wenn du fortfährst
              </p>
              <ul className="flex flex-col gap-2 text-sm">
                {WARNINGS.map((w) => (
                  <li key={w.title}>
                    <span className="font-medium">{w.title}</span> <span className="text-fg2">{w.text}</span>
                  </li>
                ))}
              </ul>
            </div>
            {worker && !worker.online ? (
              <p className="text-sm text-warn">Der SBOM-Worker meldet sich gerade nicht. Der Auftrag wartet, bis er wieder läuft.</p>
            ) : null}
            <div className="flex flex-wrap justify-end gap-2">
              <Button onClick={close}>Abbrechen</Button>
              <Button variant="primary" busy={busy} onClick={() => void start()}>
                SBOM erzeugen
              </Button>
            </div>
          </div>
        ) : (
          <div className="flex flex-col gap-4" aria-live="polite">
            <ol className="flex flex-col gap-2" aria-label="Fortschritt">
              {steps.map((s) => (
                <li key={s.label} className="flex items-center gap-2 text-sm">
                  <span className={s.state === "done" ? "text-ok" : s.state === "failed" ? "text-crit" : s.state === "active" ? "text-accent" : "text-fg3"}>
                    <Icon name={s.state === "done" ? "ok" : s.state === "failed" ? "crit" : "pending"} size={16} />
                  </span>
                  <span className={s.state === "todo" ? "text-fg3" : s.state === "active" ? "font-medium" : ""}>{s.label}</span>
                  <span className="sr-only">{s.state === "done" ? "erledigt" : s.state === "active" ? "läuft" : s.state === "failed" ? "fehlgeschlagen" : "wartet"}</span>
                </li>
              ))}
            </ol>
            {!job ? <p className="text-sm text-fg3">Stand wird geladen …</p> : null}
            {job?.status === "queued" && !online ? (
              <p className="text-sm text-warn">Der SBOM-Worker meldet sich nicht. Läuft der Container <Mono>sbom-worker</Mono> (Profil „sbom“)?</p>
            ) : null}
            {job?.status === "failed" ? <p className="text-sm text-crit">{job.error ?? "Das Erzeugen ist fehlgeschlagen."}</p> : null}
            {job?.status === "done" ? (
              <div className="flex flex-col gap-1 text-sm">
                <p>
                  {job.components ?? 0} Komponenten gefunden
                  {job.vulnerable === null ? "" : job.vulnerable > 0 ? `, ${job.vulnerable} mit bekannten CVEs.` : ", keine mit bekannten CVEs bei OSV."}
                </p>
                {job.error ? <p className="text-warn">{job.error}</p> : null}
              </div>
            ) : null}
            {job ? (
              <p className="text-xs text-fg3">
                Angefordert von {job.requested_by} <RelTime iso={job.created_at} />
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
                  Erneut versuchen
                </Button>
              ) : null}
              {job?.status === "done" ? (
                <Button variant="primary" onClick={() => onResult(item)}>
                  Ergebnis ansehen
                </Button>
              ) : null}
              <Button onClick={close}>{finished ? "Schließen" : "Im Hintergrund weiter"}</Button>
            </div>
          </div>
        )
      ) : null}
    </Dialog>
  );
}
