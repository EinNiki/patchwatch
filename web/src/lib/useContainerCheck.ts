"use client";

import { useEffect, useRef, useState } from "react";
import { api } from "./api";
import { toast } from "./toastStore";
import { useLiveEvents } from "./live";
import { tr } from "@/i18n/dict";

/** Spätestens nach dieser Zeit endet „Wird geprüft“, auch wenn das Live-Ereignis ausbleibt (z. B. Verbindung getrennt). */
const FALLBACK_MS = 3 * 60_000;

/**
 * „Jetzt prüfen“ mit Live-Zustand: Nach dem Anstoßen gilt die Prüfung als laufend, bis der Server das Live-Ereignis
 * `container_check` schickt (fertig oder fehlgeschlagen); dann lädt die Liste neu und eine Meldung sagt das Ergebnis.
 * `hostId`: nur die Images dieses Hosts.
 */
export function useContainerCheck(hostId: number | undefined, reload: () => Promise<void>) {
  const [busy, setBusy] = useState(false);
  const [running, setRunning] = useState<number | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);

  const finish = (state: "done" | "failed" | "timeout") => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
    setRunning(null);
    void reload();
    if (state === "done") toast.success(tr("containers.check.done"));
    else if (state === "failed") toast.error(tr("containers.check.failed"));
  };

  useLiveEvents(["container_check"], (e) => {
    if (e.type !== "container_check" || running === null) return;
    finish(e.state === "failed" ? "failed" : "done");
  });

  async function start() {
    setBusy(true);
    try {
      const r = await api.post<{ started: number; skipped_recent: number }>("/containers/check", hostId === undefined ? {} : { host_id: hostId }, { what: tr("containers.page.checkFailed") });
      if (r.started > 0) {
        setRunning(r.started);
        timer.current = setTimeout(() => finish("timeout"), FALLBACK_MS);
      } else {
        toast.info(tr("containers.page.checkNothing"));
        await reload();
      }
    } catch {
      /* Der API-Client hat den Fehler als Toast gemeldet. */
    } finally {
      setBusy(false);
    }
  }

  return { start, busy, running };
}

/** Jüngster Prüfzeitpunkt einer Liste (für „Zuletzt geprüft …“); `null`, wenn noch nie geprüft. */
export function lastChecked(items: readonly { checked_at: string | null }[] | undefined): string | null {
  let best: string | null = null;
  for (const it of items ?? []) if (it.checked_at && (!best || it.checked_at > best)) best = it.checked_at;
  return best;
}
