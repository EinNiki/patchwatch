"use client";

import { useState } from "react";
import { api } from "@/lib/api";
import { useAuth } from "@/components/AuthProvider";
import { can } from "@/lib/roles";
import { useAreas, type Areas } from "@/lib/areas";
import { Switch } from "@/components/Controls";
import { ErrorNote } from "@/components/States";

const ROWS: { key: keyof Areas; label: string; hint: string }[] = [
  { key: "cves", label: "CVEs", hint: "Menüpunkt CVEs und Reiter „CVEs“ am Host. Die Bewertung läuft weiter." },
  { key: "software", label: "Software", hint: "Menüpunkt Software und Reiter „Software“ am Host. Importierte Inventare bleiben erhalten." },
  { key: "monitoring", label: "Monitoring", hint: "Gruppe Monitoring (Checks, Graphen, Grafana) und Reiter „Checks“ am Host. Die Checks laufen weiter." },
];

/** Bereiche der Oberfläche ein- und ausschalten; es wird nur ausgeblendet, nichts gelöscht. */
export function AreasForm() {
  const { me } = useAuth();
  const canWrite = can(me.permissions, "settings.write");
  const { areas, reload } = useAreas();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function toggle(key: keyof Areas, value: boolean) {
    setBusy(true);
    setError(null);
    try {
      await api.put("/settings/areas", { ...areas, [key]: value }, { silent: true });
      reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Speichern fehlgeschlagen");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="max-w-xl">
      {ROWS.map((r) => (
        <Switch key={r.key} label={r.label} hint={r.hint} checked={areas[r.key]} disabled={!canWrite || busy} onChange={(e) => void toggle(r.key, e.target.checked)} />
      ))}
      {!canWrite ? <p className="mt-2 text-xs text-fg3">Nur mit dem Recht settings.write änderbar.</p> : null}
      {error ? <ErrorNote message={error} /> : null}
    </div>
  );
}
