"use client";

import { useState } from "react";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toastStore";
import { can } from "@/lib/roles";
import { useApi } from "@/lib/useApi";
import { useAuth } from "@/components/AuthProvider";
import { Button, Field, TextInput } from "@/components/Controls";
import { ErrorNote, Loading } from "@/components/States";
import { Mono } from "@/components/Version";
import type { MonitoringSettings } from "@/lib/monitoring";

type Key = keyof MonitoringSettings;
const FIELDS: { key: Key; label: string; min: number; max: number }[] = [
  { key: "max_attempts", label: "Fehlversuche bis zum Alarm", min: 1, max: 10 },
  { key: "renotify_minutes", label: "Alarm wiederholen nach (Minuten, 0 = nie)", min: 0, max: 10_080 },
  { key: "raw_hours", label: "Rohwerte aufbewahren (Stunden)", min: 6, max: 168 },
  { key: "hourly_days", label: "Stundenwerte aufbewahren (Tage)", min: 7, max: 730 },
  { key: "daily_days", label: "Tageswerte aufbewahren (Tage)", min: 30, max: 3650 },
  { key: "results_days", label: "Ergebnisverlauf aufbewahren (Tage)", min: 7, max: 365 },
];

/** Bewertung und Aufbewahrung der Checks (Server: /monitoring/settings). Speichern nur mit `settings.write`. */
export function MonitoringSettingsForm() {
  const { me } = useAuth();
  const canWrite = can(me.permissions, "settings.write");
  const s = useApi<{ settings: MonitoringSettings; defaults: MonitoringSettings; allowed_targets: string[] }>("/monitoring/settings");
  const [edit, setEdit] = useState<Partial<Record<Key, string>>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (s.error && !s.data) return <ErrorNote message={s.error} />;
  if (!s.data) return <Loading what="Monitoring-Einstellungen" />;
  const d = s.data;

  async function save(e: React.FormEvent) {
    e.preventDefault();
    const body = { ...d.settings };
    for (const f of FIELDS) {
      const raw = edit[f.key];
      if (raw === undefined) continue;
      const n = Number(raw);
      if (!Number.isInteger(n) || n < f.min || n > f.max) {
        setError(`${f.label}: bitte eine ganze Zahl zwischen ${f.min} und ${f.max} eingeben.`);
        return;
      }
      body[f.key] = n;
    }
    setBusy(true);
    setError(null);
    try {
      await api.put("/monitoring/settings", body, { silent: true });
      setEdit({});
      toast.success("Monitoring-Einstellungen gespeichert.");
      await s.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Einstellungen konnten nicht gespeichert werden.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(e) => void save(e)} className="flex max-w-[45rem] flex-col gap-3">
      <div className="flex flex-wrap gap-3">
        {FIELDS.map((f) => (
          <Field key={f.key} label={f.label}>
            <TextInput
              type="number"
              inputMode="numeric"
              min={f.min}
              max={f.max}
              value={edit[f.key] ?? String(d.settings[f.key])}
              onChange={(e) => setEdit((x) => ({ ...x, [f.key]: e.target.value }))}
              disabled={!canWrite}
              className="w-28"
            />
          </Field>
        ))}
      </div>
      <p className="m-0 text-xs text-fg3">
        Standard: {d.defaults.max_attempts} Fehlversuche, Wiederholung nach {d.defaults.renotify_minutes} Minuten, Rohwerte {d.defaults.raw_hours} Stunden,
        Stundenwerte {d.defaults.hourly_days} Tage, Tageswerte {d.defaults.daily_days} Tage, Verlauf {d.defaults.results_days} Tage. Graphen über längere
        Zeiträume nutzen die verdichteten Werte. Eine Angabe in der Definition auf dem Host hat Vorrang vor den Fehlversuchen.
      </p>
      <p className="m-0 text-xs text-fg3">
        Externe Checks dürfen interne Ziele nur prüfen, wenn sie in <Mono>PATCHWATCH_MONITOR_ALLOWED_TARGETS</Mono> stehen:{" "}
        {d.allowed_targets.length ? <Mono>{d.allowed_targets.join(", ")}</Mono> : "keine (nur öffentliche Adressen)"}. Loopback und Metadaten-Adressen sind
        immer gesperrt.
      </p>
      {error ? <ErrorNote message={error} /> : null}
      {canWrite ? (
        <Button type="submit" variant="primary" busy={busy} disabled={Object.keys(edit).length === 0} className="self-start">
          Speichern
        </Button>
      ) : null}
    </form>
  );
}
