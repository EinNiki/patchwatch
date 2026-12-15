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
import { useT } from "@/i18n";
import type { Key } from "@/i18n/de";

type SettingKey = keyof MonitoringSettings;
const FIELDS: { key: SettingKey; label: Key; min: number; max: number }[] = [
  { key: "max_attempts", label: "monitoring.mform.max_attempts", min: 1, max: 10 },
  { key: "renotify_minutes", label: "monitoring.mform.renotify_minutes", min: 0, max: 10_080 },
  { key: "raw_hours", label: "monitoring.mform.raw_hours", min: 6, max: 168 },
  { key: "hourly_days", label: "monitoring.mform.hourly_days", min: 7, max: 730 },
  { key: "daily_days", label: "monitoring.mform.daily_days", min: 30, max: 3650 },
  { key: "results_days", label: "monitoring.mform.results_days", min: 7, max: 365 },
];

/** Bewertung und Aufbewahrung der Checks (Server: /monitoring/settings). Speichern nur mit `settings.write`. */
export function MonitoringSettingsForm() {
  const t = useT();
  const { me } = useAuth();
  const canWrite = can(me.permissions, "settings.write");
  const s = useApi<{ settings: MonitoringSettings; defaults: MonitoringSettings; allowed_targets: string[] }>("/monitoring/settings");
  const [edit, setEdit] = useState<Partial<Record<SettingKey, string>>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (s.error && !s.data) return <ErrorNote message={s.error} />;
  if (!s.data) return <Loading what={t("monitoring.mform.loading")} />;
  const d = s.data;

  async function save(e: React.FormEvent) {
    e.preventDefault();
    const body = { ...d.settings };
    for (const f of FIELDS) {
      const raw = edit[f.key];
      if (raw === undefined) continue;
      const n = Number(raw);
      if (!Number.isInteger(n) || n < f.min || n > f.max) {
        setError(t("monitoring.mform.range", { label: t(f.label), min: f.min, max: f.max }));
        return;
      }
      body[f.key] = n;
    }
    setBusy(true);
    setError(null);
    try {
      await api.put("/monitoring/settings", body, { silent: true });
      setEdit({});
      toast.success(t("monitoring.mform.saved"));
      await s.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("monitoring.mform.saveFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(e) => void save(e)} className="flex max-w-[45rem] flex-col gap-3">
      <div className="flex flex-wrap gap-3">
        {FIELDS.map((f) => (
          <Field key={f.key} label={t(f.label)}>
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
        {t("monitoring.mform.defaults", { a: d.defaults.max_attempts, r: d.defaults.renotify_minutes, h: d.defaults.raw_hours, hd: d.defaults.hourly_days, dd: d.defaults.daily_days, rd: d.defaults.results_days })}
      </p>
      <p className="m-0 text-xs text-fg3">
        {t("monitoring.mform.allowedA")} <Mono>PATCHWATCH_MONITOR_ALLOWED_TARGETS</Mono>{t("monitoring.mform.allowedB")}{" "}
        {d.allowed_targets.length ? <Mono>{d.allowed_targets.join(", ")}</Mono> : t("monitoring.mform.allowedNone")}{t("monitoring.mform.allowedC")}
      </p>
      {error ? <ErrorNote message={error} /> : null}
      {canWrite ? (
        <Button type="submit" variant="primary" busy={busy} disabled={Object.keys(edit).length === 0} className="self-start">
          {t("monitoring.mform.save")}
        </Button>
      ) : null}
    </form>
  );
}
