"use client";

import { useState } from "react";
import { api } from "@/lib/api";
import { useAuth } from "@/components/AuthProvider";
import { can } from "@/lib/roles";
import { useAreas, type Areas } from "@/lib/areas";
import { Switch } from "@/components/Controls";
import { ErrorNote } from "@/components/States";
import { useT } from "@/i18n";
import type { Key } from "@/i18n/de";

const ROWS: { key: keyof Areas; label: Key; hint: Key }[] = [
  { key: "software", label: "auth.areas.software", hint: "auth.areas.software.hint" },
  { key: "monitoring", label: "auth.areas.monitoring", hint: "auth.areas.monitoring.hint" },
];

/** Bereiche der Oberfläche ein- und ausschalten; es wird nur ausgeblendet, nichts gelöscht. */
export function AreasForm() {
  const t = useT();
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
      setError(e instanceof Error ? e.message : t("auth.saveFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="max-w-xl">
      {ROWS.map((r) => (
        <Switch key={r.key} label={t(r.label)} hint={t(r.hint)} checked={areas[r.key]} disabled={!canWrite || busy} onChange={(e) => void toggle(r.key, e.target.checked)} />
      ))}
      {!canWrite ? <p className="mt-2 text-xs text-fg3">{t("auth.areas.needWrite")}</p> : null}
      {error ? <ErrorNote message={error} /> : null}
    </div>
  );
}
