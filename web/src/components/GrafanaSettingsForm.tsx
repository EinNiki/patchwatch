"use client";

import { useState } from "react";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toastStore";
import { can } from "@/lib/roles";
import { MODE_LABEL, useGrafana, type GrafanaMode } from "@/lib/grafana";
import { useAuth } from "@/components/AuthProvider";
import { Button, Field, Select, TextInput } from "@/components/Controls";
import { ErrorNote, Loading } from "@/components/States";
import { Mono } from "@/components/Version";

/**
 * Welches Grafana zu den Checks gehört: keins, das mitgelieferte oder ein eigener Server. Bei einem eigenen Server holt sich
 * dieser die Daten selbst von patchwatch (Prometheus-Datenquelle mit Token); patchwatch ruft den Server nie auf, die Adresse
 * dient nur Links und der Einbettung.
 */
export function GrafanaSettingsForm() {
  const { me } = useAuth();
  const canWrite = can(me.permissions, "settings.write");
  const g = useGrafana();
  const [mode, setMode] = useState<GrafanaMode | null>(null);
  const [url, setUrl] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (g.error && !g.data) return <ErrorNote message={g.error} />;
  if (!g.data) return <Loading what="Grafana-Einstellung" />;
  const cur = g.data;
  const m = mode ?? cur.mode;
  const u = url ?? cur.url;
  const dirty = m !== cur.mode || u !== cur.url;
  const origin = typeof window === "undefined" ? "" : window.location.origin;

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.put("/monitoring/grafana", { mode: m, url: u }, { silent: true });
      setMode(null);
      setUrl(null);
      toast.success("Grafana-Einstellung gespeichert.");
      await g.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Einstellung konnte nicht gespeichert werden.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(e) => void save(e)} className="flex max-w-[45rem] flex-col gap-3">
      <Field label="Grafana">
        <Select value={m} onChange={(e) => setMode(e.target.value as GrafanaMode)} disabled={!canWrite} aria-label="Grafana">
          {(["off", "builtin", "external"] as const).map((k) => (
            <option key={k} value={k} disabled={k === "builtin" && !cur.builtin_available}>
              {MODE_LABEL[k]}
              {k === "builtin" && !cur.builtin_available ? " (nicht eingerichtet)" : ""}
            </option>
          ))}
        </Select>
      </Field>
      {m === "external" || (m === "builtin" && u) ? (
        <Field label={m === "external" ? "Adresse deines Grafana-Servers" : "Adresse (optional, nur für „In Grafana öffnen“)"}>
          <TextInput value={u} onChange={(e) => setUrl(e.target.value)} disabled={!canWrite} placeholder="https://grafana.example.lan" maxLength={200} className="w-full font-mono" />
        </Field>
      ) : null}
      {m === "off" ? (
        <p className="m-0 text-xs text-fg3">Ohne Grafana bleiben die eingebauten Graphen unter Monitoring → Graphen; der Menüpunkt „Grafana“ und die Symbole bei den Checks entfallen.</p>
      ) : null}
      {m === "builtin" ? (
        <p className="m-0 text-xs text-fg3">
          Das mitgelieferte Grafana läuft unter <Mono>/grafana</Mono> (Docker-Profil <Mono>grafana</Mono>) und nutzt die Anmeldung von patchwatch.
        </p>
      ) : null}
      {m === "external" ? (
        <div className="flex flex-col gap-1 rounded-sm border border-line bg-sunk px-3 py-2 text-xs text-fg2">
          <p className="m-0 font-semibold text-fg">So bekommt dein Grafana die Daten</p>
          <p className="m-0">
            Dein Server holt sie selbst bei patchwatch ab; patchwatch verbindet sich nie nach außen. Lege in Grafana eine Datenquelle vom Typ{" "}
            <strong>Prometheus</strong> an:
          </p>
          <ul className="m-0 pl-4">
            <li>
              URL: <Mono>{origin}/api/v1/grafana/prom</Mono> (dein Grafana muss patchwatch unter dieser Adresse erreichen)
            </li>
            <li>
              HTTP-Methode <Mono>GET</Mono>, Kopfzeile <Mono>Authorization</Mono> mit dem Wert <Mono>Bearer &lt;Token&gt;</Mono>
            </li>
            <li>
              Token: der Wert von <Mono>PATCHWATCH_GRAFANA_TOKEN</Mono> in der Konfiguration von patchwatch (wird hier nie angezeigt)
            </li>
            <li>
              Dashboards: <Mono>grafana/dashboards/*.json</Mono> aus dem patchwatch-Repository importieren (Datenquelle <Mono>patchwatch</Mono>)
            </li>
          </ul>
          <p className="m-0">
            Zum Einbetten unter Monitoring → Grafana muss dein Server das erlauben (<Mono>allow_embedding = true</Mono>) und aus patchwatch erreichbar sein.
            Sonst öffnet der Link in einem neuen Tab.
          </p>
        </div>
      ) : null}
      {error ? <ErrorNote message={error} /> : null}
      {canWrite ? (
        <Button type="submit" variant="primary" busy={busy} disabled={!dirty} className="self-start">
          Speichern
        </Button>
      ) : null}
    </form>
  );
}
