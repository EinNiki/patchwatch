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
import { useT } from "@/i18n";

/**
 * Welches Grafana zu den Checks gehört: keins, das mitgelieferte oder ein eigener Server. Bei einem eigenen Server holt sich
 * dieser die Daten selbst von patchwatch (Prometheus-Datenquelle mit Token); patchwatch ruft den Server nie auf, die Adresse
 * dient nur Links und der Einbettung.
 */
export function GrafanaSettingsForm() {
  const t = useT();
  const { me } = useAuth();
  const canWrite = can(me.permissions, "settings.write");
  const g = useGrafana();
  const [mode, setMode] = useState<GrafanaMode | null>(null);
  const [url, setUrl] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (g.error && !g.data) return <ErrorNote message={g.error} />;
  if (!g.data) return <Loading what={t("monitoring.gform.loading")} />;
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
      toast.success(t("monitoring.gform.saved"));
      await g.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("monitoring.gform.saveFailed"));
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
              {t(MODE_LABEL[k])}
              {k === "builtin" && !cur.builtin_available ? t("monitoring.gform.notSetUp") : ""}
            </option>
          ))}
        </Select>
      </Field>
      {m === "external" || (m === "builtin" && u) ? (
        <Field label={m === "external" ? t("monitoring.gform.addrExternal") : t("monitoring.gform.addrBuiltin")}>
          <TextInput value={u} onChange={(e) => setUrl(e.target.value)} disabled={!canWrite} placeholder="https://grafana.example.lan" maxLength={200} className="w-full font-mono" />
        </Field>
      ) : null}
      {m === "off" ? (
        <p className="m-0 text-xs text-fg3">{t("monitoring.gform.offNote")}</p>
      ) : null}
      {m === "builtin" ? (
        <p className="m-0 text-xs text-fg3">
          {t("monitoring.gform.builtinA")} <Mono>/grafana</Mono> {t("monitoring.gform.builtinB")} <Mono>grafana</Mono>{t("monitoring.gform.builtinC")}
        </p>
      ) : null}
      {m === "external" ? (
        <div className="flex flex-col gap-1 rounded-sm border border-line bg-sunk px-3 py-2 text-xs text-fg2">
          <p className="m-0 font-semibold text-fg">{t("monitoring.gform.extTitle")}</p>
          <p className="m-0">
            {t("monitoring.gform.extP1")} <strong>Prometheus</strong>{t("monitoring.gform.extP1Post")}
          </p>
          <ul className="m-0 pl-4">
            <li>
              {t("monitoring.gform.li1")} <Mono>{origin}/api/v1/grafana/prom</Mono> {t("monitoring.gform.li1Post")}
            </li>
            <li>
              {t("monitoring.gform.li2a")} <Mono>GET</Mono>{t("monitoring.gform.li2b")} <Mono>Authorization</Mono> {t("monitoring.gform.li2c")} <Mono>Bearer &lt;Token&gt;</Mono>
            </li>
            <li>
              {t("monitoring.gform.li3a")} <Mono>PATCHWATCH_GRAFANA_TOKEN</Mono> {t("monitoring.gform.li3b")}
            </li>
            <li>
              {t("monitoring.gform.li4a")} <Mono>grafana/dashboards/*.json</Mono> {t("monitoring.gform.li4b")} <Mono>patchwatch</Mono>)
            </li>
          </ul>
          <p className="m-0">
            {t("monitoring.gform.p2a")}<Mono>allow_embedding = true</Mono>{t("monitoring.gform.p2b")}
          </p>
        </div>
      ) : null}
      {error ? <ErrorNote message={error} /> : null}
      {canWrite ? (
        <Button type="submit" variant="primary" busy={busy} disabled={!dirty} className="self-start">
          {t("monitoring.gform.save")}
        </Button>
      ) : null}
    </form>
  );
}
