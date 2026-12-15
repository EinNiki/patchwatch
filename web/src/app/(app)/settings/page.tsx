"use client";

import { useState } from "react";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toastStore";
import { useApi } from "@/lib/useApi";
import type { Settings } from "@/lib/types";
import { useAuth } from "@/components/AuthProvider";
import { Button, Field, Select, TextInput } from "@/components/Controls";
import { SettingsSection } from "@/components/SettingsSection";
import { PageHeader } from "@/components/PageHeader";
import { ErrorNote, Loading } from "@/components/States";
import { LanguageSelect, ThemeSelect } from "@/components/ThemeSelect";
import { useT } from "@/i18n";
import { translateServer } from "@/i18n/serverMessages";
import { RegistriesForm } from "@/components/RegistriesForm";
import { RelTime } from "@/components/RelTime";
import { Mono } from "@/components/Version";
import { AvatarForm } from "@/components/AvatarForm";
import { OidcSettings } from "@/components/users/OidcSettings";
import { LdapSettings } from "@/components/users/LdapSettings";
import { PasskeysForm } from "@/components/PasskeysForm";
import { TwoFactorForm } from "@/components/TwoFactorForm";
import { SessionsForm } from "@/components/SessionsForm";
import { MonitoringSettingsForm } from "@/components/MonitoringSettingsForm";
import { AreasForm } from "@/components/AreasForm";
import { GrafanaSettingsForm } from "@/components/GrafanaSettingsForm";
import { can, type RolesResponse } from "@/lib/roles";

const MIN_LEN = 12;

/** Konto: Anzeigename ändern (vor allem bei OIDC, wo der Anbieter den Namen vorgibt). Der Anmeldename bleibt unverändert. */
function ProfileForm() {
  const t = useT();
  const { me, setDisplayName } = useAuth();
  const current = me.display_name || me.username;
  const [name, setName] = useState(current);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const trimmed = name.trim();

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.put<{ display_name: string }>("/auth/profile", { display_name: trimmed }, { silent: true });
      setDisplayName(r.display_name);
      setName(r.display_name);
      toast.success(t("auth.set.nameSaved"));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("auth.set.nameFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(e) => void submit(e)} className="flex max-w-sm flex-col gap-3">
      <Field label={t("auth.set.displayName")}>
        <TextInput value={name} onChange={(e) => setName(e.target.value)} autoComplete="nickname" required maxLength={60} />
      </Field>
      {error ? <ErrorNote message={error} /> : null}
      <Button type="submit" variant="primary" busy={busy} disabled={!trimmed || trimmed === current} className="self-start">
        {t("auth.set.saveName")}
      </Button>
    </form>
  );
}

function PasswordForm() {
  const t = useT();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (next.length < MIN_LEN) return setError(t("auth.fpc.tooShort", { n: MIN_LEN }));
    if (next !== again) return setError(t("auth.fpc.mismatch"));
    setBusy(true);
    setError(null);
    try {
      await api.post("/auth/password", { current_password: current, new_password: next }, { silent: true });
      setCurrent("");
      setNext("");
      setAgain("");
      toast.success(t("auth.set.pwChanged"));
    } catch (err) {
      setError(err instanceof ApiError ? (err.status === 429 ? t("auth.tooMany", { s: err.retryAfter ?? 60 }) : err.message) : t("auth.fpc.failed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(e) => void submit(e)} className="flex max-w-sm flex-col gap-3">
      <Field label={t("auth.set.currentPw")}>
        <TextInput type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" required maxLength={256} />
      </Field>
      <Field label={t("auth.fpc.new", { n: MIN_LEN })}>
        <TextInput type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" required maxLength={256} />
      </Field>
      <Field label={t("auth.fpc.repeat")}>
        <TextInput type="password" value={again} onChange={(e) => setAgain(e.target.value)} autoComplete="new-password" required maxLength={256} />
      </Field>
      {error ? <ErrorNote message={error} /> : null}
      <Button type="submit" variant="primary" busy={busy} disabled={!current || !next || !again} className="self-start">
        {t("auth.fpc.title")}
      </Button>
    </form>
  );
}

/** Zeitpläne: Feed-Intervalle, Report-Anforderung des Servers, "meldet sich nicht", Aufbewahrung. Ein Speichern für alles. */
function Schedules() {
  const t = useT();
  const s = useApi<Settings>("/settings");
  const [edit, setEdit] = useState<Partial<Record<string, string>>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (s.error && !s.data) return <ErrorNote message={s.error} />;
  if (!s.data) return <Loading what={t("auth.set.loading")} />;
  const d = s.data;
  const rs = d.report_schedule;
  const val = (k: string, base: string | number) => edit[k] ?? String(base);
  const set = (k: string) => (e: { target: { value: string } }) => {
    setEdit((x) => ({ ...x, [k]: e.target.value }));
  };
  const mode = val("mode", rs.mode);
  const dirty = Object.keys(edit).length > 0;

  function int(label: string, raw: string, min: number, max: number): number {
    const n = Number(raw);
    if (!Number.isInteger(n) || n < min || n > max) throw new Error(t("auth.set.intError", { label, min, max }));
    return n;
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    try {
      const body: Record<string, unknown> = {};
      const feed_intervals: Record<string, number> = {};
      for (const f of d.feeds) {
        if (edit[`feed.${f.source}`] !== undefined) feed_intervals[f.source] = int(t("auth.set.l.feed", { label: f.label }), edit[`feed.${f.source}`]!, d.feed_interval_min_minutes, d.feed_interval_max_minutes);
      }
      if (Object.keys(feed_intervals).length) body.feed_intervals = feed_intervals;
      const feed_bulk_intervals: Record<string, number> = {};
      for (const f of d.feeds) {
        if (f.bulk_interval_minutes !== null && edit[`bulk.${f.source}`] !== undefined) feed_bulk_intervals[f.source] = int(t("auth.set.l.bulk", { label: f.label }), edit[`bulk.${f.source}`]!, d.feed_interval_min_minutes, d.feed_interval_max_minutes);
      }
      if (Object.keys(feed_bulk_intervals).length) body.feed_bulk_intervals = feed_bulk_intervals;
      if (edit.stale !== undefined) body.stale_after_hours = int(t("auth.set.l.stale"), edit.stale, d.stale_after_min_hours, d.stale_after_max_hours);
      if (edit.containers !== undefined) body.container_interval_hours = int(t("auth.set.l.containers"), edit.containers, d.container_interval_min_hours, d.container_interval_max_hours);
      if (edit.session !== undefined) body.session_ttl_hours = int(t("auth.set.l.session"), edit.session, d.session_ttl_min_hours, d.session_ttl_max_hours);
      if (edit.retention !== undefined) body.report_retention_days = int(t("auth.set.l.retention"), edit.retention, d.report_retention_min_days, d.report_retention_max_days);
      if (["mode", "every", "at", "tz"].some((k) => edit[k] !== undefined)) {
        if (mode === "interval") body.report_schedule = { mode, every_hours: int(t("auth.set.l.every"), val("every", rs.mode === "interval" ? rs.every_hours : 24), d.report_every_hours_min, d.report_every_hours_max) };
        else if (mode === "daily") body.report_schedule = { mode, at: val("at", rs.mode === "daily" ? rs.at : "04:00"), tz: val("tz", rs.mode === "daily" ? rs.tz : Intl.DateTimeFormat().resolvedOptions().timeZone) };
        else body.report_schedule = { mode: "off" };
      }
      setBusy(true);
      setError(null);
      await api.put("/settings", body);
      setEdit({});
      toast.success(t("auth.set.saved"));
      await s.reload();
    } catch (err) {
      // Serverfehler zeigt der API-Client als Toast; hier bleiben nur Feldfehler der Eingabeprüfung.
      if (!(err instanceof ApiError)) setError(err instanceof Error ? err.message : t("auth.set.saveFailed"));
    } finally {
      setBusy(false);
    }
  }

  const num = "w-28";
  return (
    <form onSubmit={(e) => void save(e)} className="flex max-w-[45rem] flex-col gap-5">
      <fieldset className="flex flex-col gap-3">
        <legend className="mb-1 font-semibold">{t("auth.set.feeds")}</legend>
        <div className="flex flex-wrap gap-3">
          {d.feeds.map((f) => (
            <Field key={f.source} label={t("auth.set.feedMinutes", { label: f.label })}>
              <TextInput type="number" inputMode="numeric" min={d.feed_interval_min_minutes} max={d.feed_interval_max_minutes} value={val(`feed.${f.source}`, f.interval_minutes)} onChange={set(`feed.${f.source}`)} className={num} />
            </Field>
          ))}
          {d.feeds.filter((f) => f.bulk_interval_minutes !== null).map((f) => (
            <Field key={`bulk.${f.source}`} label={t("auth.set.bulkMinutes", { label: f.label })}>
              <TextInput type="number" inputMode="numeric" min={d.feed_interval_min_minutes} max={d.feed_interval_max_minutes} value={val(`bulk.${f.source}`, f.bulk_interval_minutes ?? 1440)} onChange={set(`bulk.${f.source}`)} className={num} />
            </Field>
          ))}
        </div>
        <p className="text-xs text-fg3">
          {t("auth.set.feedNote", { min: d.feed_interval_min_minutes, max: d.feed_interval_max_minutes, def: d.feeds[0]?.default_minutes ?? 60 })}
        </p>
      </fieldset>

      <fieldset className="flex flex-col gap-3">
        <legend className="mb-1 font-semibold">{t("auth.set.hosts")}</legend>
        <div className="flex flex-wrap items-end gap-3">
          <Field label={t("auth.set.schedule")}>
            <Select value={mode} onChange={set("mode")}>
              <option value="off">{t("auth.set.mode.off")}</option>
              <option value="interval">{t("auth.set.mode.interval")}</option>
              <option value="daily">{t("auth.set.mode.daily")}</option>
            </Select>
          </Field>
          {mode === "interval" ? (
            <Field label={t("auth.set.hours")}>
              <TextInput type="number" inputMode="numeric" min={d.report_every_hours_min} max={d.report_every_hours_max} value={val("every", rs.mode === "interval" ? rs.every_hours : 24)} onChange={set("every")} className={num} />
            </Field>
          ) : null}
          {mode === "daily" ? (
            <>
              <Field label={t("auth.set.time")}>
                <TextInput type="time" value={val("at", rs.mode === "daily" ? rs.at : "04:00")} onChange={set("at")} className="w-32" />
              </Field>
              <Field label={t("auth.set.tz")}>
                <TextInput value={val("tz", rs.mode === "daily" ? rs.tz : Intl.DateTimeFormat().resolvedOptions().timeZone)} onChange={set("tz")} className="w-52" maxLength={64} />
              </Field>
            </>
          ) : null}
        </div>
        <p className="text-xs text-fg3">
          {t("auth.set.hostsNote")}
          {rs.last_run ? <> {t("auth.set.lastRequest")} <RelTime iso={rs.last_run} />.</> : null}
        </p>
        <p className="text-xs text-fg3">{translateServer(d.checkin_interval_hint)}</p>
      </fieldset>

      <fieldset className="flex flex-col gap-3">
        <legend className="mb-1 font-semibold">{t("auth.set.images")}</legend>
        <div className="flex flex-wrap gap-3">
          <Field label={t("auth.set.imageEvery")}>
            <TextInput type="number" inputMode="numeric" min={d.container_interval_min_hours} max={d.container_interval_max_hours} value={val("containers", d.container_interval_hours)} onChange={set("containers")} className={num} />
          </Field>
        </div>
        <p className="text-xs text-fg3">
          {t("auth.set.imagesNote", { min: d.container_interval_min_hours, max: d.container_interval_max_hours, def: d.container_interval_default_hours })}
        </p>
      </fieldset>

      <fieldset className="flex flex-col gap-3">
        <legend className="mb-1 font-semibold">{t("auth.set.retention")}</legend>
        <div className="flex flex-wrap gap-3">
          <Field label={t("auth.set.staleAfter")}>
            <TextInput type="number" inputMode="numeric" min={d.stale_after_min_hours} max={d.stale_after_max_hours} value={val("stale", d.stale_after_hours)} onChange={set("stale")} className={num} />
          </Field>
          <Field label={t("auth.set.keepDays")}>
            <TextInput type="number" inputMode="numeric" min={d.report_retention_min_days} max={d.report_retention_max_days} value={val("retention", d.report_retention_days)} onChange={set("retention")} className={num} />
          </Field>
          <Field label={t("auth.set.sessionValid")}>
            <TextInput type="number" inputMode="numeric" min={d.session_ttl_min_hours} max={d.session_ttl_max_hours} value={val("session", d.session_ttl_hours)} onChange={set("session")} className={num} />
          </Field>
        </div>
        <p className="text-xs text-fg3">
          {t("auth.set.retNote.session", { min: d.session_ttl_min_hours, max: d.session_ttl_max_hours, def: d.session_ttl_default_hours })} {t("auth.set.retNote.stale", { min: d.stale_after_min_hours, max: d.stale_after_max_hours, def: d.stale_after_default_hours })} (<Mono>PATCHWATCH_STALE_AFTER_HOURS</Mono>). {t("auth.set.retNote.keep", { min: d.report_retention_min_days, max: d.report_retention_max_days, def: d.report_retention_default_days })}
        </p>
      </fieldset>

      {error ? <ErrorNote message={error} /> : null}
      <Button type="submit" variant="primary" busy={busy} disabled={!dirty} className="self-start">
        {t("auth.save")}
      </Button>
    </form>
  );
}

export default function SettingsPage() {
  const t = useT();
  const { me } = useAuth();
  const canOidc = can(me.permissions, "oidc.manage");
  // Die Rollenliste (für Gruppe → Rolle) liefert der Server nur mit dem Recht zur Benutzerverwaltung; sonst gilt die feste Liste.
  const roles = useApi<RolesResponse>(canOidc && can(me.permissions, "users.manage") ? "/roles" : null);
  return (
    <>
      <PageHeader title={t("auth.set.title")} />

      <SettingsSection id="acct-h" title={t("auth.set.account")} description={<>{t("auth.set.signedInAs")} <Mono>{me.username}</Mono>.</>}>
        <div className="flex flex-col gap-6">
          <ProfileForm />
          <AvatarForm />
          {me.auth_kind === "local" || !me.auth_kind ? <PasswordForm /> : <p className="m-0 max-w-prose text-sm text-fg2">{t("auth.set.pwProvider", { kind: me.auth_kind === "ldap" ? "LDAP" : "OIDC" })}</p>}
        </div>
      </SettingsSection>

      <SettingsSection id="passkey-h" title={t("auth.set.passkeys")} description={t("auth.set.passkeysDesc")}>
        <PasskeysForm />
      </SettingsSection>

      <SettingsSection id="2fa-h" title={t("auth.set.twofa")} description={t("auth.set.twofaDesc")}>
        <TwoFactorForm />
      </SettingsSection>

      <SettingsSection id="sess-h" title={t("auth.set.sessions")} description={t("auth.set.sessionsDesc")}>
        <SessionsForm />
      </SettingsSection>

      <SettingsSection id="look-h" title={t("auth.set.look")} description={t("auth.set.lookDesc")}>
        <div className="flex flex-wrap gap-x-6 gap-y-3">
          <ThemeSelect />
          <LanguageSelect />
        </div>
      </SettingsSection>

      <SettingsSection id="sched-h" title={t("auth.set.schedules")} description={t("auth.set.schedulesDesc")}>
        <Schedules />
      </SettingsSection>

      {can(me.permissions, "monitoring.read") ? (
        <SettingsSection id="mon-h" title={t("auth.set.checks")} description={t("auth.set.checksDesc")}>
          <MonitoringSettingsForm />
        </SettingsSection>
      ) : null}

      <SettingsSection id="areas-h" title={t("auth.set.areas")} description={t("auth.set.areasDesc")}>
          <AreasForm />
      </SettingsSection>

      {can(me.permissions, "monitoring.read") ? (
        <SettingsSection id="grafana-h" title="Grafana" description={t("auth.set.grafanaDesc")}>
          <GrafanaSettingsForm />
        </SettingsSection>
      ) : null}

      <SettingsSection id="oidc" title={t("auth.set.oidc")} description={t("auth.set.oidcDesc")}>
        {canOidc ? (
          <OidcSettings roles={roles.data} />
        ) : (
          <p role="note" className="m-0 max-w-prose border-l-4 border-line bg-sunk px-3 py-2 text-fg2">
            {t("auth.set.oidcNoPerm")}
          </p>
        )}
      </SettingsSection>

      {can(me.permissions, "registries.manage") ? (
        <SettingsSection id="registries" title={t("reg.title")} description={t("reg.desc")}>
          <RegistriesForm />
        </SettingsSection>
      ) : null}

      <SettingsSection id="ldap" title={t("auth.set.ldap")} description={t("auth.set.ldapDesc")}>
        {canOidc ? (
          <LdapSettings />
        ) : (
          <p role="note" className="m-0 max-w-prose border-l-4 border-line bg-sunk px-3 py-2 text-fg2">
            {t("auth.set.ldapNoPerm")}
          </p>
        )}
      </SettingsSection>
    </>
  );
}
