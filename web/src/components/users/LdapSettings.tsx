"use client";

import { useState } from "react";
import { api, ApiError } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { toast } from "@/lib/toastStore";
import { Button, Field, Select, Switch, TextInput } from "@/components/Controls";
import { ErrorNote, Loading } from "@/components/States";
import type { LdapSettings as Settings } from "@/lib/types";
import { useT } from "@/i18n";
import { translateServer } from "@/i18n/serverMessages";

/** LDAP-Anmeldung mit festem Muster für den Bind-DN. Verbindung immer verschlüsselt (LDAPS oder StartTLS). */
export function LdapSettings() {
  const t = useT();
  const q = useApi<Settings>("/settings/ldap");
  if (!q.data) return q.error ? <ErrorNote message={q.error} /> : <Loading what={t("auth.ldap.loading")} />;
  return <Form key={JSON.stringify(q.data)} s={q.data} reload={() => void q.reload()} />;
}

function Form({ s, reload }: { s: Settings; reload: () => void }) {
  const t = useT();
  const [f, setF] = useState(s);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [test, setTest] = useState<{ ok: boolean; message: string } | null>(null);
  const dirty = JSON.stringify(f) !== JSON.stringify(s);
  const set = <K extends keyof Settings>(k: K, v: Settings[K]) => setF((o) => ({ ...o, [k]: v }));

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setTest(null);
    try {
      await api.put("/settings/ldap", f, { silent: true });
      toast.success(t("auth.ldap.saved"));
      reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("auth.saveFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function runTest() {
    setTest(null);
    try {
      const r = await api.post<{ ok: boolean; url?: string; message?: string }>("/settings/ldap/test", {}, { silent: true });
      setTest({ ok: r.ok, message: r.ok ? t("auth.ldap.testOk", { url: r.url ?? "" }) : (r.message ? translateServer(r.message) : t("auth.ldap.testFailed")) });
    } catch (err) {
      setTest({ ok: false, message: err instanceof ApiError ? err.message : t("auth.testFailed") });
    }
  }

  return (
    <form onSubmit={(e) => void save(e)} className="flex max-w-xl flex-col gap-3">
      <Switch label={t("auth.ldap.enabled")} hint={t("auth.ldap.enabledHint")} checked={f.enabled} onChange={(e) => set("enabled", e.target.checked)} />
      <Field label={t("auth.ldap.connection")}>
        <Select value={f.security} onChange={(e) => set("security", e.target.value as Settings["security"])}>
          <option value="ldaps">{t("auth.ldap.ldaps")}</option>
          <option value="starttls">{t("auth.ldap.starttls")}</option>
        </Select>
      </Field>
      <Field label={t("auth.ldap.server")}>
        <TextInput value={f.server} onChange={(e) => set("server", e.target.value)} placeholder="ldap.firma.de" maxLength={253} autoComplete="off" />
      </Field>
      <Field label={t("auth.ldap.bind")}>
        <TextInput value={f.bind_pattern} onChange={(e) => set("bind_pattern", e.target.value)} placeholder="uid={username},ou=people,dc=firma,dc=de" maxLength={300} autoComplete="off" spellCheck={false} />
      </Field>
      <Field label={t("auth.ldap.name")}>
        <TextInput value={f.name} onChange={(e) => set("name", e.target.value)} maxLength={40} placeholder={t("auth.ldap.namePh")} />
      </Field>
      <Field label={t("auth.ldap.newAccounts")}>
        <Select value={f.new_account} onChange={(e) => set("new_account", e.target.value as Settings["new_account"])}>
          <option value="pending">{t("auth.ldap.new.pending")}</option>
          <option value="viewer">{t("auth.ldap.new.viewer")}</option>
          <option value="reject">{t("auth.ldap.new.reject")}</option>
        </Select>
      </Field>
      <p className="m-0 text-xs text-fg3">{t("auth.ldap.note")}</p>
      {error ? <ErrorNote message={error} /> : null}
      {test ? (
        <p role="status" className={`m-0 border-l-4 px-3 py-2 text-sm ${test.ok ? "border-ok bg-ok-soft text-ok" : "border-crit bg-crit-soft text-crit"}`}>
          {test.message}
        </p>
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" busy={busy} disabled={!dirty}>
          {t("auth.save")}
        </Button>
        <Button onClick={() => void runTest()} disabled={dirty || !s.server} title={dirty ? t("auth.saveFirst") : undefined}>
          {t("auth.testConnection")}
        </Button>
      </div>
    </form>
  );
}
