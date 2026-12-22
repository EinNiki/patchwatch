"use client";

import { useState } from "react";
import { api, ApiError } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { toast } from "@/lib/toastStore";
import { Button, Field, Switch, TextInput } from "@/components/Controls";
import { ReauthDialog } from "@/components/Reauth";
import { ErrorNote, Loading } from "@/components/States";
import { RelTime } from "@/components/RelTime";
import { useT } from "@/i18n";
import { createPasskey, passkeyErrorText, webauthnSupported } from "@/lib/webauthn";

interface PasskeyList {
  available: boolean;
  password_login_disabled: boolean;
  passkeys: { id: number; name: string; created_at: string; last_used_at: string | null }[];
}

/** Konto: eigene Passkeys anlegen und löschen; Anmeldung per Passwort für das eigene Konto ausschalten (nur mit Passkey). */
export function PasskeysForm() {
  const t = useT();
  const q = useApi<PasskeyList>("/auth/passkeys");
  const [name, setName] = useState("");
  // What waits for the confirmation: a new passkey, or switching off the sign-in by password.
  const [asking, setAsking] = useState<"add" | "passwordOff" | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!q.data) return q.error ? <ErrorNote message={q.error} /> : <Loading what={t("auth.pk.loading")} />;
  const d = q.data;

  async function add(confirm: { confirm_password?: string }) {
    try {
      const start = await api.post<{ ceremony: string; options: { publicKey: Record<string, unknown> } }>("/auth/passkeys/register/start", confirm, { silent: true });
      const credential = await createPasskey(start.options);
      await api.post("/auth/passkeys/register/finish", { ceremony: start.ceremony, name: name.trim() || t("auth.pk.thisDevice"), credential }, { silent: true });
    } catch (err) {
      throw err instanceof ApiError ? err : new Error(passkeyErrorText(err));
    }
    setName("");
    toast.success(t("auth.pk.added"));
    await q.reload();
  }

  async function remove(id: number) {
    try {
      await api.del(`/auth/passkeys/${id}`, { silent: true });
      toast.success(t("auth.pk.deleted"));
      await q.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("auth.users.deleteFailed"));
    }
  }

  async function passwordOff(confirm: { confirm_password?: string }) {
    await api.put("/auth/password-login", { disabled: true, ...confirm }, { silent: true });
    await q.reload();
  }

  async function passwordOn() {
    setError(null);
    try {
      await api.put("/auth/password-login", { disabled: false }, { silent: true });
      await q.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("auth.pk.changeFailed"));
    }
  }

  return (
    <div className="flex max-w-xl flex-col gap-3">
      {!d.available ? (
        <p role="note" className="m-0 border-l-4 border-line bg-sunk px-3 py-2 text-sm text-fg2">
          {t("auth.pk.needUrl.a")} <code>PATCHWATCH_PUBLIC_URL</code> {t("auth.pk.needUrl.b")}
        </p>
      ) : !webauthnSupported() ? (
        <p role="note" className="m-0 border-l-4 border-line bg-sunk px-3 py-2 text-sm text-fg2">{t("auth.pk.unsupported")}</p>
      ) : null}
      {d.passkeys.length > 0 ? (
        <ul className="m-0 flex list-none flex-col divide-y divide-line rounded-xs border border-line p-0">
          {d.passkeys.map((p) => (
            <li key={p.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
              <span className="min-w-0 flex-1">
                <span className="block font-semibold [overflow-wrap:anywhere]">{p.name}</span>
                <span className="block text-xs text-fg3">
                  {t("auth.pk.created")} <RelTime iso={p.created_at} /> · {t("auth.pk.lastUsed")} {p.last_used_at ? <RelTime iso={p.last_used_at} /> : t("auth.pk.never")}
                </span>
              </span>
              <Button variant="danger" onClick={() => void remove(p.id)} aria-label={t("auth.pk.deleteAria", { name: p.name })}>
                {t("auth.users.delete")}
              </Button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="m-0 text-sm text-fg2">{t("auth.pk.none")}</p>
      )}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setAsking("add");
        }}
        className="flex flex-wrap items-end gap-3"
      >
        <Field label={t("auth.pk.deviceName")}>
          <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={60} placeholder={t("auth.pk.thisDevice")} />
        </Field>
        <Button type="submit" variant="primary" disabled={!d.available || !webauthnSupported()}>
          {t("auth.pk.add")}
        </Button>
      </form>
      <Switch
        label={t("auth.pk.pwOff")}
        hint={d.passkeys.length === 0 ? t("auth.pk.pwOffHint.none") : t("auth.pk.pwOffHint.some")}
        checked={d.password_login_disabled}
        disabled={d.passkeys.length === 0}
        onChange={(e) => (e.target.checked ? setAsking("passwordOff") : void passwordOn())}
      />
      {error ? <ErrorNote message={error} /> : null}
      <ReauthDialog open={asking === "add"} title={t("auth.pk.add")} confirmLabel={t("auth.continue")} run={add} onClose={() => setAsking(null)}>
        {t("auth.reauth.why")}
      </ReauthDialog>
      <ReauthDialog open={asking === "passwordOff"} title={t("auth.pk.pwOffTitle")} confirmLabel={t("auth.tf.turnOff")} danger run={passwordOff} onClose={() => setAsking(null)}>
        {t("auth.pk.pwOffHint.some")}
      </ReauthDialog>
    </div>
  );
}
