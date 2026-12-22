"use client";

import { useState } from "react";
import QRCode from "qrcode";
import { api, ApiError } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { toast } from "@/lib/toastStore";
import { Button, Field, TextInput } from "@/components/Controls";
import { ReauthDialog } from "@/components/Reauth";
import { ErrorNote, Loading } from "@/components/States";
import { useT } from "@/i18n";

interface Status {
  enabled: boolean;
  recovery_codes_left: number;
  secret_encrypted: boolean;
}

/** Konto: Zwei-Faktor-Anmeldung (TOTP) einrichten, Wiederherstellungscodes einmalig anzeigen, ausschalten. */
export function TwoFactorForm() {
  const t = useT();
  const q = useApi<Status>("/auth/2fa");
  const [asking, setAsking] = useState(false);
  const [setup, setSetup] = useState<{ secret: string; qr: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [off, setOff] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!q.data) return q.error ? <ErrorNote message={q.error} /> : <Loading what={t("auth.tf.loading")} />;
  const d = q.data;

  async function start(confirm: { confirm_password?: string }) {
    const r = await api.post<{ secret: string; otpauth_uri: string }>("/auth/2fa/setup", confirm, { silent: true });
    setSetup({ secret: r.secret, qr: await QRCode.toDataURL(r.otpauth_uri, { margin: 1, width: 192 }) });
    setCode("");
  }

  async function enable(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<{ recovery_codes: string[] }>("/auth/2fa/enable", { code: code.trim() }, { silent: true });
      setCodes(r.recovery_codes);
      setSetup(null);
      setCode("");
      await q.reload();
    } catch (err) {
      setError(err instanceof ApiError && err.status === 400 ? t("auth.tf.badCode") : err instanceof ApiError ? err.message : t("auth.tf.enableFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function disable(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post("/auth/2fa/disable", { code: code.trim(), password }, { silent: true });
      toast.success(t("auth.tf.disabled"));
      setOff(false);
      setCode("");
      setPassword("");
      await q.reload();
    } catch (err) {
      setError(err instanceof ApiError && err.status === 403 ? t("auth.tf.wrong") : err instanceof ApiError ? err.message : t("auth.tf.disableFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex max-w-xl flex-col gap-3">
      {codes ? (
        <div role="note" className="flex flex-col gap-2 rounded-xs border border-line bg-sunk p-3">
          <p className="m-0 font-semibold">{t("auth.tf.codesTitle")}</p>
          <p className="m-0 text-sm text-fg2">{t("auth.tf.codesText")}</p>
          <ul data-selectable className="m-0 grid list-none grid-cols-1 gap-x-6 gap-y-1 p-0 font-mono text-sm min-[420px]:grid-cols-2">
            {codes.map((c) => (
              <li key={c}>{c}</li>
            ))}
          </ul>
          <div className="flex gap-2">
            <Button onClick={() => void navigator.clipboard?.writeText(codes.join("\n")).then(() => toast.success(t("auth.tf.copied")))}>{t("auth.tf.copy")}</Button>
            <Button variant="primary" onClick={() => setCodes(null)}>{t("auth.tf.codesDone")}</Button>
          </div>
        </div>
      ) : null}
      {d.enabled ? (
        <>
          <p className="m-0 text-sm text-fg2">
            {t("auth.tf.active.a")} <strong>{d.recovery_codes_left}</strong>{t("auth.tf.active.b")}
          </p>
          {off ? (
            <form onSubmit={(e) => void disable(e)} className="flex flex-wrap items-end gap-3">
              <Field label={t("auth.tf.password")}>
                <TextInput type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
              </Field>
              <Field label={t("auth.tf.codeOrRecovery")}>
                <TextInput autoComplete="one-time-code" required value={code} onChange={(e) => setCode(e.target.value)} maxLength={16} />
              </Field>
              <Button type="submit" variant="danger" busy={busy}>{t("auth.tf.turnOff")}</Button>
              <Button onClick={() => { setOff(false); setError(null); }}>{t("auth.cancel")}</Button>
            </form>
          ) : (
            <Button variant="danger" className="self-start" onClick={() => setOff(true)}>{t("auth.tf.turnOffBtn")}</Button>
          )}
        </>
      ) : setup ? (
        <form onSubmit={(e) => void enable(e)} className="flex flex-col gap-3">
          <p className="m-0 text-sm text-fg2">{t("auth.tf.scan")}</p>
          <div className="flex flex-wrap items-center gap-4">
            {/* eslint-disable-next-line @next/next/no-img-element -- Data-URL, kein Bild zum Optimieren */}
            <img src={setup.qr} width={192} height={192} alt={t("auth.tf.qrAlt")} className="rounded-xs border border-line bg-white" />
            <p className="m-0 text-sm [overflow-wrap:anywhere]">
              <span className="block text-fg3">{t("auth.tf.key")}</span>
              <code data-selectable className="font-mono">{setup.secret}</code>
            </p>
          </div>
          <div className="flex flex-wrap items-end gap-3">
            <Field label={t("auth.tf.sixDigit")}>
              <TextInput inputMode="numeric" autoComplete="one-time-code" required maxLength={6} pattern="[0-9]{6}" value={code} onChange={(e) => setCode(e.target.value)} className="w-32 font-mono" />
            </Field>
            <Button type="submit" variant="primary" busy={busy}>{t("auth.tf.enable")}</Button>
            <Button onClick={() => { setSetup(null); setError(null); }}>{t("auth.cancel")}</Button>
          </div>
        </form>
      ) : (
        <>
          <p className="m-0 text-sm text-fg2">{t("auth.tf.intro")}</p>
          {!d.secret_encrypted ? (
            <p role="note" className="m-0 border-l-4 border-line bg-sunk px-3 py-2 text-sm text-fg2">
              {t("auth.tf.noKey.a")} <code>PATCHWATCH_SECRET_KEY</code> {t("auth.tf.noKey.b")}
            </p>
          ) : null}
          <Button variant="primary" className="self-start" onClick={() => setAsking(true)}>{t("auth.tf.setup")}</Button>
        </>
      )}
      {error ? <ErrorNote message={error} /> : null}
      <ReauthDialog open={asking} title={t("auth.tf.setup")} confirmLabel={t("auth.continue")} run={start} onClose={() => setAsking(false)}>
        {t("auth.reauth.why")}
      </ReauthDialog>
    </div>
  );
}
