"use client";

import { useState } from "react";
import { FilterGroup } from "@/components/FilterGroup";
import { useAuth } from "@/components/AuthProvider";
import { Button, Field, TextInput } from "@/components/Controls";
import { Dialog } from "@/components/Dialog";
import { ErrorNote, Loading } from "@/components/States";
import { useT } from "@/i18n";
import { api } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { getPasskey, passkeyErrorText, webauthnSupported } from "@/lib/webauthn";

/** What proves to the server that it is really you; goes into the body of the request as it is. */
export interface Proof {
  confirm_password?: string;
  confirm_code?: string;
  confirm_passkey?: { ceremony: string; credential: unknown };
}
type Way = "passkey" | "code" | "password";

/** Confirmation that it is really you, by the same rule as `reauth` on the server: your password, or a recent sign-in for OIDC and LDAP. */
export function ReauthField({ value, onChange, autoFocus }: { value: string; onChange: (password: string) => void; autoFocus?: boolean }) {
  const t = useT();
  const { me } = useAuth();
  if (me.auth_kind !== "local") return <p className="m-0 text-xs text-fg2">{t("auth.ud.freshLogin")}</p>;
  return (
    <Field label={t("auth.ud.yourPassword")}>
      <TextInput type="password" value={value} onChange={(e) => onChange(e.target.value)} autoComplete="current-password" required autoFocus={autoFocus} />
    </Field>
  );
}

interface Props {
  title: string;
  /** What will happen. */
  children: React.ReactNode;
  /** Inputs that belong to the action, above the password. */
  fields?: React.ReactNode;
  confirmLabel: string;
  danger?: boolean;
  /** The action; what it throws is shown in the dialog, which stays open for another try. */
  run: (confirm: Proof) => Promise<void>;
  /** The server also takes a passkey or the two-factor code for this action (`reauth_any`). */
  anyWay?: boolean;
  /** Checks the inputs before anything is asked of the device; throws what is wrong with them. */
  check?: () => void;
  onClose: () => void;
}

/** Dialog for an action that needs this confirmation. */
export function ReauthDialog({ open, ...props }: Props & { open: boolean }) {
  return (
    <Dialog open={open} title={props.title} onClose={props.onClose} sizeKey="reauth">
      {!open ? null : props.anyWay ? <AnyWayForm {...props} /> : <ReauthForm {...props} ways={PASSWORD_ONLY} />}
    </Dialog>
  );
}

const PASSWORD_ONLY: readonly Way[] = ["password"];

/** Finds out first which ways this account and this browser have. If that fails, the password is left. */
function AnyWayForm(props: Props) {
  const t = useT();
  const { me } = useAuth();
  const passkeys = useApi<{ available: boolean; passkeys: unknown[] }>("/auth/passkeys");
  if (!passkeys.data && !passkeys.error) return <Loading what={props.title} />;
  const hasPasskey = webauthnSupported() && !!passkeys.data?.available && passkeys.data.passkeys.length > 0;
  const ways: Way[] = [...(hasPasskey ? (["passkey"] as const) : []), ...(me.totp_enabled ? (["code"] as const) : []), "password"];
  return (
    <>
      <ReauthForm {...props} ways={ways} />
      {ways.length === 1 ? <p className="m-0 mt-3 text-xs text-fg3">{t("auth.confirm.more")}</p> : null}
    </>
  );
}

function ReauthForm({ children, fields, confirmLabel, danger, run, check, onClose, ways }: Props & { ways: readonly Way[] }) {
  const t = useT();
  const { me } = useAuth();
  const [way, setWay] = useState<Way>(ways[0]!);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function proof(): Promise<Proof> {
    if (way === "code") return { confirm_code: code };
    if (way === "password") return { confirm_password: password || undefined };
    const start = await api.post<{ ceremony: string; options: { publicKey: Record<string, unknown> } }>("/auth/passkey/confirm/start", undefined, { silent: true });
    try {
      return { confirm_passkey: { ceremony: start.ceremony, credential: await getPasskey(start.options) } };
    } catch (err) {
      throw new Error(passkeyErrorText(err));
    }
  }

  const wayLabel: Record<Way, string> = {
    passkey: t("auth.confirm.passkey"),
    code: t("auth.confirm.code"),
    password: me.auth_kind === "local" ? t("auth.confirm.password") : t("auth.confirm.fresh"),
  };

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      check?.();
      await run(await proof());
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("auth.saveFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-3">
      <p className="m-0 text-fg2">{children}</p>
      {fields}
      {ways.length > 1 ? (
        <div>
          <span className="mb-1 block text-xs font-semibold text-fg2" aria-hidden="true">{t("auth.confirm.with")}</span>
          <FilterGroup label={t("auth.confirm.with")} value={way} onChange={setWay} options={ways.map((id) => ({ id, label: wayLabel[id] }))} />
        </div>
      ) : null}
      {way === "passkey" ? (
        <p className="m-0 text-xs text-fg2">{t("auth.confirm.passkeyHint")}</p>
      ) : way === "code" ? (
        <Field label={t("auth.confirm.codeLabel")}>
          <TextInput value={code} onChange={(e) => setCode(e.target.value)} className="mono" inputMode="numeric" autoComplete="one-time-code" maxLength={7} required autoFocus={!fields} />
        </Field>
      ) : (
        <ReauthField value={password} onChange={setPassword} autoFocus={!fields} />
      )}
      {error ? <ErrorNote message={error} /> : null}
      <div className="flex justify-end gap-2">
        <Button onClick={onClose}>{t("auth.cancel")}</Button>
        <Button type="submit" variant={danger ? "danger" : "primary"} busy={busy}>
          {confirmLabel}
        </Button>
      </div>
    </form>
  );
}
