"use client";

import { useState } from "react";
import { useAuth } from "@/components/AuthProvider";
import { Button, Field, TextInput } from "@/components/Controls";
import { Dialog } from "@/components/Dialog";
import { ErrorNote } from "@/components/States";
import { useT } from "@/i18n";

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
  run: (confirm: { confirm_password?: string }) => Promise<void>;
  onClose: () => void;
}

/** Dialog for an action that needs this confirmation. */
export function ReauthDialog({ open, ...props }: Props & { open: boolean }) {
  return (
    <Dialog open={open} title={props.title} onClose={props.onClose} sizeKey="reauth">
      {open ? <ReauthForm {...props} /> : null}
    </Dialog>
  );
}

function ReauthForm({ children, fields, confirmLabel, danger, run, onClose }: Props) {
  const t = useT();
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await run({ confirm_password: password || undefined });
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
      <ReauthField value={password} onChange={setPassword} autoFocus={!fields} />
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
