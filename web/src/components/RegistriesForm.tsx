"use client";

import { useState } from "react";
import { api, ApiError } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { toast } from "@/lib/toastStore";
import { Button, Field, TextInput } from "@/components/Controls";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { ErrorNote, Loading } from "@/components/States";
import { RelTime } from "@/components/RelTime";
import { useT } from "@/i18n";

interface Registry {
  id: number;
  host: string;
  username: string;
  created_by: string;
  created_at: string;
}

/** Zugangsdaten für private Registries (nur Administratoren). Das Passwort wird nie zurückgeliefert, nur gesendet. */
export function RegistriesForm() {
  const t = useT();
  const q = useApi<Registry[]>("/settings/registries");
  const [host, setHost] = useState("");
  const [user, setUser] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [del, setDel] = useState<Registry | null>(null);

  if (!q.data) return q.error ? <ErrorNote message={q.error} /> : <Loading what={t("reg.loading")} />;

  async function add(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post("/settings/registries", { host, username: user, password }, { silent: true });
      setHost("");
      setUser("");
      setPassword("");
      toast.success(t("reg.added"));
      await q.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("common.failed"));
    } finally {
      setBusy(false);
    }
  }

  async function remove(r: Registry) {
    setDel(null);
    try {
      await api.del(`/settings/registries/${r.id}`, { silent: true });
      toast.success(t("reg.deleted"));
      await q.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("common.failed"));
    }
  }

  return (
    <div className="flex max-w-xl flex-col gap-4">
      <p role="note" className="m-0 border-l-4 border-line bg-sunk px-3 py-2 text-sm text-fg2">
        {t("reg.warn")}
      </p>
      {q.data.length === 0 ? (
        <p className="m-0 text-sm text-fg2">{t("reg.empty")}</p>
      ) : (
        <ul className="m-0 flex list-none flex-col divide-y divide-line rounded-xs border border-line p-0">
          {q.data.map((r) => (
            <li key={r.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
              <span className="min-w-0 flex-1">
                <span className="block font-semibold [overflow-wrap:anywhere]">{r.host}</span>
                <span className="block text-xs text-fg3 [overflow-wrap:anywhere]">
                  {r.username} · {t("reg.by", { user: r.created_by })} · <RelTime iso={r.created_at} />
                </span>
              </span>
              <Button variant="danger" aria-label={`${t("reg.delete")} ${r.host}`} onClick={() => setDel(r)}>
                {t("reg.delete")}
              </Button>
            </li>
          ))}
        </ul>
      )}
      <form onSubmit={(e) => void add(e)} className="flex flex-col gap-3" autoComplete="off">
        <Field label={t("reg.host")}>
          <TextInput value={host} onChange={(e) => setHost(e.target.value)} required maxLength={128} spellCheck={false} autoCapitalize="none" />
        </Field>
        <p className="m-0 -mt-2 text-xs text-fg3">{t("reg.hostHint")}</p>
        <Field label={t("reg.user")}>
          <TextInput value={user} onChange={(e) => setUser(e.target.value)} required maxLength={128} autoComplete="off" />
        </Field>
        <Field label={t("reg.password")}>
          <TextInput type="password" value={password} onChange={(e) => setPassword(e.target.value)} required maxLength={1024} autoComplete="new-password" />
        </Field>
        <div>
          <Button type="submit" variant="primary" disabled={busy}>
            {t("reg.add")}
          </Button>
        </div>
      </form>
      {error ? <ErrorNote message={error} /> : null}
      <ConfirmDialog
        open={del !== null}
        title={t("reg.deleteTitle", { host: del?.host ?? "" })}
        confirmLabel={t("reg.delete")}
        danger
        onConfirm={() => del && void remove(del)}
        onCancel={() => setDel(null)}
      >
        {t("reg.deleteText")}
      </ConfirmDialog>
    </div>
  );
}
