"use client";

import { useState } from "react";
import { api, ApiError } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { toast } from "@/lib/toastStore";
import { Avatar } from "@/components/Avatar";
import { Button, Field, TextInput } from "@/components/Controls";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Dialog } from "@/components/Dialog";
import { NavIcon } from "@/components/Icons";
import { ReauthDialog, ReauthField } from "@/components/Reauth";
import { RelTime } from "@/components/RelTime";
import { ActionCell } from "@/components/ActionCell";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { StatusBadge } from "@/components/StatusBadge";
import { useAuth } from "@/components/AuthProvider";
import { kindLabel, statusLabel, rowGuard, type RolesResponse } from "@/lib/roles";
import { useT } from "@/i18n";
import type { StatusInfo } from "@/lib/status";
import type { UserRow } from "@/lib/types";
import { UserDialog, type DialogMode, type ResetKind } from "./UserDialog";
import { OneTimePassword } from "./OneTimePassword";

/** Statusanzeige je Kontostatus; die Beschriftung wird beim Rendern übersetzt. Unbekannt gilt wie gesperrt. */
const statusInfo = (status: string): StatusInfo => {
  if (status === "active") return { rank: 0, tone: "ok", icon: "ok", label: statusLabel("active") };
  if (status === "pending") return { rank: 0, tone: "warn", icon: "clock", label: statusLabel("pending") };
  return { rank: 0, tone: "crit", icon: "crit", label: statusLabel("locked") };
};

/** Löschen mit Namensbestätigung (und eigenem Passwort, wenn das Ziel Administrator ist). */
function DeleteDialog({ user, sensitive, onClose, onDone }: { user: UserRow | null; sensitive: readonly string[]; onClose: () => void; onDone: () => void }) {
  const t = useT();
  return (
    <Dialog open={user !== null} title={t("auth.users.deleteTitle", { name: user?.display_name ?? "" })} onClose={onClose}>
      {user ? <DeleteForm key={user.id} user={user} sensitive={sensitive} onClose={onClose} onDone={onDone} /> : null}
    </Dialog>
  );
}

function DeleteForm({ user, sensitive, onClose, onDone }: { user: UserRow; sensitive: readonly string[]; onClose: () => void; onDone: () => void }) {
  const t = useT();
  const [name, setName] = useState("");
  const [pw, setPw] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Wie der Server: Bestätigung, wenn das Konto sensible Rechte hat (Benutzerverwaltung, OIDC, Aktivitätsprotokoll).
  const needsPw = user.permissions.some((p) => sensitive.includes(p));
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (name.trim() !== user.display_name) return setError(t("auth.users.nameMismatch"));
        setBusy(true);
        api
          .delWithBody(`/users/${user.id}`, { confirm_name: name.trim(), confirm_password: (needsPw && pw) || undefined })
          .then(onDone)
          .catch((err: unknown) => setError(err instanceof ApiError ? err.message : t("auth.users.deleteFailed")))
          .finally(() => setBusy(false));
      }}
      className="flex flex-col gap-3"
    >
      <p className="m-0 text-fg2">
        {t("auth.users.deleteWarn")}
      </p>
      <Field label={t("auth.ud.confirmName", { name: user.display_name })}>
        <TextInput value={name} onChange={(e) => setName(e.target.value)} autoComplete="off" autoFocus />
      </Field>
      {needsPw ? <ReauthField value={pw} onChange={setPw} /> : null}
      {error ? <ErrorNote message={error} /> : null}
      <div className="flex justify-end gap-2">
        <Button onClick={onClose}>{t("auth.cancel")}</Button>
        <Button type="submit" variant="danger" busy={busy}>
          {t("auth.users.deleteUser")}
        </Button>
      </div>
    </form>
  );
}

export function UsersTab({ roles }: { roles: RolesResponse | undefined }) {
  const t = useT();
  const users = useApi<{ users: UserRow[]; pending: number }>("/users", 60_000);
  const [mode, setMode] = useState<DialogMode | null>(null);
  const [shown, setShown] = useState<{ name: string; password: string } | null>(null);
  const [del, setDel] = useState<UserRow | null>(null);
  const [lock, setLock] = useState<UserRow | null>(null);
  const [reset, setReset] = useState<{ user: UserRow; what: ResetKind } | null>(null);

  const { me } = useAuth();
  const list = users.data?.users;
  const sensitive = roles?.groups.flatMap((g) => g.permissions.filter((p) => p.sensitive).map((p) => p.name)) ?? [];
  const pending = users.data?.pending ?? 0;

  async function act(path: string, ok: string, what: string) {
    try {
      await api.post(path, undefined, { what });
      toast.success(ok);
      await users.reload();
    } catch {
      /* Der API-Client hat den Fehler als Toast gemeldet. */
    }
  }

  async function doReset(confirm: { confirm_password?: string }) {
    if (!reset) return;
    const { user, what } = reset;
    if (what === "password") {
      const r = await api.post<{ initial_password: string }>(`/users/${user.id}/reset-password`, confirm, { silent: true });
      setShown({ name: user.display_name, password: r.initial_password });
    } else {
      await api.post(`/users/${user.id}/reset-2fa`, confirm, { silent: true });
      toast.success(t("auth.users.mfaReset", { name: user.display_name }));
    }
    await users.reload();
  }

  return (
    <>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <p className="m-0 text-sm text-fg2">
          {list ? t(list.length === 1 ? "auth.users.count.one" : "auth.users.count.other", { n: list.length }) : ""}
          {pending > 0 ? t(pending === 1 ? "auth.users.pending.one" : "auth.users.pending.other", { n: pending }) : ""}
        </p>
        <div className="ml-auto">
          <Button variant="primary" onClick={() => setMode({ kind: "create" })} disabled={!roles}>
            <NavIcon name="plus" />
            {t("auth.ud.create")}
          </Button>
        </div>
      </div>

      {users.error && !list ? (
        <div className="mb-3">
          <ErrorNote message={users.error} />
          <p className="mt-2">
            <Button onClick={() => void users.reload()}>{t("auth.retry")}</Button>
          </p>
        </div>
      ) : null}

      {!list ? (
        users.error ? null : <Loading what={t("auth.users.loading")} />
      ) : list.length === 0 ? (
        <Empty title={t("auth.users.emptyTitle")}>{t("auth.users.emptyText")}</Empty>
      ) : (
        <div className="@container/tbl max-xl:overflow-x-auto">
          <table className="tbl stack-lg dist1024 lg:max-xl:[--col-pad:10px] lg:[--tbl-min:45rem] xl:[--tbl-min:61rem]">
            <caption>{t("auth.users.caption")}</caption>
            <thead>
              <tr>
                <th scope="col" className="w-[24%] min-w-32"><span className="th-pad">{t("auth.ud.name")}</span></th>
                <th scope="col" className="w-[10%] min-w-20"><span className="th-pad">{t("auth.ud.kind")}</span></th>
                <th scope="col" className="w-[16%] min-w-28"><span className="th-pad">{t("auth.users.col.role")}</span></th>
                <th scope="col" className="w-[18%] min-w-32"><span className="th-pad">{t("auth.users.col.status")}</span></th>
                <th scope="col" className="w-[14%] min-w-24"><span className="th-pad">{t("auth.users.col.lastLogin")}</span></th>
                <th scope="col" className="w-60 min-w-40 hd:max-xl:min-w-60 xl:w-112 xl:min-w-112"><span className="th-pad">{t("auth.users.col.actions")}</span></th>
              </tr>
            </thead>
            <tbody>
              {list.map((u) => {
                const guard = rowGuard(u, list, me.permissions);
                const reason = guard.remove ?? guard.lock ?? guard.edit;
                return (
                  <tr key={u.id}>
                    <td className="cell-primary">
                      <span className="flex min-w-0 items-center gap-2">
                        <Avatar name={u.display_name} version={u.is_self && u.has_avatar ? 1 : null} size={20} />
                        <span className="min-w-0 truncate font-semibold">{u.display_name}</span>
                        {u.is_self ? <span className="text-xs text-fg3">{t("auth.users.you")}</span> : null}
                      </span>
                      {u.email ? <span className="block truncate text-xs text-fg3">{u.email}</span> : null}
                      {reason ? <span className="block text-xs text-fg3" data-guard-reason>{reason}.</span> : null}
                    </td>
                    <td data-label={t("auth.ud.kind")}>{kindLabel(u.auth_kind)}</td>
                    <td data-label={t("auth.users.col.role")}>
                      {u.role_title ?? u.role}
                      {u.requested_role ? <span className="block text-xs text-warn">{t("auth.users.requested", { role: roles?.roles.find((r) => r.key === u.requested_role)?.title ?? u.requested_role })}</span> : null}
                    </td>
                    <td data-label={t("auth.users.col.status")}>
                      <StatusBadge info={statusInfo(u.status)} />
                    </td>
                    <td data-label={t("auth.users.col.lastLogin")}><RelTime iso={u.last_login_at} /></td>
                    <td className="cell-actions">
                      <ActionCell
                        name={u.display_name}
                        actions={[
                          u.status === "pending" && u.oidc_linked
                            ? { key: "approve", label: t("auth.ud.approve"), aria: t("auth.ud.approveTitle", { name: u.display_name }), icon: "unlock" as const, run: () => setMode({ kind: "approve", user: u }) }
                            : { key: "edit", label: t("auth.users.edit"), aria: t("auth.ud.editTitle", { name: u.display_name }), icon: "edit" as const, run: () => setMode({ kind: "edit", user: u }), disabled: !!guard.edit, why: guard.edit },
                          ...(u.status === "locked"
                            ? [{ key: "unlock", label: t("auth.users.unlock"), aria: t("auth.users.unlockAria", { name: u.display_name }), icon: "unlock" as const, run: () => void act(`/users/${u.id}/unlock`, t("auth.users.unlocked", { name: u.display_name }), t("auth.users.unlockFailed")) }]
                            : [{ key: "lock", label: t("auth.users.lock"), aria: t("auth.users.lockAria", { name: u.display_name }), icon: "lock" as const, run: () => setLock(u), disabled: !!guard.lock || u.status !== "active", why: guard.lock }]),
                          { key: "delete", label: t("auth.users.delete"), aria: t("auth.users.deleteAria", { name: u.display_name }), icon: "trash" as const, run: () => setDel(u), danger: true, disabled: !!guard.remove, why: guard.remove },
                        ]}
                      />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <UserDialog
        mode={mode}
        roles={roles}
        onClose={() => setMode(null)}
        onReset={(user, what) => {
          setMode(null);
          setReset({ user, what });
        }}
        onDone={(r) => {
          setMode(null);
          void users.reload();
          if (r.password) setShown({ name: r.name, password: r.password });
          else toast.success(t("auth.users.saved", { name: r.name }));
        }}
      />
      <OneTimePassword name={shown?.name ?? ""} password={shown?.password ?? null} onDone={() => setShown(null)} />
      <DeleteDialog
        user={del}
        sensitive={sensitive}
        onClose={() => setDel(null)}
        onDone={() => {
          toast.success(t("auth.users.deleted", { name: del?.display_name ?? t("auth.users.userFallback") }));
          setDel(null);
          void users.reload();
        }}
      />
      <ConfirmDialog
        open={lock !== null}
        danger
        title={t("auth.users.lockTitle", { name: lock?.display_name ?? "" })}
        confirmLabel={t("auth.users.lock")}
        onCancel={() => setLock(null)}
        onConfirm={() => {
          const u = lock;
          setLock(null);
          if (u) void act(`/users/${u.id}/lock`, t("auth.users.locked", { name: u.display_name }), t("auth.users.lockFailed"));
        }}
      >
        {t("auth.users.lockText")}
      </ConfirmDialog>
      <ReauthDialog
        open={reset !== null}
        title={t(reset?.what === "mfa" ? "auth.users.mfaResetTitle" : "auth.users.resetTitle", { name: reset?.user.display_name ?? "" })}
        confirmLabel={t(reset?.what === "mfa" ? "auth.ud.resetMfa" : "auth.users.resetConfirm")}
        danger={reset?.what === "mfa"}
        run={doReset}
        onClose={() => setReset(null)}
      >
        {t(reset?.what === "mfa" ? "auth.users.mfaResetText" : "auth.users.resetText")}
      </ReauthDialog>
    </>
  );
}
