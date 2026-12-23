"use client";

import { useState } from "react";
import { useAuth } from "@/components/AuthProvider";
import { Button, Field, TextInput } from "@/components/Controls";
import { CodeField } from "@/components/CopyButton";
import { Dialog } from "@/components/Dialog";
import { NavIcon } from "@/components/Icons";
import { SectionHeader } from "@/components/PageHeader";
import { ReauthDialog, type Proof } from "@/components/Reauth";
import { RelTime } from "@/components/RelTime";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { StatusBadge } from "@/components/StatusBadge";
import { Mono } from "@/components/Version";
import { useT } from "@/i18n";
import { installHere, modeCommand, windowsModeCommand } from "@/lib/agentCommands";
import { api } from "@/lib/api";
import { JOB_STATUS, PATCH_ACTIONS, actionLabel, hasOutput, isOpen, parsePackages, reasonHint, reasonText, type PatchAction, type PatchJob, type PatchState } from "@/lib/patch";
import { can } from "@/lib/roles";
import { toast } from "@/lib/toastStore";
import type { Host } from "@/lib/types";
import { useApi } from "@/lib/useApi";

const CONFIRM_TEXT = {
  upgrade_security: "hosts.patch.do.upgrade_security",
  upgrade_all: "hosts.patch.do.upgrade_all",
  install: "hosts.patch.do.install",
  remove: "hosts.patch.do.remove",
} as const;
type Confirmed = keyof typeof CONFIRM_TEXT;
const CONFIRM_WINDOWS = {
  upgrade_security: "hosts.patch.win.upgrade_security",
  upgrade_all: "hosts.patch.win.upgrade_all",
  install: "hosts.patch.win.install",
  remove: "hosts.patch.win.remove",
} as const satisfies Record<Confirmed, string>;

/** Tab "Patchmanagement" of the host page: order changes on a host with the write agent and see what became of them. */
export function HostPatch({ host }: { host: Host }) {
  const t = useT();
  const { me } = useAuth();
  const mayPatch = can(me.permissions, "hosts.patch");
  const windows = host.os_id === "windows";
  const path = `/hosts/${host.id}/patch-jobs`;
  const state = useApi<PatchState>(path, 30_000, ["patch_job"], undefined, { keepPrevious: true });
  const [asking, setAsking] = useState<Confirmed | null>(null);
  const [busy, setBusy] = useState(false);
  const data = state.data;

  if (!data) return state.error ? <ErrorNote message={state.error} /> : <Loading what={t("hosts.patch.title")} />;

  const allow = data.allow;
  const open = data.items.some(isOpen);
  const forbidden = PATCH_ACTIONS.filter((a) => allow && !allow.includes(a));

  async function order(action: PatchAction, body: { packages?: string[] } & Proof, opts: { silent?: boolean; what?: string }) {
    await api.post(path, { action, ...body }, opts);
    toast.success(t("hosts.patch.ordered", { action: actionLabel(action, windows) }));
    await state.reload();
  }

  async function refresh() {
    setBusy(true);
    try {
      await order("refresh", {}, { what: t("hosts.patch.refreshFailed") });
    } catch {
      /* The API client has shown the error as a toast. */
    } finally {
      setBusy(false);
    }
  }

  const count = { upgrade_security: host.updates_security, upgrade_all: host.updates_pending } as Partial<Record<PatchAction, number | null>>;
  const button = (action: PatchAction) => {
    if (!allow?.includes(action)) return null;
    const n = count[action];
    return (
      <Button
        key={action}
        variant={action === "upgrade_security" ? "primary" : action === "remove" ? "danger" : "default"}
        disabled={open}
        busy={action === "refresh" && busy}
        onClick={() => (action === "refresh" ? void refresh() : setAsking(action))}
      >
        {action === "refresh" ? <NavIcon name="refresh" /> : null}
        {actionLabel(action, windows)}
        {n ? ` (${n})` : ""}
      </Button>
    );
  };

  return (
    <section aria-labelledby="patch-h" className="min-w-0">
      <SectionHeader id="patch-h" title={t("hosts.patch.title")} />
      {allow ? (
        <>
          {mayPatch ? <div className="mb-3 flex flex-wrap gap-2">{PATCH_ACTIONS.map(button)}</div> : <p className="m-0 mb-3 text-sm text-fg2">{t("hosts.patch.noRight")}</p>}
          <div className="mb-4 max-w-prose text-xs text-fg2">
            <p className="m-0">
              {t("hosts.patch.seen")}: {data.seen_at ? <RelTime iso={data.seen_at} /> : t("hosts.patch.never")}
            </p>
            <p className="m-0 mt-1">
              {t("hosts.patch.file")} <Mono>{windows ? "C:\\Program Files\\patchwatch\\write.toml" : "/etc/patchwatch/write.toml"}</Mono>.{" "}
              {forbidden.length > 0 ? t("hosts.patch.notAllowed", { actions: forbidden.map((a) => actionLabel(a, windows)).join(", ") }) : null}
            </p>
            <details className="mt-1">
              <summary className="min-h-6 cursor-pointer max-md:min-h-11">{t("hosts.patch.back")}</summary>
              <p className="m-0 my-1">{t(windows ? "hosts.patch.ro.step1Windows" : "hosts.patch.ro.step1")}</p>
              <CodeField text={windows ? windowsModeCommand("read-only") : modeCommand("read-only")} label={t("common.copyCommand")} />
            </details>
          </div>
        </>
      ) : (
        <Migrate windows={windows} />
      )}
      {allow || data.items.length > 0 ? <Jobs windows={windows} items={data.items} mayPatch={mayPatch} reload={state.reload} /> : null}
      <OrderDialog
        action={asking}
        host={host.name}
        windows={windows}
        onClose={() => setAsking(null)}
        run={(packages, confirm) => order(asking!, { packages, ...confirm }, { silent: true })}
      />
    </section>
  );
}

/** Read-only host: installing has to be released on the host itself, once. */
function Migrate({ windows }: { windows: boolean }) {
  const t = useT();
  const [shown, setShown] = useState(false);
  return (
    <div className="mb-4 max-w-prose rounded-xs border border-line bg-surface p-3 text-sm">
      <h3 className="m-0 mb-1 text-sm font-semibold">{t("hosts.patch.ro.title")}</h3>
      <p className="m-0 mb-3 text-fg2">{t("hosts.patch.ro.text")}</p>
      {shown ? (
        <>
          <ol className="m-0 mb-2 list-decimal pl-5 text-fg2">
            <li>{t(windows ? "hosts.patch.ro.step1Windows" : "hosts.patch.ro.step1")}</li>
            <li>{t("hosts.patch.ro.step2")}</li>
            <li>{t("hosts.patch.ro.step3")}</li>
          </ol>
          <CodeField text={windows ? windowsModeCommand("write") : modeCommand("write")} label={t("common.copyCommand")} />
          {windows ? (
            <p className="m-0 mt-2 text-xs text-fg2">{t("hosts.patch.ro.releaseWindows")}</p>
          ) : (
            <>
              <p className="m-0 mt-3 mb-1 text-xs text-fg2">{t("hosts.patch.ro.older")}</p>
              <CodeField text={installHere("write")} label={t("common.copyCommand")} />
            </>
          )}
        </>
      ) : (
        <Button variant="primary" onClick={() => setShown(true)}>{t("hosts.patch.ro.show")}</Button>
      )}
    </div>
  );
}

function OrderDialog({ action, host, windows, run, onClose }: { action: Confirmed | null; host: string; windows: boolean; run: (packages: string[], confirm: Proof) => Promise<void>; onClose: () => void }) {
  const t = useT();
  const [text, setText] = useState("");
  const named = action === "install" || action === "remove";

  function close() {
    setText("");
    onClose();
  }

  const { packages, invalid } = named ? parsePackages(text, windows) : { packages: [], invalid: [] };

  function check() {
    if (invalid.length > 0) throw new Error(t(windows ? "hosts.patch.packagesInvalidWindows" : "hosts.patch.packagesInvalid", { names: invalid.join(", ") }));
    if (named && packages.length === 0) throw new Error(t("hosts.patch.packagesMissing"));
  }

  return (
    <ReauthDialog
      open={action !== null}
      title={action ? actionLabel(action, windows) : ""}
      confirmLabel={t("hosts.patch.start")}
      danger={action === "remove"}
      anyWay
      check={check}
      run={(confirm) => run(packages, confirm)}
      onClose={close}
      fields={
        named ? (
          <div>
            <Field label={t("hosts.patch.packages")}>
              <TextInput value={text} onChange={(e) => setText(e.target.value)} className="mono" placeholder={windows ? "7zip.7zip" : "htop jq"} autoComplete="off" autoCapitalize="none" spellCheck={false} autoFocus />
            </Field>
            <p className="m-0 mt-1 text-xs text-fg3">{t(windows ? "hosts.patch.packagesHintWindows" : "hosts.patch.packagesHint")}</p>
          </div>
        ) : undefined
      }
    >
      {action ? `${t((windows ? CONFIRM_WINDOWS : CONFIRM_TEXT)[action], { host })} ${t(windows ? "hosts.patch.do.restartWindows" : "hosts.patch.do.restart")}` : null}
    </ReauthDialog>
  );
}

function Jobs({ windows, items, mayPatch, reload }: { windows: boolean; items: PatchJob[]; mayPatch: boolean; reload: () => Promise<void> }) {
  const t = useT();
  const [shown, setShown] = useState<PatchJob | null>(null);

  async function cancel(job: PatchJob) {
    try {
      await api.del(`/patch-jobs/${job.id}`, { what: t("hosts.patch.cancelFailed") });
      toast.success(t("hosts.patch.canceled"));
    } catch {
      /* The API client has shown the error as a toast. */
    }
    await reload();
  }

  return (
    <>
      <h3 className="m-0 mb-2 text-base font-semibold">{t("hosts.patch.jobs")}</h3>
      {items.length === 0 ? (
        <Empty title={t("hosts.patch.jobsEmpty")}>{t("hosts.patch.jobsEmptyText")}</Empty>
      ) : (
        <div className="@container/tbl max-lg:overflow-x-auto">
          <table className="tbl stack">
            <caption>{t("hosts.patch.jobsCaption")}</caption>
            <thead>
              <tr>
                <th scope="col"><span className="th-pad">{t("hosts.patch.col.action")}</span></th>
                <th scope="col"><span className="th-pad">{t("hosts.patch.col.status")}</span></th>
                <th scope="col"><span className="th-pad">{t("hosts.patch.col.time")}</span></th>
                <th scope="col"><span className="th-pad">{t("hosts.patch.col.by")}</span></th>
                <th scope="col"><span className="th-pad">{t("hosts.patch.col.actions")}</span></th>
              </tr>
            </thead>
            <tbody>
              {items.map((j) => {
                const action = actionLabel(j.action, windows);
                const reason = reasonText(j.reason);
                const hint = reasonHint(j.reason, windows);
                return (
                  <tr key={j.id}>
                    <td className="cell-primary">
                      <span className="block font-semibold">{action}</span>
                      {j.packages.length > 0 ? <span className="mono block text-xs text-fg2 [overflow-wrap:anywhere]">{j.packages.join(" ")}</span> : null}
                    </td>
                    <td data-label={t("hosts.patch.col.status")} className="cell-status">
                      <StatusBadge info={JOB_STATUS[j.status]} />
                      {reason ? (
                        <span className="mt-0.5 block text-xs text-fg2 [overflow-wrap:anywhere]">
                          {reason}
                          {j.detail ? <>: <span className="mono">{j.detail}</span></> : null}
                        </span>
                      ) : null}
                      {hint ? <span className="mt-0.5 block max-w-prose text-xs text-fg">{hint}</span> : null}
                    </td>
                    <td data-label={t("hosts.patch.col.time")} className="whitespace-nowrap"><RelTime iso={j.finished_at ?? j.started_at ?? j.created_at} /></td>
                    <td data-label={t("hosts.patch.col.by")}>{j.requested_by}</td>
                    <td className="cell-actions stacked:flex-[1_0_100%] stacked:empty:hidden">
                      {j.status === "queued" ? (
                        mayPatch ? <Button size="row" aria-label={t("hosts.patch.cancelAria", { action })} onClick={() => void cancel(j)}>{t("hosts.patch.cancel")}</Button> : null
                      ) : hasOutput(j) ? (
                        <Button size="row" aria-haspopup="dialog" aria-label={t("hosts.patch.outputAria", { action })} onClick={() => setShown(j)}>{t("hosts.patch.output")}</Button>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <Dialog open={shown !== null} wide sizeKey="patch-output" title={shown ? t("hosts.patch.outputOf", { action: actionLabel(shown.action, windows) }) : ""} onClose={() => setShown(null)}>
        {shown ? <Output id={shown.id} /> : null}
      </Dialog>
    </>
  );
}

function Output({ id }: { id: number }) {
  const t = useT();
  const job = useApi<PatchJob>(`/patch-jobs/${id}`);
  if (!job.data) return job.error ? <ErrorNote message={job.error} /> : <Loading what={t("hosts.patch.outputLoading")} />;
  const { output, exit_code } = job.data;
  return (
    <>
      {exit_code !== null ? <p className="m-0 mb-2 text-xs text-fg2">{t("hosts.patch.exitCode", { n: exit_code })}</p> : null}
      {output ? (
        <pre data-selectable tabIndex={0} aria-label={t("hosts.patch.output")} className="mono m-0 max-h-[60dvh] overflow-auto rounded-xs border border-line bg-sunk px-3 py-2 text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">{output}</pre>
      ) : (
        <p className="m-0 text-sm text-fg2">{t("hosts.patch.outputNone")}</p>
      )}
    </>
  );
}
