"use client";

import { terms } from "@/lib/terms";
import { useState, useId } from "react";
import { Link } from "@/components/Link";
import { api, ApiError } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { patchHostRows } from "@/lib/hostsLive";
import { useNow } from "@/lib/useNow";
import type { Host, NewHost, Settings } from "@/lib/types";
import { absTime, relTime } from "@/lib/format";
import { Button, Field, TextInput } from "@/components/Controls";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { CodeField } from "@/components/CopyButton";
import { Dialog } from "@/components/Dialog";
import { FilterGroup } from "@/components/FilterGroup";
import { SET_TOKEN_COMMAND, WINDOWS_TOKEN_COMMAND, WINDOWS_UPDATE_COMMAND, installHere, switchCommand, windowsInstallHere } from "@/lib/agentCommands";
import { agentMode, type AgentMode } from "@/lib/patch";
import { writeFailure } from "@/lib/apiErrors";
import { toast } from "@/lib/toastStore";
import { Icon, NavIcon } from "@/components/Icons";
import { PageHeader, SectionHeader } from "@/components/PageHeader";
import { Popover } from "@/components/Popover";
import { ActionCell } from "@/components/ActionCell";
import { RelTime } from "@/components/RelTime";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { Mono } from "@/components/Version";
import { useAuth } from "@/components/AuthProvider";
import { can } from "@/lib/roles";
import { useT } from "@/i18n";

const NAME_RE = /^[A-Za-z0-9._-]{1,63}$/;
/// Der Server vergibt eine Anforderung erneut, wenn nach 10 Minuten kein Report kam.
const NO_ANSWER_MS = 10 * 60 * 1000;
const LIVE_TYPES = ["report_received", "report_requested", "checkin", "host_status", "patch_job"] as const;

type System = "linux" | "windows";
const SYSTEMS = [
  { id: "linux", label: "Linux" },
  { id: "windows", label: "Windows" },
] as const;

const MODES = [
  { mode: "read-only", label: "hosts.patch.mode.readOnly", hint: "hosts.patch.mode.readOnlyHint" },
  { mode: "write", label: "hosts.patch.mode.write", hint: "hosts.patch.mode.writeHint" },
] as const;

/** Which of the two agents the install command sets up. */
function ModeChoice({ value, onChange }: { value: AgentMode; onChange: (mode: AgentMode) => void }) {
  const t = useT();
  return (
    <fieldset className="m-0 mb-3 min-w-0 border-0 p-0">
      <legend className="mb-1 p-0 text-xs font-semibold text-fg2">{t("hosts.patch.mode.label")}</legend>
      <div className="flex flex-col gap-2">
        {MODES.map((m) => (
          <label key={m.mode} className={`flex min-h-11 cursor-pointer items-start gap-2 rounded-[3px] border px-3 py-2 text-sm ${value === m.mode ? "border-accent bg-accent-soft" : "border-control bg-surface hover:bg-sunk"}`}>
            <input type="radio" name="agent-mode" checked={value === m.mode} onChange={() => onChange(m.mode)} className="mt-0.5 size-4 shrink-0 accent-(--accent)" />
            <span className="min-w-0">
              <span className="font-semibold">{t(m.label)}</span>
              <span className="block text-xs text-fg2">{t(m.hint)}</span>
            </span>
          </label>
        ))}
      </div>
      <p className="m-0 mt-1 text-xs text-fg3">{t("hosts.patch.mode.switchHint")}</p>
    </fieldset>
  );
}

function TokenStep({ name, token, system, rotated, mode = "read-only", onDone }: { name: string; token: string; system: System; rotated?: boolean; mode?: AgentMode; onDone: () => void }) {
  const t = useT();
  const windows = system === "windows";
  const cmd = windows ? (rotated ? WINDOWS_TOKEN_COMMAND : windowsInstallHere()) : rotated ? SET_TOKEN_COMMAND : installHere();
  return (
    <>
      <p className="mb-3 border-l-4 border-warn bg-warn-soft px-3 py-2 text-warn">
        {t("hosts.agents.tokenA")} <strong>{name}</strong> {t("hosts.agents.tokenB")}
      </p>
      <p className="mb-1 text-xs font-semibold text-fg2">{t("hosts.agents.step1")}</p>
      <CodeField className="mb-4" text={token} label={t("hosts.agents.copyToken")} />
      <p className="mb-1 text-xs font-semibold text-fg2">{t("hosts.agents.step2")}</p>
      <CodeField className="mb-1" text={cmd} label={t("common.copyCommand")} />
      {windows ? (
        <p className="mb-4 text-xs text-fg2">
          {t(rotated ? "hosts.agents.winRotated" : "hosts.agents.winInstall")} <Mono>C:\Program Files\patchwatch\token</Mono>{t("hosts.agents.winToken")}
        </p>
      ) : rotated ? (
        <p className="mb-4 text-xs text-fg2">
          {t("hosts.agents.rot1")}<Mono>--stdin</Mono> {t("hosts.agents.rot2")} <Mono>--token-file {t("hosts.agents.path")}</Mono> {t("hosts.agents.rot3")}{" "}
          <Mono>/etc/patchwatch/token</Mono> {t("hosts.agents.rot4")}{" "}
          <Mono>sudo systemctl start patchwatch-agent</Mono>.
        </p>
      ) : (
        <p className="mb-4 text-xs text-fg2">
          {t("hosts.agents.inst1")}{" "}
          <Mono>--token-file {t("hosts.agents.path")}</Mono> {t("hosts.agents.inst2")} <Mono>/etc/patchwatch/token</Mono> {t("hosts.agents.inst3")}{" "}
          <Mono>{SET_TOKEN_COMMAND}</Mono>.
        </p>
      )}
      {mode === "write" && !rotated ? (
        <>
          <p className="mb-1 text-xs font-semibold text-fg2">{t("hosts.agents.writeStep")}</p>
          <CodeField className="mb-4" text={switchCommand("write", windows)} label={t("common.copyCommand")} />
        </>
      ) : null}
      <div className="flex justify-end">
        <Button variant="primary" onClick={onDone}>
          {t("hosts.agents.done")}
        </Button>
      </div>
    </>
  );
}

function AddDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: () => void }) {
  const t = useT();
  const [name, setName] = useState("");
  const [system, setSystem] = useState<System>("linux");
  const [mode, setMode] = useState<AgentMode>("read-only");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<NewHost | null>(null);

  function close() {
    setName("");
    setSystem("linux");
    setMode("read-only");
    setError(null);
    setCreated(null);
    onClose();
  }

  async function create(e: React.FormEvent) {
    e.preventDefault();
    const n = name.trim();
    if (!NAME_RE.test(n)) {
      setError(t("hosts.agents.nameInvalid"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      setCreated(await api.post<NewHost>("/hosts", { name: n }, { silent: true }));
      onCreated();
    } catch (err) {
      setError(err instanceof ApiError && err.status === 409 ? t("hosts.agents.exists") : t("hosts.agents.createFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} title={created ? t("hosts.agents.createdTitle", { name: created.name }) : t("hosts.agents.add")} onClose={close} dismissible={!created}>
      {created ? (
        <TokenStep name={created.name} token={created.token} system={system} mode={mode} onDone={close} />
      ) : (
        <form onSubmit={(e) => void create(e)}>
          <Field label={t("hosts.agents.hostName")}>
            <TextInput value={name} onChange={(e) => setName(e.target.value)} placeholder="web1" maxLength={63} autoComplete="off" autoFocus />
          </Field>
          <p className="mb-3 mt-1 text-xs text-fg3">{t("hosts.agents.nameHint")}</p>
          <div className="mb-3">
            <span className="mb-1 block text-xs font-semibold text-fg2" aria-hidden="true">{t("hosts.agents.system")}</span>
            <FilterGroup label={t("hosts.agents.system")} value={system} onChange={setSystem} options={SYSTEMS} />
          </div>
          <ModeChoice value={mode} onChange={setMode} />
          {error ? <div className="mb-3"><ErrorNote message={error} /></div> : null}
          <div className="flex justify-end gap-2">
            <Button onClick={close}>{t("common.cancel")}</Button>
            <Button type="submit" variant="primary" disabled={busy || !name.trim()}>
              {busy ? t("hosts.agents.creating") : t("hosts.agents.create")}
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  );
}

/** Zustand einer offenen Anforderung unter „Zuletzt gemeldet“: „wartet auf Agent …“, nach 10 Min. ein Hinweis statt endlosem Warten. */
function WaitState({ h, now }: { h: Host; now: number }) {
  const t = useT();
  if (!h.report_requested_at) return null;
  const waitedMs = now - new Date(h.report_requested_at).getTime();
  if (waitedMs > NO_ANSWER_MS) {
    return (
      <span className="flex items-center gap-1 text-xs text-warn" title={t("hosts.agents.timerQ")}>
        <Icon name="warn" />
        {t("hosts.agents.noAnswer")} <RelTime iso={h.report_requested_at} />
      </span>
    );
  }
  return (
    <span className="flex items-center gap-1 text-xs text-fg2" role="status">
      <Icon name="clock" />
      {t("hosts.agents.waiting")}
    </span>
  );
}

/** Eine ruhige Zeile über der Tabelle: wann melden sich die Agents? Server-Zeitplan, sonst der tägliche Timer des Agents. */
function ScheduleLine({ schedule, now }: { schedule: Settings["report_schedule"] | undefined; now: number }) {
  const t = useT();
  const link = (
    <Link href="/settings#sched-h" className="underline">
      {t("hosts.agents.settingsLink")}
    </Link>
  );
  if (!schedule) return null;
  if (schedule.mode === "off") {
    return (
      <p className="m-0 mb-2 text-sm text-fg2" data-testid="schedule-line">
        {t("hosts.agents.offA")} {link}{t("hosts.agents.offB")}
      </p>
    );
  }
  const plan = schedule.mode === "interval" ? t("hosts.agents.planEvery", { n: schedule.every_hours }) : t("hosts.agents.planDaily", { at: schedule.at, tz: schedule.tz });
  const next = schedule.next_run ? (new Date(schedule.next_run).getTime() <= now + 60_000 ? t("hosts.agents.nextSoon") : t("hosts.agents.nextAt", { rel: relTime(schedule.next_run, now) })) : "";
  return (
    <p className="m-0 mb-2 text-sm text-fg2" data-testid="schedule-line">
      {t("hosts.agents.serverPlan")} {plan}
      {schedule.next_run ? <time dateTime={schedule.next_run} title={absTime(schedule.next_run)}>{next}</time> : null}{t("hosts.agents.planB")} {link}.
    </p>
  );
}

/** Info-Symbol neben den Abruf-Knöpfen: die frühere Erklärung unter der Tabelle, jetzt bei Bedarf (Maus, Tastatur, Touch). */
function FetchInfo() {
  const t = useT();
  return (
    <Popover
      label={t("common.explainer", { label: terms.fetchAction })}
      width={320}
      align="end"
      sheet={false}
      trigger={(tg) => (
        <button
          type="button"
          ref={tg.ref}
          aria-haspopup={tg["aria-haspopup"]}
          aria-expanded={tg["aria-expanded"]}
          aria-controls={tg["aria-controls"]}
          aria-label={t("common.explainer", { label: terms.fetchAction })}
          title={t("hosts.agents.fetchTitle", { action: terms.fetchAction })}
          onClick={tg.toggle}
          data-hit-overlay=""
          className="absolute right-0 top-1/2 inline-flex size-6 -translate-y-1/2 items-center justify-center rounded-full text-fg3 hover:text-fg max-md:size-11"
        >
          <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
            <circle cx="8" cy="8" r="6.2" />
            <path d="M8 7.2v4M8 4.8v.1" />
          </svg>
        </button>
      )}
    >
      <p className="m-0 text-xs text-fg2">
        {t("hosts.agents.fetchInfo", { action: terms.fetchAction })}
      </p>
    </Popover>
  );
}

export default function AgentsPage() {
  const t = useT();
  const { me } = useAuth();
  const canAdd = can(me.permissions, "hosts.write");
  const canRun = can(me.permissions, "hosts.run");
  const canToken = can(me.permissions, "agents.tokens");
  const hosts = useApi<Host[]>("/hosts", 60_000, LIVE_TYPES, patchHostRows);
  const now = useNow();
  const settings = useApi<Settings>("/settings", 60_000);
  const [adding, setAdding] = useState(false);
  const [shown, setShown] = useState<{ name: string; token: string; system: System } | null>(null);
  const [confirm, setConfirm] = useState<{ kind: "rotate" | "delete"; host: Host } | null>(null);
  const [limited, setLimited] = useState<Record<number, number>>({});
  const [busyAll, setBusyAll] = useState(false);
  const [more, setMore] = useState(false);
  const moreId = useId();

  async function request(h: Host) {
    try {
      await api.post(`/hosts/${h.id}/request-report`, undefined, { silent: true });
      setLimited((l) => ({ ...l, [h.id]: 0 }));
      toast.success(t("hosts.agents.requested", { name: h.name }));
      await hosts.reload();
    } catch (e) {
      if (e instanceof ApiError && e.status === 429) {
        setLimited((l) => ({ ...l, [h.id]: Date.now() + (e.retryAfter ?? 60) * 1000 }));
        toast.warning(t("hosts.agents.cooling", { name: h.name, s: e.retryAfter ?? 60 }));
      } else if (e instanceof ApiError) {
        toast.error(writeFailure(t("hosts.agents.requestFailed", { name: h.name }), e.status, e.message, e.retryAfter));
      }
    }
  }

  async function requestAll() {
    setBusyAll(true);
    try {
      const r = await api.post<{ requested: number; skipped: number }>("/hosts/request-report", undefined, { what: t("hosts.agents.requestAllFailed") });
      if (r.requested === 0) toast.info(t("hosts.agents.noneRequested"));
      else toast.success(t(r.requested === 1 ? "hosts.agents.requestedAllOne" : "hosts.agents.requestedAll", { n: r.requested, skipped: r.skipped > 0 ? t("hosts.agents.skipped", { n: r.skipped }) : "" }));
      await hosts.reload();
    } catch {
      /* Der API-Client hat den Fehler als Toast gemeldet. */
    } finally {
      setBusyAll(false);
    }
  }

  async function runConfirmed() {
    if (!confirm) return;
    const { kind, host } = confirm;
    setConfirm(null);
    try {
      if (kind === "rotate") {
        const r = await api.post<{ id: number; token: string }>(`/hosts/${host.id}/rotate-token`, undefined, { what: t("hosts.agents.rotateFailed", { name: host.name }) });
        setShown({ name: host.name, token: r.token, system: host.os_id === "windows" ? "windows" : "linux" });
      } else {
        await api.del(`/hosts/${host.id}`, { what: t("hosts.agents.deleteFailed", { name: host.name }) });
        toast.success(t("hosts.agents.deleted", { name: host.name }));
      }
      await hosts.reload();
    } catch {
      /* Der API-Client hat den Fehler als Toast gemeldet. */
    }
  }

  const list = hosts.data;
  return (
    <>
      <PageHeader title={t("hosts.agents.title")} count={list ? `${list.length} ${t(list.length === 1 ? "hosts.agents.agentOne" : "hosts.agents.title")}` : undefined} />
      <SectionHeader
        title={t("hosts.agents.listTitle")}
        actions={
          <>
        {canRun ? (
          <>
            {/* Das Info-Symbol liegt rechts im Knopf (Geschwister, kein Knopf im Knopf: ungültiges HTML). */}
            <span className="relative inline-flex">
              <Button onClick={() => void requestAll()} disabled={busyAll || !list || list.length === 0} className="pr-10 max-md:pr-14">
                <NavIcon name="refresh" />
                {terms.fetchAll}
              </Button>
              <FetchInfo />
            </span>
          </>
        ) : null}
        {canAdd ? (
          <Button variant="primary" onClick={() => setAdding(true)}>
            <NavIcon name="plus" />
            {t("hosts.agents.add")}
          </Button>
        ) : null}
                </>
        }
      />

      <section aria-labelledby="agent-update" className="mb-3">
        <h2 id="agent-update" className="sr-only">{t("hosts.agents.update")}</h2>
        <ScheduleLine schedule={settings.data?.report_schedule} now={now} />
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-fg2">
          <span>{t("hosts.agents.update")}:</span>
          <CodeField inline text="sudo patchwatch-agent-update" label={t("common.copyCommand")} />
        </div>
        {list?.some((h) => h.os_id === "windows") ? (
          <div className="mt-1 text-sm text-fg2">
            <p className="m-0 mb-1">{t("hosts.agents.winUpdate")}:</p>
            <CodeField text={WINDOWS_UPDATE_COMMAND} label={t("common.copyCommand")} />
          </div>
        ) : null}
        <p className="m-0 mt-1 flex flex-wrap items-center gap-x-2 text-sm text-fg3">
          <span>{t("hosts.agents.older")}</span>
          <button type="button" aria-expanded={more} aria-controls={moreId} onClick={() => setMore(!more)} className="inline-flex min-h-6 items-center px-1 text-accent underline max-md:min-h-11 max-md:min-w-11 max-md:px-0">
            {t(more ? "hosts.agents.less" : "hosts.agents.more")}
          </button>
        </p>
        <p id={moreId} hidden={!more} className="m-0 mt-1 max-w-prose text-xs text-fg3">
          {t("hosts.agents.moreA")} <code className="mono">--auto-update</code> {t("hosts.agents.moreB")} <code className="mono">sudo patchwatch-agent-update</code>{t("hosts.agents.moreC")}
        </p>
      </section>

      {hosts.error && !list ? (
        <div className="mb-3">
          <ErrorNote message={hosts.error} />
          <p className="mt-2"><Button onClick={() => void hosts.reload()}>{t("common.retry")}</Button></p>
        </div>
      ) : null}

      {!list ? (
        hosts.error ? null : <Loading what={t("hosts.agents.title")} />
      ) : list.length === 0 ? (
        <Empty title={t("hosts.agents.emptyTitle")}>
          {t("hosts.agents.emptyText")}
          {canAdd ? (
            <div className="mt-3">
              <Button variant="primary" onClick={() => setAdding(true)}>
                <NavIcon name="plus" />
                {t("hosts.agents.add")}
              </Button>
            </div>
          ) : null}
        </Empty>
      ) : (
        <div className="@container/tbl max-hd:overflow-x-auto">
          {/* Reihenfolge: Name, Hostname, Distribution, Zuletzt gemeldet, Zuletzt erreichbar, Agent-Version (grau, schmal), Aktionen.
              Überschüssige Breite verteilt sich auf alle Spalten; die Aktionsspalte steht zuletzt und endet am rechten Rand. */}
          <table className="tbl stack-lg dist1024 lg:[--col-pad:10px] lg:[--tbl-min:45rem] hd:[--tbl-min:58rem]">
            <caption>{t("hosts.agents.caption")}</caption>
            <thead>
              <tr>
                <th scope="col" className="w-[12%] min-w-24 hd:min-w-22"><span className="th-pad">{t("hosts.agents.colName")}</span></th>
                <th scope="col" className="w-[14%] min-w-24 hd:min-w-26"><span className="th-pad">{t("hosts.agents.colHostname")}</span></th>
                <th scope="col" className="w-[18%] min-w-24 hd:min-w-28"><span className="th-pad">{t("hosts.det.distro")}</span></th>
                <th scope="col" className="w-[11%] min-w-20 hd:min-w-22"><span className="th-pad" title={terms.dataTip}>{terms.dataLabel}</span></th>
                <th scope="col" className="w-[11%] min-w-20 hd:min-w-22"><span className="th-pad" title={terms.activeTip}>{terms.activeLabel}</span></th>
                <th scope="col" className="w-[8%] min-w-16 hd:min-w-16 text-fg3"><span className="th-pad">{t("hosts.agents.colVersion")}</span></th>
                <th scope="col" className="w-60 min-w-[9rem] hd:w-[27rem] hd:min-w-[27rem]"><span className="th-pad">{t("hosts.agents.colActions")}</span></th>
              </tr>
            </thead>
            <tbody>
              {list.map((h) => {
                const waiting = h.report_requested_at !== null;
                const coolingDown = (limited[h.id] ?? 0) > now;
                return (
                  <tr key={h.id}>
                    <td className="cell-primary">
                      <Link href={`/hosts/${h.id}`} className="whitespace-nowrap font-semibold">
                        {h.name}
                      </Link>
                    </td>
                    <td data-label={t("hosts.agents.colHostnameShort")}>{h.hostname ? <Mono>{h.hostname}</Mono> : <span className="text-fg3">{t("hosts.agents.noData")}</span>}</td>
                    <td data-label={t("hosts.det.distro")}>{h.pretty_name ?? <span className="text-fg3">–</span>}</td>
                    <td data-label={terms.dataLabel}>
                      <RelTime iso={h.last_report_at} />
                      <WaitState h={h} now={now} />
                    </td>
                    <td data-label={terms.activeLabel}><RelTime iso={h.last_checkin_at} /></td>
                    <td data-label={t("hosts.agents.colVersion")} className="text-fg3">
                      {h.agent_version ? (
                        <>
                          <Mono>{h.agent_version}</Mono>
                          <span className="block whitespace-nowrap text-xs">{t(agentMode(h) === "write" ? "hosts.patch.mode.write" : "hosts.patch.mode.readOnly")}</span>
                        </>
                      ) : (
                        "–"
                      )}
                    </td>
                    <td className="cell-actions">
                      <ActionCell
                        name={h.name}
                        actions={[
                          ...(canRun ? [{ key: "run", label: terms.fetchAction, aria: `${h.name}: ${terms.fetchAction}`, icon: "refresh" as const, run: () => void request(h), disabled: waiting || coolingDown }] : []),
                          ...(canToken ? [{ key: "rotate", label: t("hosts.agents.rotate"), aria: t("hosts.agents.rotateAria", { name: h.name }), icon: "key" as const, run: () => setConfirm({ kind: "rotate", host: h }) }] : []),
                          ...(canAdd ? [{ key: "delete", label: t("hosts.agents.delete"), aria: t("hosts.agents.deleteAria", { name: h.name }), icon: "trash" as const, run: () => setConfirm({ kind: "delete", host: h }), danger: true }] : []),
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
      <AddDialog open={adding} onClose={() => setAdding(false)} onCreated={() => void hosts.reload()} />
      <Dialog open={shown !== null} title={t("hosts.agents.newToken", { name: shown?.name ?? "" })} onClose={() => setShown(null)} dismissible={false}>
        {shown ? <TokenStep name={shown.name} token={shown.token} system={shown.system} rotated onDone={() => setShown(null)} /> : null}
      </Dialog>
      <ConfirmDialog
        open={confirm !== null}
        danger
        title={confirm?.kind === "delete" ? t("hosts.agents.deleteTitle", { name: confirm.host.name }) : t("hosts.agents.rotateTitle", { name: confirm?.host.name ?? "" })}
        confirmLabel={confirm?.kind === "delete" ? t("hosts.agents.deleteConfirm", { name: confirm.host.name }) : t("hosts.agents.rotate")}
        onConfirm={() => void runConfirmed()}
        onCancel={() => setConfirm(null)}
      >
        {confirm?.kind === "delete"
          ? t("hosts.agents.deleteText")
          : t("hosts.agents.rotateText")}
      </ConfirmDialog>
    </>
  );
}
