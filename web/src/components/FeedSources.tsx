"use client";

import { Fragment, useEffect, useRef, useState } from "react";
import { api, ApiError } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { absTime } from "@/lib/format";
import type { Feed } from "@/lib/types";
import type { StatusInfo } from "@/lib/status";
import { Button, Field, Select, TextInput } from "@/components/Controls";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Dialog } from "@/components/Dialog";
import { Link } from "@/components/Link";
import { NavIcon } from "@/components/Icons";
import { SectionHeader } from "@/components/PageHeader";
import { RelTime } from "@/components/RelTime";
import { Empty, ErrorNote } from "@/components/States";
import { useAuth } from "@/components/AuthProvider";
import { can } from "@/lib/roles";
import { writeFailure } from "@/lib/apiErrors";
import { toast } from "@/lib/toastStore";
import { useFeedRuns } from "@/lib/useFeedRuns";
import { isActive, isFailure, latestBySource, runText, summary, type FeedRun } from "@/lib/feedRuns";
import { MiniStepper, RunStepper } from "@/components/RunStepper";
import { StatusBadge } from "@/components/StatusBadge";
import { VISIBLE_DETAIL_LINES, detailLines, errorChip, errorLine } from "@/lib/feedView";
import { Mono } from "@/components/Version";
import { tr, useT } from "@/i18n";
import type { Key } from "@/i18n/de";
import { translateServer } from "@/i18n/serverMessages";

export const FEED_STATE: Record<Feed["state"], StatusInfo> = {
  ok: { get label() { return tr("cves.state.ok"); }, tone: "ok", icon: "ok", rank: 0 },
  stale: { get label() { return tr("cves.state.stale"); }, tone: "warn", icon: "clock", rank: 1 },
  incomplete: { get label() { return tr("cves.state.incomplete"); }, tone: "warn", icon: "clock", rank: 1 },
  never: { get label() { return tr("cves.state.never"); }, tone: "unknown", icon: "unknown", rank: 2 },
  disabled: { get label() { return tr("cves.state.disabled"); }, tone: "unknown", icon: "unknown", rank: 3 },
};

/** Typen, die sich hinzufügen lassen (keine freien URLs: Endpunkte sind je Typ fest). */
const ADDABLE: { name: Feed["type"]; title: string; text: Key }[] = [
  { name: "debian", title: "Debian", text: "cves.src.add.debian" },
  { name: "ubuntu", title: "Ubuntu", text: "cves.src.add.ubuntu" },
  { name: "osv", title: "OSV", text: "cves.src.add.osv" },
  { name: "nvd", title: "NVD", text: "cves.src.add.nvd" },
  { name: "cisa_kev", title: "CISA KEV", text: "cves.src.add.cisa_kev" },
];

const BTN = "min-w-28 lg:max-xl:min-w-0";
// Kopfzeile: zwischen 768 und 1100 px nur Symbole (quadratisch, Tooltip und Name für Hilfstechnik), darüber Text bei
// fester Breite. Auf dem Handy stehen die Knöpfe je halbbreit unter dem Titel; dort ist Platz für den Text.
const HEAD_ICON = "md:max-[1100px]:w-8! md:max-[1100px]:min-w-0! md:max-[1100px]:px-0!";
const HEAD_TXT = "md:max-[1100px]:sr-only";

const TYPE_TITLE: Record<Feed["type"], string> = { debian: "Debian", ubuntu: "Ubuntu", osv: "OSV", nvd: "NVD", cisa_kev: "CISA KEV" };

/** Bekannte Webseiten: die Eingabe gehört zu diesem Typ (nur ein Vorschlag, der Server prüft erneut). */
function suggestType(url: string): Feed["type"] | null {
  let host = "";
  try {
    host = new URL(url.trim()).hostname.toLowerCase();
  } catch {
    return null;
  }
  if (host === "ubuntu.com" || host.endsWith(".ubuntu.com") || host === "people.canonical.com") return "ubuntu";
  if (host === "security-tracker.debian.org") return "debian";
  if (host === "nvd.nist.gov" || host === "services.nvd.nist.gov") return "nvd";
  if (host === "osv.dev" || host === "api.osv.dev") return "osv";
  if (host === "www.cisa.gov" || host === "cisa.gov") return "cisa_kev";
  return null;
}

/** Neutrale Details (Importstand, stündlicher Abruf): höchstens zwei Zeilen sichtbar, der Rest klappt auf. Leer = leere Zelle. */
function DetailsCell({ feed, open, onToggle }: { feed: Feed; open: boolean; onToggle: () => void }) {
  const t = useT();
  const lines = detailLines(feed);
  if (lines.length === 0) return null;
  const shown = open ? lines : lines.slice(0, VISIBLE_DETAIL_LINES);
  const id = `feed-details-${feed.source}`;
  return (
    <div className="flex flex-col gap-1 text-xs">
      <div id={id} className="flex flex-col gap-1">
        {shown.map((l) => (
          <div key={l.key} className={l.tone === "warn" ? "text-warn" : "text-fg2"}>
            {l.release ? <><Mono>{l.release}</Mono>: </> : null}
            {l.text}
          </div>
        ))}
      </div>
      {lines.length > VISIBLE_DETAIL_LINES ? (
        <button type="button" data-hit="none" onClick={onToggle} aria-expanded={open} aria-controls={id} aria-label={t(open ? "cves.src.hideAria" : "cves.src.showAria", { name: feed.label })} className="inline-flex min-h-6 items-center self-start text-accent underline-offset-2 hover:underline max-lg:min-h-11">
          {t(open ? "cves.src.hide" : "cves.src.show")}
        </button>
      ) : null}
    </div>
  );
}

function message(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

export function FeedSources() {
  const t = useT();
  const { me } = useAuth();
  const canRun = can(me.permissions, "sources.run");
  const canWrite = can(me.permissions, "sources.write");
  const feeds = useApi<Feed[]>("/feeds", 30_000);
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<Feed | null>(null);
  const [removing, setRemoving] = useState<Feed | null>(null);
  const deleting = useRef(false);

  const runs = useFeedRuns();
  const latest = latestBySource(runs.runs);
  // Läufe, die in dieser Ansicht aktiv gesehen wurden (nur für diese gibt es Zusammenfassung und Einklappen).
  const [seen, setSeen] = useState<ReadonlySet<number>>(new Set());
  // Eingeklappt (Erfolg nach 5 s oder per Hand) bzw. von Hand aufgeklappt.
  const [closed, setClosed] = useState<ReadonlySet<number>>(new Set());
  const [opened, setOpened] = useState<ReadonlySet<number>>(new Set());
  const [backoff, setBackoff] = useState<{ feed: Feed; failures: number; next: string | null } | null>(null);
  const [starting, setStarting] = useState<ReadonlySet<string>>(new Set());
  const [allBusy, setAllBusy] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState<ReadonlySet<string>>(new Set());
  const done = useRef(new Set<number>());
  const labels = useRef(new Map<string, string>());
  useEffect(() => {
    for (const f of feeds.data ?? []) labels.current.set(f.source, f.label);
  }, [feeds.data]);
  // Neue Fehler (Zeitpunkt des letzten Fehlers ändert sich) lösen einen Toast aus; der erste Stand wird nur gemerkt.
  const errSeen = useRef<Map<string, string | null> | null>(null);
  const runFailToast = useRef(new Map<string, number>());
  useEffect(() => {
    const data = feeds.data;
    if (!data) return;
    const prev = errSeen.current;
    errSeen.current = new Map(data.map((f) => [f.source, f.last_error ? f.last_error_at : null]));
    if (!prev) return;
    for (const f of data) {
      const line = errorLine(f);
      if (!line || !f.last_error_at || prev.get(f.source) === f.last_error_at) continue;
      // Ein Fehlschlag, den der Lauf-Toast gerade schon gemeldet hat, nicht doppelt melden.
      if (Date.now() - (runFailToast.current.get(f.source) ?? 0) < 120_000) continue;
      (errorChip(f)?.tone === "crit" ? toast.error : toast.warning)(`${f.label}: ${line}`);
    }
  }, [feeds.data]);
  const reloadFeeds = feeds.reload;
  useEffect(() => {
    const timers: ReturnType<typeof setTimeout>[] = [];
    const newlySeen: number[] = [];
    let finished = false;
    for (const r of runs.runs) {
      if (isActive(r)) {
        if (!seen.has(r.id)) newlySeen.push(r.id);
        continue;
      }
      if (!seen.has(r.id) || done.current.has(r.id)) continue;
      done.current.add(r.id);
      finished = true;
      const name = labels.current.get(r.source) ?? r.source;
      if (r.status === "ok" || r.status === "not_modified") {
        toast.success(summary(name, r));
        timers.push(setTimeout(() => setClosed((c) => new Set(c).add(r.id)), 5000));
      } else if (r.status === "incomplete") {
        toast.warning(t("cves.src.partial", { name }));
      } else if (isFailure(r)) {
        runFailToast.current.set(r.source, Date.now());
        toast.error(r.error ? t("cves.src.failedWith", { name, error: translateServer(r.error) }) : t("cves.src.failed", { name }));
      }
    }
    // Asynchron gesetzt (kein setState direkt im Effekt).
    if (newlySeen.length) timers.push(setTimeout(() => setSeen((s) => new Set([...s, ...newlySeen])), 0));
    if (finished) void reloadFeeds();
    // Nur der 0-ms-Timer wird aufgeräumt; die 5-s-Timer laufen weiter, auch wenn sich die Läufe ändern.
    return undefined;
  }, [runs.runs, seen, reloadFeeds, t]);

  /** Sichtbar: aktiv, Fehlschlag bis zum Schließen, Erfolg bis 5 s nach Ende; per Hand umschaltbar. */
  function expanded(r: FeedRun | undefined): boolean {
    if (!r) return false;
    if (opened.has(r.id)) return !closed.has(r.id);
    if (isActive(r)) return true;
    if (closed.has(r.id)) return false;
    return isFailure(r) || r.status === "incomplete" || seen.has(r.id);
  }
  function toggleRun(r: FeedRun) {
    if (expanded(r)) setClosed((c) => new Set(c).add(r.id));
    else {
      setClosed((c) => {
        const n = new Set(c);
        n.delete(r.id);
        return n;
      });
      setOpened((o) => new Set(o).add(r.id));
    }
  }

  async function runOne(f: Feed, confirm = false) {
    if (starting.has(f.source)) return;
    setStarting((s) => new Set(s).add(f.source));
    try {
      const r = await api.post<{ run: FeedRun }>(`/feeds/${f.source}/run`, confirm ? { confirm: true } : undefined, { silent: true });
      // Gleich als gesehen markieren: auch ein sehr schneller Lauf zeigt dann Zusammenfassung.
      if (r?.run) setSeen((s) => new Set(s).add(r.run.id));
      await runs.reload();
    } catch (e) {
      if (!(e instanceof ApiError)) return;
      const code = typeof e.data?.code === "string" ? e.data.code : "";
      if (e.status === 409 && code === "running") {
        // Es läuft schon einer: an ihn anhängen statt Fehler zu zeigen.
        const id = typeof e.data?.run_id === "number" ? e.data.run_id : null;
        if (id !== null) setSeen((s) => new Set(s).add(id));
        toast.info(t("cves.src.alreadyRunning", { name: f.label }));
        await runs.reload();
      } else if (e.status === 428 && code === "backoff") {
        setBackoff({ feed: f, failures: Number(e.data?.failures ?? 0), next: typeof e.data?.next_attempt_at === "string" ? e.data.next_attempt_at : null });
      } else if (e.status === 429) {
        toast.warning(e.retryAfter ? t("cves.src.rateLimitedRetry", { name: f.label, msg: e.message, s: e.retryAfter }) : `${f.label}: ${e.message}`);
      } else {
        toast.error(writeFailure(t("cves.src.startFailedNamed", { name: f.label }), e.status, e.message, e.retryAfter));
      }
    } finally {
      setStarting((s) => {
        const n = new Set(s);
        n.delete(f.source);
        return n;
      });
    }
  }

  async function refreshAll() {
    if (allBusy) return;
    setAllBusy(true);
    try {
      const r = await api.post<{ runs?: { run_id: number }[]; running?: { run_id: number }[]; skipped?: { source: string }[] }>("/feeds/refresh", undefined, { silent: true });
      const ids = [...(r?.runs ?? []), ...(r?.running ?? [])].map((x) => x.run_id);
      setSeen((s) => new Set([...s, ...ids]));
      const n = r?.runs?.length ?? 0;
      if (n > 0) toast.info(t(n === 1 ? "cves.src.queuedOne" : "cves.src.queued", { n }));
      if ((r?.running?.length ?? 0) > 0) toast.info(t("cves.src.partRunning"));
      const sk = r?.skipped?.length ?? 0;
      if (sk > 0) toast.warning(t(sk === 1 ? "cves.src.skippedOne" : "cves.src.skipped", { n: sk }));
      await runs.reload();
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        const ids = Array.isArray(e.data?.running) ? (e.data.running as { run_id?: number }[]).map((x) => x.run_id).filter((x): x is number => typeof x === "number") : [];
        setSeen((s) => new Set([...s, ...ids]));
        toast.info(t("cves.src.running"));
        await runs.reload();
      } else if (e instanceof ApiError) toast.error(writeFailure(t("cves.src.startFailed"), e.status, e.message, e.retryAfter));
    } finally {
      setAllBusy(false);
    }
  }

  /** Schaltet eine Quelle ein oder aus (ohne Rückfrage); der Toast bietet „Rückgängig“ an. */
  async function setEnabled(f: Feed, enabled: boolean, undo = true) {
    try {
      await api.put(`/feeds/${f.source}`, { enabled }, { what: t("cves.src.changeFailed", { name: f.label }) });
      toast.success(t(enabled ? "cves.src.enabled" : "cves.src.disabled", { name: f.label }), undo ? { action: { label: t("cves.src.undo"), onClick: () => void setEnabled(f, !enabled, false) } } : undefined);
      await feeds.reload();
    } catch {
      /* Der API-Client hat den Fehler als Toast gemeldet. */
    }
  }

  async function remove() {
    if (!removing || deleting.current) return;
    deleting.current = true;
    try {
      await api.del(`/feeds/${removing.source}`, { what: t("cves.src.deleteFailed", { name: removing.label }) });
      toast.success(t("cves.src.deleted", { name: removing.label }));
      setRemoving(null);
      await feeds.reload();
    } catch {
      setRemoving(null);
    } finally {
      deleting.current = false;
    }
  }


  const anyRunning = runs.runs.some(isActive);

  return (
    <section id="feeds" aria-labelledby="feeds-h" className="mb-4 scroll-mt-4">
      <SectionHeader
        id="feeds-h"
        testId="sources-bar"
        actionsClassName="src-actions"
        title={t("cves.src.title")}
        actions={
          <>
          {canRun ? (
            <Button size="wide" className={HEAD_ICON} title={t("cves.src.runAll")} onClick={() => void refreshAll()} disabled={anyRunning} busy={allBusy}>
              {allBusy ? null : <NavIcon name="refresh" />}
              <span className={HEAD_TXT}>{t("cves.src.runAll")}</span>
            </Button>
          ) : null}
          {canWrite ? (
            <Button size="wide" variant="primary" className={HEAD_ICON} title={t("cves.src.add")} onClick={() => setAdding(true)}>
              <NavIcon name="plus" />
              <span className={HEAD_TXT}>{t("cves.src.add")}</span>
            </Button>
          ) : null}
                  </>
        }
      />
      {feeds.error && !feeds.data ? <ErrorNote message={feeds.error} /> : null}
      {!feeds.data ? null : feeds.data.length === 0 ? (
        <Empty title={t("cves.src.emptyTitle")}>{t("cves.src.emptyA")} <Mono>PATCHWATCH_CVE_SOURCES</Mono> {t("cves.src.emptyB")}</Empty>
      ) : (
        <div id="feeds-table">
        <div className="@container/tbl">
          {/* Spalten nach Anteilen bei fester Breite (siehe .dist1024): Zähler und Laufmeldungen ändern sich im Sekundentakt und dürfen die
              Spalten nicht verschieben. Unter 1024 px erscheint jede Quelle als Karte. */}
          <table data-t="feeds" className="tbl stack-lg dist1024 lg:[--tbl-min:46rem] hd:[table-layout:fixed] hd:[--tbl-min:59.5rem]">
            <caption>{t("cves.src.caption")}</caption>
            {/* 1024–1279 px: Intervall und nächster Versuch sind ausgeblendet, ihr Platz geht an die Details (sonst sehr schmal);
                die Aktionen sind dort nur Symbole und brauchen wenig Breite. */}
            <thead>
              <tr>
                <th scope="col" className="w-[12%] min-w-26"><span className="th-pad">{t("cves.src.colSource")}</span></th>
                <th scope="col" className="w-[17%] xl:w-[15%] min-w-30 hd:min-w-32"><span className="th-pad">{t("cves.src.colState")}</span></th>
                <th scope="col" className="w-[12%] min-w-32"><span className="th-pad">{t("cves.src.colLastOk")}</span></th>
                <th scope="col" className="w-[9%] min-w-24 lg:max-hd:hidden"><span className="th-pad">{t("cves.src.colInterval")}</span></th>
                <th scope="col" className="w-[9%] min-w-26 lg:max-hd:hidden"><span className="th-pad">{t("cves.src.colNext")}</span></th>
                <th scope="col" className="w-[14%] lg:max-hd:w-[34%] xl:w-[18%] min-w-26 hd:min-w-28"><span className="th-pad">{t("cves.src.colDetails")}</span></th>
                <th scope="col" className="num w-[27%] lg:max-hd:w-[20%] lg:max-hd:min-w-44 xl:w-[25%] min-w-70"><span className="th-pad">{t("cves.src.colActions")}</span></th>
              </tr>
            </thead>
            <tbody>
              {feeds.data.map((f) => (
                <Fragment key={f.source}>
                <tr>
                  <td className="cell-primary">
                    <span className="font-semibold">{f.label}</span>
                    <div className="text-xs text-fg3">
                      {TYPE_TITLE[f.type]}
                      {f.ecosystem ? ` ${f.ecosystem}` : ""}
                      {f.kind === "builtin" ? t("cves.src.builtin") : f.enrich_only ? t("cves.src.enrichOnly") : ""}
                      {f.base_url ? t("cves.src.ownUrl") : ""}
                      {f.secret_set ? t("cves.src.keySet") : ""}
                    </div>
                  </td>
                  <td className="cell-status lead max-lg:flex-[1_0_100%]!">
                    <StatusBadge info={FEED_STATE[f.state]} />
                    {(f.state === "stale" || f.state === "incomplete") && f.state_since ? <span className="block w-full text-xs text-fg3">{t("cves.src.since", { t: absTime(f.state_since) })}</span> : null}
                    {errorChip(f) ? <StatusBadge info={errorChip(f)!} /> : null}
                    {errorLine(f) ? <p className="w-full max-w-[28rem] text-xs text-warn">{errorLine(f)}</p> : null}
                    {latest.get(f.source) ? <MiniStepper run={latest.get(f.source)!} open={expanded(latest.get(f.source))} onToggle={() => toggleRun(latest.get(f.source)!)} /> : null}
                  </td>
                  <td data-label={t("cves.src.colLastOk")} className="max-lg:shrink-0 max-lg:grow-0 max-lg:basis-[calc(50%-6px)]">
                    <RelTime iso={f.last_success_at} />
                    {f.last_success_at ? <div className="text-xs text-fg3 max-xl:hidden">{absTime(f.last_success_at)}</div> : null}
                  </td>
                  <td data-label={t("cves.src.colInterval")} className="lg:max-hd:hidden max-lg:shrink-0 max-lg:grow-0 max-lg:basis-[calc(50%-6px)]">
                    <span className="xl:hidden">{t("cves.src.minutes", { n: f.interval_minutes })}</span>
                    <span className="max-xl:hidden">{t("cves.src.every", { n: f.interval_minutes })}</span>
                  </td>
                  <td data-label={t("cves.src.colNext")} className={`lg:max-hd:hidden max-lg:shrink-0 max-lg:grow-0 max-lg:basis-[calc(50%-6px)] ${f.enabled && f.next_attempt_at ? "" : "max-lg:hidden"}`}>
                    {f.enabled && f.next_attempt_at ? <RelTime iso={f.next_attempt_at} /> : <span className="text-fg3">–</span>}
                  </td>
                  <td className={`max-w-[17rem] max-lg:max-w-none xl:max-w-[28rem] ${detailLines(f).length ? "" : "max-lg:hidden"}`}>
                    <DetailsCell feed={f} open={detailsOpen.has(f.source)} onToggle={() => setDetailsOpen((o) => { const n = new Set(o); if (n.has(f.source)) n.delete(f.source); else n.add(f.source); return n; })} />
                  </td>
                  <td className="num max-lg:flex-[1_0_100%]">
                    <div className="@container">
                      {/* Vier Knöpfe nebeneinander. Ist die Spalte (Container, nicht Fenster) schmaler als 30 rem, werden alle vier Knöpfe quadratische Symbole; unter 1024 px (Karten) bleiben die Texte und die Knöpfe laufen bei Platzmangel in zwei Reihen. */}
                      <div className="feed-actions flex items-center justify-end gap-2 max-lg:grid max-lg:grid-cols-4 max-lg:@max-[30rem]:grid-cols-2">
                        {canRun ? <RunButton f={f} run={latest.get(f.source)} starting={starting.has(f.source)} onRun={() => void runOne(f)} /> : null}
                        {canWrite ? (
                          <>
                        <ActionButton icon="power" label={t(f.enabled ? "cves.src.switchOff" : "cves.src.switchOn")} aria={t(f.enabled ? "cves.src.switchOffAria" : "cves.src.switchOnAria", { name: f.label })} onClick={() => void setEnabled(f, !f.enabled)} />
                        <ActionButton icon="edit" label={t("cves.src.edit")} aria={t("cves.src.editAria", { name: f.label })} onClick={() => setEditing(f)} />
                        <ActionButton icon="trash" label={t("cves.src.delete")} aria={t("cves.src.deleteAria", { name: f.label })} danger onClick={() => setRemoving(f)} />
                          </>
                        ) : null}
                      </div>
                    </div>
                  </td>
                </tr>
                {expanded(latest.get(f.source)) ? (
                  <tr className="run-row">
                    <td colSpan={7}>
                      <RunStepper run={latest.get(f.source)!} label={f.label} phaseMedians={f.run_stats?.phase_median_ms} onRetry={() => void runOne(f)} onClose={() => toggleRun(latest.get(f.source)!)} />
                    </td>
                  </tr>
                ) : null}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      <p className="mt-2 max-w-[45rem] text-xs text-fg3">
        {t("cves.src.noteA")} <Link href="/settings#sched-h" className="underline">{t("cves.src.noteLink")}</Link>{t("cves.src.noteB")}
      </p>
        </div>
      )}

      <AddDialog open={adding} onClose={() => setAdding(false)} onDone={() => { setAdding(false); void feeds.reload(); }} />
      <EditDialog feed={editing} onClose={() => setEditing(null)} onDone={() => { setEditing(null); void feeds.reload(); }} />
      <ConfirmDialog
        open={backoff !== null}
        title={t("cves.src.backoffTitle", { name: backoff?.feed.label ?? t("cves.src.colSource") })}
        confirmLabel={t("cves.src.backoffConfirm")}
        onConfirm={() => {
          const b = backoff;
          setBackoff(null);
          if (b) void runOne(b.feed, true);
        }}
        onCancel={() => setBackoff(null)}
      >
        {t("cves.src.backoffText", { n: backoff?.failures ?? 0, next: backoff?.next ? t("cves.src.backoffNext", { t: absTime(backoff.next) }) : "" })}
      </ConfirmDialog>
      <ConfirmDialog open={removing !== null} danger title={t("cves.src.removeTitle", { name: removing?.label ?? "" })} confirmLabel={t("cves.src.delete")} onConfirm={() => void remove()} onCancel={() => setRemoving(null)}>
        {removing && (starting.has(removing.source) || isActive(latest.get(removing.source) ?? { status: "ok" })) ? <strong className="mb-2 block text-warn">{t("cves.src.removeRunning")}</strong> : null}
        {t("cves.src.removeText")}
      </ConfirmDialog>
    </section>
  );
}

function AddDialog({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: () => void }) {
  const t = useT();
  const [type, setType] = useState<Feed["type"]>("osv");
  const [label, setLabel] = useState("");
  const [ecosystem, setEcosystem] = useState("");
  const [url, setUrl] = useState("");
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Synchroner Schutz gegen Doppelklick: setBusy wirkt erst nach dem Rendern.
  const inflight = useRef(false);
  const chosen = ADDABLE.find((a) => a.name === type) ?? ADDABLE[0]!;
  const suggested = url.trim() ? suggestType(url) : null;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (inflight.current) return;
    inflight.current = true;
    setBusy(true);
    setError(null);
    try {
      await api.post("/feeds", {
        type,
        label: label.trim() || TYPE_TITLE[type],
        ...(url.trim() ? { base_url: url.trim() } : {}),
        ...(type === "osv" && ecosystem.trim() ? { ecosystem: ecosystem.trim() } : {}),
        ...(type === "nvd" && secret ? { secret } : {}),
      }, { silent: true });
      toast.success(t("cves.src.added", { name: label.trim() || TYPE_TITLE[type] }));
      // Erst nach der Serverantwort: Erfolg zeigt die neue Quelle, Fehler legt nichts an.
      setLabel("");
      setEcosystem("");
      setUrl("");
      setSecret("");
      onDone();
    } catch (err) {
      setError(message(err, t("cves.src.addFailed")));
    } finally {
      inflight.current = false;
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} title={t("cves.src.add")} onClose={onClose}>
      <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-3">
        <Field label={t("cves.src.nameLabel")}>
          <TextInput value={label} onChange={(e) => setLabel(e.target.value)} placeholder={TYPE_TITLE[type]} maxLength={40} />
        </Field>
        <Field label={t("cves.src.type")}>
          <Select value={type} onChange={(e) => setType(e.target.value as Feed["type"])}>
            {ADDABLE.map((a) => (
              <option key={a.name} value={a.name}>
                {a.title}
              </option>
            ))}
          </Select>
        </Field>
        <p className="text-fg2">{t(chosen.text)}</p>
        {type === "osv" ? (
          <Field label={t("cves.src.ecoOptional")}>
            <TextInput value={ecosystem} onChange={(e) => setEcosystem(e.target.value)} maxLength={40} />
          </Field>
        ) : null}
        {type === "nvd" ? (
          <Field label={t("cves.src.keyOptional")}>
            <TextInput type="password" autoComplete="off" value={secret} onChange={(e) => setSecret(e.target.value)} maxLength={512} />
          </Field>
        ) : null}
        <Field label={t("cves.src.urlOptional")}>
          <TextInput type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://" maxLength={300} />
        </Field>
        {suggested && suggested !== type ? (
          <p role="status" className="text-warn">
            {t("cves.src.suggest", { type: TYPE_TITLE[suggested] })}{" "}
            <button type="button" className="underline" onClick={() => setType(suggested)}>
              {t("cves.src.suggestPick", { type: TYPE_TITLE[suggested] })}
            </button>
          </p>
        ) : null}
        <p className="text-xs text-fg3">{t("cves.src.internal")}</p>
        {error ? <ErrorNote message={error} /> : null}
        <div className="flex justify-end gap-2">
          <Button className={BTN} onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button className={BTN} type="submit" variant="primary" busy={busy} disabled={busy}>
            {t("cves.src.addConfirm")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function EditDialog({ feed, onClose, onDone }: { feed: Feed | null; onClose: () => void; onDone: () => void }) {
  const t = useT();
  const [url, setUrl] = useState<string | null>(null);
  const [label, setLabel] = useState<string | null>(null);
  const [eco, setEco] = useState<string | null>(null);
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save(body: Record<string, unknown>) {
    if (!feed) return;
    setBusy(true);
    setError(null);
    try {
      await api.put(`/feeds/${feed.source}`, body, { silent: true });
      toast.success(t("cves.src.saved"));
      setUrl(null);
      setLabel(null);
      setEco(null);
      setSecret("");
      onDone();
    } catch (err) {
      setError(message(err, t("cves.src.saveFailed")));
    } finally {
      setBusy(false);
    }
  }

  function submit(e: React.FormEvent) {
    e.preventDefault();
    const body: Record<string, unknown> = {};
    if (label !== null && label.trim() !== feed?.label) body.label = label.trim();
    if (eco !== null && eco.trim() !== (feed?.ecosystem ?? "")) {
      if (eco.trim()) body.ecosystem = eco.trim();
      else body.clear_ecosystem = true;
    }
    if (url !== null && url.trim() !== (feed?.base_url ?? "")) {
      if (url.trim()) body.base_url = url.trim();
      else body.clear_base_url = true;
    }
    if (secret) body.secret = secret;
    if (Object.keys(body).length === 0) return onClose();
    void save(body);
  }

  // Neue Adresse: der gespeicherte Schlüssel wird vom Server entfernt (er gilt nur für die Adresse, für die er gespeichert wurde).
  const addressChanged = Boolean(feed?.secret_set) && url !== null && url.trim() !== (feed?.base_url ?? "");

  return (
    <Dialog open={feed !== null} title={t("cves.src.editTitle", { name: feed?.label ?? "" })} onClose={onClose}>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <Field label={t("cves.src.nameLabel")}>
          <TextInput value={label ?? feed?.label ?? ""} onChange={(e) => setLabel(e.target.value)} maxLength={40} />
        </Field>
        {feed?.takes_ecosystem ? (
          <Field label={t("cves.src.ecoEmpty")}>
            <TextInput value={eco ?? feed.ecosystem ?? ""} onChange={(e) => setEco(e.target.value)} maxLength={40} />
          </Field>
        ) : null}
        {feed?.takes_base_url ? (
          <Field label={t("cves.src.urlEmpty")}>
            <TextInput type="url" value={url ?? feed.base_url ?? ""} onChange={(e) => setUrl(e.target.value)} placeholder="https://" maxLength={300} />
          </Field>
        ) : null}
        {feed?.takes_secret ? (
          <>
            <Field label={t(addressChanged ? "cves.src.keyNew" : feed.secret_set ? "cves.src.keyReplace" : "cves.src.keyWriteOnly")}>
              <TextInput type="password" autoComplete="off" value={secret} onChange={(e) => setSecret(e.target.value)} maxLength={512} />
            </Field>
            {addressChanged ? <p className="text-xs text-warn">{t("cves.src.keyRemovedOnChange")}</p> : null}
            {feed.secret_set ? (
              <div>
                <Button className={BTN} variant="danger" onClick={() => void save({ clear_secret: true })} disabled={busy}>
                  {t("cves.src.keyRemove")}
                </Button>
              </div>
            ) : null}
          </>
        ) : null}
        {error ? <ErrorNote message={error} /> : null}
        <div className="flex justify-end gap-2">
          <Button className={BTN} onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button className={BTN} type="submit" variant="primary" busy={busy}>
            {t("cves.src.save")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

// Aktionsreihe der Quellenzeile: alle vier Knöpfe teilen sich eine Größe (feste Breite 7rem, 32 px hoch). Ist die Spalte (Container)
// schmaler als 30 rem, werden alle vier gemeinsam quadratische Symbole; auf Karten (<1024 px) füllen sie ihre Rasterzelle.
const ROW_BTN = "lg:@max-[30rem]:w-8! lg:@max-[30rem]:px-0! max-lg:w-full!";
const ROW_TXT = "lg:@max-[30rem]:sr-only";
const ROW_ICON = "hidden lg:@max-[30rem]:block";

/** „Jetzt abrufen“: bleibt im Zustand „Läuft“ exakt gleich groß (Spinner statt Symbol, Text „Läuft“), Fortschritt im Tooltip. */
function RunButton({ f, run, starting, onRun }: { f: Feed; run: FeedRun | undefined; starting: boolean; onRun: () => void }) {
  const t = useT();
  const busy = starting || isActive(run ?? { status: "ok" });
  const title = busy ? (run ? t("cves.src.runningWith", { text: runText(run) }) : t("cves.src.runningTitle")) : t("cves.src.runNow");
  return (
    <Button size="row" className={`${ROW_BTN} border-accent text-accent`} onClick={onRun} busy={busy} disabled={!f.enabled} title={title} aria-label={busy ? t("cves.src.runningAria", { name: f.label }) : t("cves.src.runNowAria", { name: f.label })}>
      {busy ? null : <span className={ROW_ICON}><NavIcon name="refresh" /></span>}
      <span className={ROW_TXT}>{busy ? t("cves.src.running2") : t("cves.src.runNow")}</span>
    </Button>
  );
}

/** Aktionsknopf in der Quellenzeile: Text; bei schmaler Spalte (Container-Query) nur Symbol mit Tooltip und vollem Namen. */
function ActionButton({ icon, label, aria, danger, onClick }: { icon: "power" | "edit" | "trash"; label: string; aria: string; danger?: boolean; onClick: () => void }) {
  const paths = {
    power: <><path d="M8 2v5.5" /><path d="M4.6 4.3a5.5 5.5 0 1 0 6.8 0" /></>,
    edit: <><path d="M10.5 2.5l3 3L5.5 13.5 2 14l.5-3.5z" /><path d="M9 4l3 3" /></>,
    trash: <><path d="M2.5 4.5h11" /><path d="M6 4.5V3h4v1.5" /><path d="M4 4.5l.7 8.5h6.6l.7-8.5" /><path d="M6.5 7v4M9.5 7v4" /></>,
  } as const;
  return (
    <Button size="row" variant={danger ? "danger" : "default"} className={`${ROW_BTN} ${danger ? "lg:ml-2" : ""}`} title={label} aria-label={aria} onClick={onClick}>
      <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false" className={ROW_ICON}>
        {paths[icon]}
      </svg>
      <span className={ROW_TXT}>{label}</span>
    </Button>
  );
}
