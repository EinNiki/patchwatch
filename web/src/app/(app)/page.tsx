"use client";

import { terms } from "@/lib/terms";
import { useRowLink } from "@/lib/rowLink";
import { Suspense, useMemo, useState } from "react";
import { Link } from "@/components/Link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { prefetchApi, useApi } from "@/lib/useApi";
import { patchHostRows } from "@/lib/hostsLive";
import type { Feed, Host, HostStatus } from "@/lib/types";
import { HOST_STATUS, HOST_STATUS_ORDER } from "@/lib/status";
import { HOST_FINDINGS_LIVE, HOST_FINDINGS_PATH, findingsOf, shownStatus, type HostFindings } from "@/lib/hostFindings";
import { kernelBase } from "@/lib/format";
import { Uptime } from "@/components/Uptime";
import { StatusBadge } from "@/components/StatusBadge";
import { Marker } from "@/components/DistroChip";
import { Icon, NavIcon } from "@/components/Icons";
import { PageHeader } from "@/components/PageHeader";
import { SortHead } from "@/components/SortHead";
import { TableSkeleton } from "@/components/Skeleton";
import { useFlash } from "@/lib/useFlash";
import { Mono } from "@/components/Version";
import { RelTime } from "@/components/RelTime";
import { Empty, ErrorNote } from "@/components/States";
import { Button, Select, TextInput } from "@/components/Controls";
import { Popover } from "@/components/Popover";
import { feedSummary } from "@/components/FeedStatus";
import { useT, num, tr } from "@/i18n";
import type { Key } from "@/i18n/de";
import { translateServer } from "@/i18n/serverMessages";

type SortKey = "name" | "status" | "kernel" | "report" | "updates" | "cve";

/** `cls`: Sichtbarkeit je Breite. Spaltenanteile (Summe 100 % bei 8 Spalten) und Mindestbreiten (Summe 59 rem). Zwischen 768 und
 *  1279 px entfallen Zuletzt gemeldet (Meldezeit steht dann im Host-Feld) und Updates: Bei 1024 px brauchen CVE (zwei feste
 *  Spalten) und Status (längster Chip „Sicherheitsupdates offen“) ihre volle Breite, mit Updates wäre die Tabelle 30 px zu breit.
 *  Uptime kommt ab 1440 px, Agent ab 1600 px dazu. */
const COLUMNS: { key: SortKey; label: Key | null; num?: boolean; cls: string; tip?: boolean }[] = [
  { key: "name", label: "hosts.list.colHost", cls: "w-[13%] min-w-28 hd:w-[7.2rem] hd:min-w-[7.2rem] xl:w-[8.1rem] xl:min-w-[8.1rem]" },
  { key: "kernel", label: "hosts.list.colKernel", cls: "w-[17%] min-w-28 hd:w-[10.9rem] hd:min-w-[10.9rem]" },
  // label null = terms.dataLabel (gemeinsamer Begriff aus lib/terms)
  { key: "report", label: null, cls: "w-[10%] min-w-32 md:max-hd:hidden hd:w-[8rem] hd:min-w-[8rem]", tip: true },
  { key: "updates", label: "hosts.list.colUpdates", cls: "w-[9%] min-w-28 md:max-hd:hidden hd:w-[7.5rem] hd:min-w-[7.5rem]" },
  { key: "cve", label: "hosts.list.colCve", cls: "w-[20%] min-w-52 hd:w-[12.6rem] hd:min-w-[12.6rem]" },
  { key: "status", label: "hosts.list.colStatus", cls: "w-[12%] min-w-26 hd:w-[12.1rem] hd:min-w-[12.1rem]" },
];

const SORT_LABEL: Record<SortKey, Key | null> = { name: "hosts.list.colHost", kernel: "hosts.list.sortKernel", report: null, updates: "hosts.list.colUpdates", cve: "hosts.list.colCve", status: "hosts.list.colStatus" };

/** Rein clientseitige Kennzahlen aus /hosts; jede ist zugleich ein Filter (URL-Parameter). */
type Kpi = { id: string; label: string; icon: "crit" | "warn" | "reboot" | "unknown" | "clock"; tone: string; count: number; param: Record<string, string> };

function cveWeight(h: Host) {
  return h.cve_vulnerable * 10_000 + h.cve_fix_pending * 100 + h.cve_unknown;
}

const SORTERS: Record<SortKey, (a: Host, b: Host) => number> = {
  name: (a, b) => a.name.localeCompare(b.name, "de", { numeric: true }),
  status: (a, b) => HOST_STATUS[a.status].rank - HOST_STATUS[b.status].rank,
  kernel: (a, b) => (a.running_kernel ?? "").localeCompare(b.running_kernel ?? "", "de", { numeric: true }),
  report: (a, b) => (a.last_report_at ?? "").localeCompare(b.last_report_at ?? ""),
  updates: (a, b) => (a.updates_security ?? 0) * 1000 + (a.updates_pending ?? 0) - ((b.updates_security ?? 0) * 1000 + (b.updates_pending ?? 0)),
  cve: (a, b) => cveWeight(a) - cveWeight(b),
};

const hasKernelCves = (h: Host) => h.cve_vulnerable + h.cve_fix_pending + h.cve_reboot > 0;

/** Any known CVE, in the kernel, a package or a container. */
const hasCves = (h: Host, all: HostFindings[] | undefined) => h.status === "cve_vulnerable" || findingsOf(all, h.id) !== null;

function haystack(h: Host) {
  return [h.name, h.hostname, h.pretty_name, h.os_codename, h.running_kernel, h.kernel_package_version].filter(Boolean).join(" ").toLowerCase();
}

function HostsView() {
  const t = useT();
  const router = useRouter();
  const pathname = usePathname();
  const params = useSearchParams();
  const hosts = useApi<Host[]>("/hosts", 30_000, ["report_received", "host_status", "host_cve_status"], patchHostRows);
  const feeds = useApi<Feed[]>("/feeds", 60_000);
  const findings = useApi<HostFindings[]>(HOST_FINDINGS_PATH, 60_000, HOST_FINDINGS_LIVE);
  const [filtersOpen, setFiltersOpen] = useState(false);

  const q = params.get("q") ?? "";
  const status = (params.get("status") ?? "") as HostStatus | "";
  const rebootOnly = params.get("reboot") === "1";
  const updatesOnly = params.get("updates") === "1";
  const cveOnly = params.get("cves") === "1";
  const sort = (params.get("sort") ?? "status") as SortKey;
  const dir = params.get("dir") === "desc" ? "desc" : "asc";

  function setParam(next: Record<string, string | null>) {
    const p = new URLSearchParams(params.toString());
    for (const [k, v] of Object.entries(next)) {
      if (v === null || v === "") p.delete(k);
      else p.set(k, v);
    }
    const qs = p.toString();
    router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
  }

  const all = hosts.data;
  const rows = useMemo(() => {
    if (!all) return [];
    const needle = q.trim().toLowerCase();
    const filtered = all.filter(
      (h) =>
        (!needle || haystack(h).includes(needle)) &&
        (!status || h.status === status) &&
        (!rebootOnly || h.reboot_needed) &&
        (!updatesOnly || (h.updates_pending ?? 0) > 0) &&
        (!cveOnly || hasCves(h, findings.data)),
    );
    const cmp = SORTERS[sort] ?? SORTERS.status;
    const sorted = [...filtered].sort((a, b) => cmp(a, b) || a.name.localeCompare(b.name, "de", { numeric: true }));
    return dir === "desc" ? sorted.reverse() : sorted;
  }, [all, findings.data, q, status, rebootOnly, updatesOnly, cveOnly, sort, dir]);

  const flashed = useFlash(
    all,
    (h) => h.id,
    (h) => `${h.status}|${h.updates_pending}|${h.updates_security}|${h.cve_vulnerable}|${h.cve_fix_pending}|${h.cve_unknown}|${h.cve_reboot}|${h.cve_fixed}|${h.last_report_at}|${h.running_kernel}`,
  );

  const kpis = useMemo<Kpi[]>(() => {
    const n = (f: (h: Host) => boolean) => (all ?? []).filter(f).length;
    const list: Kpi[] = [
      { id: "vuln", label: t("hosts.list.kpiVuln"), icon: "crit", tone: "text-crit", count: n((h) => hasCves(h, findings.data)), param: { cves: "1" } },
      { id: "sec", label: t("hosts.list.kpiSec"), icon: "crit", tone: "text-crit", count: n((h) => h.status === "security_updates"), param: { status: "security_updates" } },
      { id: "updates", label: t("hosts.list.kpiUpdates"), icon: "warn", tone: "text-warn", count: n((h) => (h.updates_pending ?? 0) > 0), param: { updates: "1" } },
      { id: "reboot", label: t("hosts.list.kpiReboot"), icon: "reboot", tone: "text-warn", count: n((h) => h.reboot_needed), param: { reboot: "1" } },
      { id: "stale", label: t("hosts.list.kpiStale"), icon: "clock", tone: "text-unknown", count: n((h) => h.status === "stale"), param: { status: "stale" } },
    ];
    return list;
  }, [all, findings.data, t]);

  const lastReport = useMemo(() => (all ?? []).reduce<string | null>((m, h) => (h.last_report_at && (!m || h.last_report_at > m) ? h.last_report_at : m), null), [all]);

  const feedOk = feedSummary(feeds.data)?.ok ?? false;
  const activeFilters = [q.trim(), status, rebootOnly, updatesOnly, cveOnly].filter(Boolean).length;
  const filtering = activeFilters > 0;

  if (hosts.error && !all) return <ErrorNote message={hosts.error} />;
  if (!all) return <TableSkeleton what={t("hosts.list.what")} />;

  const kpiActive = (k: Kpi) => Object.entries(k.param).every(([key, v]) => params.get(key) === v);

  return (
    <>
      <PageHeader
        title={t("hosts.list.title")}
        count={<span aria-live="polite">{filtering ? t("hosts.list.countOf", { n: rows.length, total: all.length }) : all.length} {t(all.length === 1 ? "hosts.list.hostOne" : "hosts.list.hostMany")}</span>}
      />

      {all.length === 0 ? (
        <Empty title={t("hosts.list.emptyTitle")}>
          {t("hosts.list.emptyA")} <Link href="/agents">{t("hosts.list.emptyLink")}</Link> {t("hosts.list.emptyB")}
        </Empty>
      ) : (
        <>
          {/* Nur Linie unten: oben schließt die Linie des Seitenkopfs ab (sonst zwei Linien 12 px übereinander). */}
          <section aria-label={t("hosts.list.kpis")} className="mb-3 grid grid-cols-2 border-b border-line md:grid-cols-3 xl:grid-cols-7">
            {kpis.map((k) => {
              const active = kpiActive(k);
              return (
                <button
                  key={k.id}
                  type="button"
                  aria-pressed={active}
                  disabled={k.count === 0 && !active}
                  onClick={() => setParam(active ? Object.fromEntries(Object.keys(k.param).map((key) => [key, null])) : k.param)}
                  title={active ? t("hosts.list.kpiClear") : t("hosts.list.kpiOnly", { label: k.label })}
                  className={`flex min-h-11 min-w-0 flex-col items-start gap-0.5 border-l-2 px-3 py-2 text-left first:border-l-0 hover:bg-sunk disabled:cursor-default disabled:opacity-60 disabled:hover:bg-transparent ${
                    active ? "border-accent bg-sunk" : "border-transparent"
                  }`}
                >
                  <span className="flex items-center gap-1.5">
                    <span className={k.count > 0 ? k.tone : "text-fg3"}>
                      <Icon name={k.icon} size={16} />
                    </span>
                    <span className="mono text-xl font-semibold leading-none">{k.count}</span>
                  </span>
                  <span className="text-xs text-fg2 [overflow-wrap:anywhere]">{k.label}</span>
                </button>
              );
            })}
            <div className="flex min-h-11 min-w-0 flex-col items-start gap-0.5 px-3 py-2">
              <span className="mono text-sm font-semibold leading-[1.25rem]">
                <RelTime iso={lastReport} />
              </span>
              <span className="text-xs text-fg2 [overflow-wrap:anywhere]" title={terms.dataTip}>{terms.dataLabel}</span>
            </div>
          </section>

          <div className="mb-3 md:hidden">
            <Button aria-expanded={filtersOpen} aria-controls="host-filters" onClick={() => setFiltersOpen((o) => !o)}>
              <NavIcon name="filter" />
              {t("hosts.list.filter")}{activeFilters ? ` (${activeFilters})` : ""}
            </Button>
          </div>
          <form
            id="host-filters"
            role="search"
            aria-label={t("hosts.list.filterAria")}
            onSubmit={(e) => e.preventDefault()}
            className={`mb-3 flex-wrap items-center gap-x-4 gap-y-2 max-md:flex-col max-md:items-stretch ${filtersOpen ? "flex" : "max-md:hidden md:flex"}`}
          >
            <label className="flex items-center gap-2 text-xs font-semibold text-fg2 max-md:flex-col max-md:items-stretch max-md:gap-1">
              {t("hosts.list.search")}
              <TextInput
                type="search"
                value={q}
                onChange={(e) => setParam({ q: e.target.value })}
                placeholder={t("hosts.list.searchPlaceholder")}
                className="w-64 max-w-full font-normal max-md:w-full"
              />
            </label>
            <label className="flex items-center gap-2 text-xs font-semibold text-fg2 max-md:flex-col max-md:items-stretch max-md:gap-1">
              {t("hosts.list.colStatus")}
              <Select value={status} onChange={(e) => setParam({ status: e.target.value })} className="w-auto min-w-36">
                <option value="">{t("hosts.list.all")}</option>
                {HOST_STATUS_ORDER.map((s) => (
                  <option key={s} value={s}>
                    {HOST_STATUS[s].label}
                  </option>
                ))}
              </Select>
            </label>
            <label className="flex min-h-8 items-center gap-2 text-sm max-md:min-h-11">
              <input type="checkbox" checked={rebootOnly} onChange={(e) => setParam({ reboot: e.target.checked ? "1" : null })} className="size-4 accent-(--accent) max-md:size-5" />
              {t("hosts.list.rebootOnly")}
            </label>
            {/* Mobil sind die Spaltenköpfe ausgeblendet: Sortierung steht hier. */}
            <label className="flex items-center gap-2 text-xs font-semibold text-fg2 max-md:flex-col max-md:items-stretch max-md:gap-1 md:hidden">
              {t("hosts.list.sorting")}
              <Select
                value={`${sort}:${dir}`}
                onChange={(e) => {
                  const [k, d] = e.target.value.split(":");
                  setParam({ sort: k ?? null, dir: d ?? null });
                }}
              >
                {(Object.keys(SORT_LABEL) as SortKey[]).flatMap((k) => [
                  <option key={`${k}:asc`} value={`${k}:asc`}>
                    {t("hosts.list.sortAsc", { label: SORT_LABEL[k] ? t(SORT_LABEL[k]!) : terms.dataLabel })}
                  </option>,
                  <option key={`${k}:desc`} value={`${k}:desc`}>
                    {t("hosts.list.sortDesc", { label: SORT_LABEL[k] ? t(SORT_LABEL[k]!) : terms.dataLabel })}
                  </option>,
                ])}
              </Select>
            </label>
            {filtering ? <Button onClick={() => router.replace(pathname, { scroll: false })}>{t("hosts.list.reset")}</Button> : null}
          </form>

          {rows.length === 0 ? (
            <Empty title={t("hosts.list.noMatchTitle")}>{t("hosts.list.noMatchText")}</Empty>
          ) : (
            <div className="@container/tbl max-hd:overflow-x-auto">
              <table className="tbl stack dist [&_td]:py-1.5 hd:[--col-pad:16px] md:[--tbl-min:34.5rem] hd:[--tbl-min:58rem]">
                <caption>{t("hosts.list.caption")}</caption>
                <thead>
                  <tr>
                    {COLUMNS.map((c) => (
                      <SortHead
                        key={c.key}
                        label={c.label ? t(c.label) : terms.dataLabel}
                        num={c.num}
                        className={c.cls}
                        tip={c.tip ? terms.dataTip : undefined}
                        active={sort === c.key}
                        dir={dir}
                        onSort={() => setParam({ sort: c.key, dir: sort === c.key && dir === "asc" ? "desc" : "asc" })}
                      />
                    ))}
                    <th scope="col" className="w-[10%] min-w-32 max-xl:hidden hd:w-[8.3rem] hd:min-w-[8.3rem]">
                      <span className="th-pad">{t("hosts.list.colUptime")}</span>
                    </th>
                    <th scope="col" className="w-[9%] min-w-22 max-wide:hidden hd:w-[4.7rem] hd:min-w-[4.7rem]">
                      <span className="th-pad">{t("hosts.list.colAgent")}</span>
                    </th>
                  </tr>
                </thead>
                <tbody key={`${sort}|${dir}|${status}|${rebootOnly}|${updatesOnly}|${q}`}>
                  {rows.map((h) => (
                    <HostRow key={h.id} h={h} findings={findingsOf(findings.data, h.id)} feedOk={feedOk} flash={flashed.has(h.id)} />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </>
  );
}

function HostRow({ h, findings, feedOk, flash }: { h: Host; findings: HostFindings | null; feedOk: boolean; flash: boolean }) {
  const t = useT();
  const newer = h.newest_kernel && h.running_kernel && h.newest_kernel !== h.running_kernel;
  const stale = h.status === "stale";
  const rowLink = useRowLink(`/hosts/${h.id}`);
  return (
    <tr data-flash={flash ? "" : undefined} {...rowLink}>
      <td className="cell-primary">
        <Link href={`/hosts/${h.id}`} className="font-semibold" onPointerEnter={() => prefetchHost(h.id)} onFocus={() => prefetchHost(h.id)}>
          {h.name}
        </Link>
        {h.is_proxmox ? <span className="mt-1 flex xl:ml-2 xl:mt-0 xl:inline-flex xl:align-middle"><Marker>Proxmox {h.proxmox_version}</Marker></span> : null}
        {h.hostname && h.hostname !== h.name ? <div className="text-xs text-fg3">{h.hostname}</div> : null}
        <div className="hidden text-xs text-fg3 md:max-hd:block">
          {terms.dataLabel} <RelTime iso={h.last_report_at} />
        </div>
      </td>
      <td>
        <span className="block max-md:inline">{h.pretty_name ?? (h.os_id ? `${h.os_id} ${h.os_version ?? ""}` : "–")}</span>{" "}
        <span className="block text-xs max-md:inline">
          <Mono>{h.running_kernel ? kernelBase(h.running_kernel) : "–"}</Mono>
          {newer ? (
            <span className="ml-1.5 inline-flex items-center gap-1 text-warn" title={t("hosts.list.newerKernel")}>
              <Icon name="reboot" />
              <Mono>{kernelBase(h.newest_kernel)}</Mono>
              <span className="sr-only">{t("hosts.list.installedReboot")}</span>
            </span>
          ) : null}
        </span>
      </td>
      <td data-label={terms.dataLabel} className={`whitespace-nowrap md:max-hd:hidden ${stale ? "text-warn" : ""}`}>
        <span className="inline-flex items-center gap-1">
          {stale ? <Icon name="clock" /> : null}
          <RelTime iso={h.last_report_at} />
          {stale ? <span className="sr-only">{t("hosts.list.noLongerReports")}</span> : null}
        </span>
      </td>
      <td data-label={t("hosts.list.colUpdates")} className="whitespace-nowrap md:max-hd:hidden">
        {h.updates_pending == null ? (
          <span className="text-fg3">–</span>
        ) : (
          <Link
            href={`/hosts/${h.id}?tab=software&filter=${h.updates_security ? "security" : "updates"}`}
            className="no-underline hover:underline max-md:inline-block max-md:min-h-6"
            aria-label={t("hosts.list.updatesAria", { n: h.updates_pending, sec: h.updates_security ? t("hosts.list.updatesAriaSec", { n: h.updates_security }) : "", name: h.name })}
          >
            <span className={h.updates_pending === 0 ? "text-fg3" : "mono"}>{t("hosts.list.updatesOpen", { n: h.updates_pending })}</span>
            {" "}
            {h.updates_security ? (
              <div className="mono inline-flex items-center gap-1 font-semibold text-crit max-md:ml-1.5 md:flex">
                <Icon name="crit" size={14} />
                {t("hosts.list.updatesSec", { n: h.updates_security })}
              </div>
            ) : null}
          </Link>
        )}
        {h.docker_state === "ok" && h.containers_outdated != null ? (
          <Link
            href={`/hosts/${h.id}?tab=container`}
            className="mt-0.5 block text-xs no-underline hover:underline max-md:ml-1.5 max-md:inline"
            aria-label={t("hosts.list.containersAria", { n: h.containers_outdated, name: h.name })}
          >
            <span className={h.containers_outdated > 0 ? "inline-flex items-center gap-1 text-warn" : "text-fg3"}>
              {h.containers_outdated > 0 ? <Icon name="warn" size={14} /> : null}
              {t("hosts.list.containersOutdated", { n: h.containers_outdated })}
            </span>
          </Link>
        ) : null}
      </td>
      <td className="cell-status" data-href={`/hosts/${h.id}?cve=${h.cve_vulnerable > 0 || h.cve_fix_pending > 0 ? "open" : h.cve_reboot > 0 ? "reboot" : "fixed"}`}>
        {findings ? <OtherCves h={h} f={findings} /> : null}
        {findings && !hasKernelCves(h) ? null : <CveCell h={h} feedOk={feedOk} />}
      </td>
      <td className="cell-status lead">
        {/* Abstand zwischen Status und Neustart-Hinweis: nebeneinander mit Luft, bei wenig Platz untereinander. */}
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <StatusBadge key={h.status} info={shownStatus(h.status, findings)} />
          {h.reboot_needed && h.status !== "reboot_required" ? (
            <div className="inline-flex items-center gap-1 text-xs text-warn">
              <Icon name="reboot" /> {t("hosts.list.rebootNeeded")}
            </div>
          ) : null}
        </div>
      </td>
      <td className="mono whitespace-nowrap max-xl:hidden"><Uptime lastReportAt={h.last_report_at} seconds={h.uptime_seconds} /></td>
      <td className="mono max-wide:hidden">{h.agent_version ? `v${h.agent_version}` : "–"}</td>
    </tr>
  );
}

/** Vulnerable packages and container components of a host; each number leads to its list. */
function OtherCves({ h, f }: { h: Host; f: HostFindings }) {
  const t = useT();
  const rows = [
    { n: f.system, to: `/software?host_id=${h.id}&kind=system&status=vulnerable`, text: f.system === 1 ? "hosts.list.cvePackage" : "hosts.list.cvePackages" },
    { n: f.components, to: `/software?host_id=${h.id}&status=vulnerable`, text: f.components === 1 ? "hosts.list.cveComponent" : "hosts.list.cveComponents" },
  ] as const;
  return (
    <div className="flex flex-col items-start max-md:flex-row max-md:flex-wrap max-md:gap-x-3">
      {rows.map((r) =>
        r.n > 0 ? (
          <Link key={r.text} href={r.to} title={t("hosts.list.cveOtherTip")} className="inline-flex min-h-6 items-center gap-1.5 whitespace-nowrap text-[0.8125rem] font-semibold tabular-nums text-crit no-underline hover:underline max-md:min-h-11">
            <Icon name="crit" /> {t(r.text, { n: num(r.n) })}
          </Link>
        ) : null,
      )}
    </div>
  );
}

/** Höchstens vier sichtbare Plätze in der CVE-Zelle; bei mehr Einträgen steht auf dem vierten Platz „+N“ (siehe docs/technik.md, „Anzeige“). */
const CVE_SLOTS = 4;

type CveEntry = { key: string; to: string; tone: string; icon: "crit" | "warn" | "reboot" | "unknown" | "ok"; num: number | null; word: Key; full: Key };

/** CVE-Lage: nie "grün" bei fehlender Datenlage (Proxmox, Feed veraltet). Jede Zahl führt gefiltert zur Host-Seite. */
function CveCell({ h, feedOk }: { h: Host; feedOk: boolean }) {
  const t = useT();
  const to = (f: string) => `/hosts/${h.id}?cve=${f}`;
  // Reihenfolge nach Wichtigkeit; Einträge mit 0 entfallen.
  const entries: CveEntry[] = [];
  if (h.cve_vulnerable > 0) entries.push({ key: "v", to: to("open"), tone: "font-semibold text-crit", icon: "crit", num: h.cve_vulnerable, word: "hosts.list.cveOpen", full: "hosts.list.cveOpen" });
  if (h.cve_fix_pending > 0) entries.push({ key: "p", to: to("open"), tone: "text-warn", icon: "warn", num: h.cve_fix_pending, word: "hosts.list.cvePendingShort", full: "hosts.list.cvePending" });
  if (h.cve_reboot > 0) entries.push({ key: "r", to: to("reboot"), tone: "text-warn", icon: "reboot", num: h.cve_reboot, word: "hosts.list.cveRebootShort", full: "hosts.list.cveReboot" });
  // Gefixt zählt nie als Entwarnung für Proxmox oder bei fehlender Quelle; es steht nur als ruhige Information dabei.
  if (h.cve_fixed > 0 && !h.is_proxmox) entries.push({ key: "f", to: to("fixed"), tone: "text-fg2", icon: "ok", num: h.cve_fixed, word: "hosts.list.cveFixed", full: "hosts.list.cveFixed" });

  // Sicherheitsregel: Kann der Host nicht bewertet werden (Proxmox-Kernel, CVEs ohne Aussage), steht hier nie „keine offenen“.
  // Die Zahl der CVEs ohne Aussage wird nicht angezeigt; die Zelle zeigt „–“ mit Erklärung, der Status-Chip „Nicht bewertbar“.
  const notRated = h.is_proxmox || h.cve_unknown > 0;
  if (entries.length === 0) {
    if (h.status === "pending") return <span className="text-fg3">–</span>;
    if (notRated)
      return (
        <span className="text-fg3" title={t(h.is_proxmox ? "hosts.list.notRatedProxmox" : "hosts.list.notRatedPartial")}>
          –<span className="sr-only"> {t("hosts.list.notRated")}</span>
        </span>
      );
    // Quelle unvollständig/veraltet/fehlerhaft: nie "keine offenen", sondern die Begründung zeigen.
    if (h.cve_source_issue)
      return (
        <span className="inline-flex items-center gap-1 text-unknown">
          <Icon name="unknown" /> {translateServer(h.cve_source_issue)}
        </span>
      );
    // Für Debian und Ubuntu steht ein Problem der eigenen Quelle schon in `cve_source_issue`; andere Feeds zählen hier nicht.
    return feedOk || h.os_id === "debian" || h.os_id === "ubuntu" ? (
      <span className="inline-flex items-center gap-1 text-fg2">
        <Icon name="ok" /> {t("hosts.list.noneOpen")}
      </span>
    ) : (
      <span className="inline-flex items-center gap-1 text-unknown">
        <Icon name="unknown" /> {t("hosts.list.checkFeed")}
      </span>
    );
  }

  const link = (e: CveEntry, cls = "") => (
    <Link
      key={e.key}
      href={e.to}
      title={`${e.num ?? ""} ${t(e.full)}`.trim()}
      className={`inline-flex min-h-6 items-center gap-1.5 whitespace-nowrap text-[0.8125rem] tabular-nums no-underline hover:underline max-md:min-h-11 ${e.tone} ${cls}`}
    >
      <Icon name={e.icon} /> {e.num !== null ? <span>{num(e.num)}</span> : null} <span>{t(e.word)}</span>
    </Link>
  );
  const overflow = entries.length > CVE_SLOTS;
  const shown = overflow ? entries.slice(0, CVE_SLOTS - 1) : entries;
  const rest = overflow ? entries.slice(CVE_SLOTS - 1) : [];
  return (
    // Zwei feste Spalten: die zweite beginnt in jeder Zeile an derselben Stelle.
    <div className="grid grid-cols-[repeat(2,max-content)] justify-start gap-x-3 gap-y-0 max-md:flex max-md:flex-wrap max-md:gap-x-3">
      {shown.map((e) => link(e))}
      {overflow ? (
        <Popover
          label={t("hosts.list.moreCve", { name: h.name })}
          width={220}
          trigger={(tg) => (
            <button
              type="button"
              ref={tg.ref}
              aria-haspopup={tg["aria-haspopup"]}
              aria-expanded={tg["aria-expanded"]}
              aria-controls={tg["aria-controls"]}
              title={t("hosts.list.moreTitle", { n: rest.length, list: rest.map((e) => t(e.full)).join(", ") })}
              onClick={tg.toggle}
              className="inline-flex min-h-6 items-center text-[0.8125rem] text-fg2 hover:text-fg max-md:min-h-11 max-md:min-w-11"
            >
              +{rest.length}
              <span className="sr-only"> {t("hosts.list.moreSr")}</span>
            </button>
          )}
        >
          <ul className="m-0 flex list-none flex-col gap-1 p-0 text-sm">
            {entries.map((e) => (
              <li key={e.key}>{link(e)}</li>
            ))}
          </ul>
        </Popover>
      ) : null}
    </div>
  );
}


export default function HostsPage() {
  return (
    <Suspense fallback={<TableSkeleton what={tr("hosts.list.what")} />}>
      <HostsView />
    </Suspense>
  );
}

/** Hover/Fokus lädt vor, was die Host-Seite als Erstes zeigt, damit sie ohne Skeleton erscheint. */
const prefetchHost = (id: number) => prefetchApi(`/hosts/${id}`, `/hosts/${id}/cves?limit=1`, `/hosts/${id}/history?limit=30`);
