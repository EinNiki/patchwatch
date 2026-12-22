"use client";

import { memo, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "@/components/Link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { api } from "@/lib/api";
import { prefetchApi, useApi } from "@/lib/useApi";
import { useDebounced } from "@/lib/useDebounced";
import { useOffset } from "@/lib/useOffset";
import { cacheGet, cacheSet } from "@/lib/apiCache";
import type { CveDetail, CveListItem, Host } from "@/lib/types";
import { Empty, ErrorNote } from "@/components/States";
import { TableSkeleton } from "@/components/Skeleton";
import { Icon, NavIcon } from "@/components/Icons";
import { PageHeader } from "@/components/PageHeader";
import { Paged } from "@/components/Paged";
import { affectedHosts, affectingShort, filterDeviations, hostChips, hostState, statParts, listStats, parseAffectsAll, parseSort, updatedTitle } from "@/lib/cveList";
import { absTime, relTime } from "@/lib/format";
import { useRowLink } from "@/lib/rowLink";
import { useFlash } from "@/lib/useFlash";
import { toast } from "@/lib/toastStore";
import { Button, Field, TextInput } from "@/components/Controls";
import { Dialog } from "@/components/Dialog";
import { DistroChip } from "@/components/DistroChip";
import { Popover } from "@/components/Popover";
import { FeedSources } from "@/components/FeedSources";
import { num, useT } from "@/i18n";

const PAGE = 100;
const CVE_RE = /^CVE-\d{4}-\d{4,7}$/;
/** Letzte Filter der CVE-Liste in diesem Tab (sessionStorage). */
const FILTER_KEY = "pw-cves-filters";
/** Ansicht "nur Watchlist": eine entfernte CVE bleibt so lange sichtbar (mit Rückgängig), dann blendet sie aus. */
const HIDE_WAIT_MS = 4000;
const FADE_MS = 150;

function dropFromCache(path: string, id: string) {
  const cur = cacheGet<CveListItem[]>(path);
  if (cur) cacheSet(path, cur.filter((x) => x.id !== id));
}

const LEGACY_SPLIT: Record<string, { debian: string; ubuntu: string }> = {
  debian_fixed_ubuntu_open: { debian: "fixed", ubuntu: "open" },
  ubuntu_fixed_debian_open: { debian: "open", ubuntu: "fixed" },
};
const fixParam = (v: string | null) => (v === "fixed" || v === "open" ? v : "");

function CveView() {
  const t = useT();
  const router = useRouter();
  const pathname = usePathname();
  const params = useSearchParams();
  const urlQ = params.get("q") ?? "";
  const onlyWatch = params.get("watchlist") === "1";
  const distro = ["debian", "ubuntu"].includes(params.get("distro") ?? "") ? (params.get("distro") as string) : "";
  // Alt-URLs mit `split=` werden auf die beiden Distro-Filter abgebildet.
  const splitRaw = params.get("split") ?? "";
  const legacy = LEGACY_SPLIT[splitRaw];
  const debianFix = fixParam(params.get("debian")) || legacy?.debian || "";
  const ubuntuFix = fixParam(params.get("ubuntu")) || legacy?.ubuntu || "";
  const affectsAll = parseAffectsAll(params.get("affects"));
  const sort = parseSort(params.get("sort"));
  const dir = params.get("dir") === "asc" ? "asc" : "desc";
  /** Klick auf eine Spaltenüberschrift: gleiche Spalte kehrt die Richtung um, eine andere startet absteigend. */
  function sortBy(key: string) {
    const p = new URLSearchParams(params.toString());
    if (key === sort) {
      if (dir === "desc") p.set("dir", "asc");
      else p.delete("dir");
    } else {
      p.delete("dir");
    }
    if (key === "hosts") p.delete("sort");
    else p.set("sort", key);
    router.replace(p.toString() ? `${pathname}?${p}` : pathname, { scroll: false });
  }
  const [qInput, setQInput] = useState(urlQ);
  const q = useDebounced(qInput, 150);
  // Neue Suche über die Adresse (Schnellsuche, Zurück, Wiederherstellen) übernehmen; die eigene, verzögert
  // geschriebene Suche nicht (sonst spränge das Feld beim Tippen auf einen älteren Stand zurück).
  const [seenQ, setSeenQ] = useState(urlQ);
  if (urlQ !== seenQ) {
    setSeenQ(urlQ);
    if (urlQ !== q.trim()) setQInput(urlQ);
  }
  // Suchtext in die Adresse: Neuladen, Zurück und geteilte Links behalten ihn (wie die übrigen Filter).
  useEffect(() => {
    const next = q.trim();
    if ((params.get("q") ?? "") === next) return;
    const p = new URLSearchParams(params.toString());
    if (next) p.set("q", next);
    else p.delete("q");
    router.replace(p.toString() ? `${pathname}?${p}` : pathname, { scroll: false });
  }, [q, params, pathname, router]);
  // Letzte Filter dieses Tabs merken: Wer über die Seitenleiste zurückkommt, sieht wieder dieselbe Auswahl.
  // „Alle zurücksetzen“ leert sie (leere Adresse wird gespeichert).
  const restored = useRef(false);
  useEffect(() => {
    const qs = params.toString();
    if (!restored.current) {
      restored.current = true;
      if (!qs) {
        let saved = "";
        try {
          saved = sessionStorage.getItem(FILTER_KEY) ?? "";
        } catch {
          /* Speicher gesperrt */
        }
        if (saved) {
          router.replace(`${pathname}?${saved}`, { scroll: false });
          return;
        }
      }
    }
    try {
      sessionStorage.setItem(FILTER_KEY, qs);
    } catch {
      /* Speicher gesperrt: Filter gelten dann nur bis zum Verlassen der Seite */
    }
  }, [params, pathname, router]);
  const [pendingIds, setPendingIds] = useState<ReadonlySet<string>>(new Set());
  const [watching, setWatching] = useState(false);
  const [watchKey, setWatchKey] = useState(0);
  const searchRef = useRef<HTMLInputElement>(null);

  // Query der Liste; `all` schaltet nur „betrifft alle Hosts“ um (Reihenfolge der Parameter bleibt gleich, damit der
  // Cache-Schlüssel der vorgeladenen Liste exakt dem späteren Abruf entspricht).
  const buildQs = (all: boolean) => {
    const o = new URLSearchParams({ limit: String(PAGE) });
    if (onlyWatch) o.set("watchlist", "true");
    if (q.trim()) o.set("q", q.trim());
    if (sort !== "hosts") o.set("sort", sort);
    if (all) o.set("affects", "all");
    if (dir === "asc") o.set("dir", "asc");
    if (distro) o.set("distro", distro);
    if (debianFix) o.set("debian", debianFix);
    if (ubuntuFix) o.set("ubuntu", ubuntuFix);
    return o;
  };
  const qs = buildQs(affectsAll);
  const [offset, setOffset] = useOffset(qs.toString());
  const listPath = `/cves?${qs}${offset ? `&offset=${offset}` : ""}`;
  // „Alle CVEs anzeigen“: die Liste aller Hosts wird schon im Hintergrund geladen, sobald die aktuelle da ist; der Klick
  // zeigt sie dann sofort aus dem Cache (statt erst nach der Serverabfrage ein Skeleton).
  const allPath = affectsAll ? null : `/cves?${buildQs(true)}`;
  // Hostnamen der Chips → Adresse der Host-Seite (die CVE-Liste liefert nur Namen; Hostnamen sind eindeutig).
  const hostList = useApi<Host[]>("/hosts", 60_000);
  const hostIds = useMemo(() => new Map((hostList.data ?? []).map((h) => [h.name, h.id] as const)), [hostList.data]);
  const cves = useApi<CveListItem[]>(listPath, 60_000, ["host_cve_status", "report_received"], undefined, { keepPrevious: true });
  const cvesReady = cves.data !== undefined && !cves.stale;
  useEffect(() => {
    if (cvesReady && allPath) prefetchApi(allPath);
  }, [cvesReady, allPath]);
  // Zählung „betrifft meine Hosts“ für die Kennzahlzeile (gleiche Filterlogik wie die Liste).
  const countQs = new URLSearchParams(qs);
  for (const k of ["limit", "sort", "dir"]) countQs.delete(k);
  const scopeCount = useApi<{ affecting: number; mine: number; all: number }>(`/cves/scope-count?${countQs}`, 60_000, ["host_cve_status", "report_received"], undefined, { keepPrevious: true });
  // Sofortige Rückmeldung beim Filtern: die bisherige Liste bleibt stehen und wird abgedunkelt, bis die neue da ist.
  const updating = cves.stale || qInput !== q;
  // Beim ersten Aufbau erscheinen zuerst 30 Zeilen, der Rest folgt in kleinen Schritten: kein langer Task, die Seite
  // reagiert sofort (100 Zeilen auf einmal waren ~100 ms Hauptthread).
  // Sofortige Reaktion auf einen Klick in der Kopfzeile: Solange die neu sortierte Liste vom Server noch unterwegs ist,
  // wird die vorhandene Liste lokal umsortiert (beobachtete CVEs bleiben oben). Die Serverantwort ersetzt sie danach.
  const sortedRows = (() => {
    const rows = cves.data ?? [];
    if (!cves.stale) return rows;
    const val = (c: CveListItem) =>
      sort === "level" ? c.level : sort === "hosts" ? affectedHosts(c) : Date.parse((sort === "updated" ? c.updated_at : c.published_at) ?? "") || 0;
    const sign = dir === "asc" ? 1 : -1;
    return [...rows].sort((a, b) => Number(b.watched) - Number(a.watched) || sign * (val(a) - val(b)) || (sort === "hosts" ? b.level - a.level : 0) || b.id.localeCompare(a.id));
  })();
  const loaded = cves.data?.length ?? 0;
  const [rendered, setRendered] = useState(30);
  useEffect(() => {
    if (rendered >= loaded) return;
    const timer = setTimeout(() => setRendered((n) => n + 35), 0);
    return () => clearTimeout(timer);
  }, [rendered, loaded]);

  // Zeilen, die in der Watchlist-Ansicht gerade entfernt wurden: "wait" = Hinweis sichtbar, "fade" = blendet aus.
  // Je Zeile ein eigener Timer; der Server speichert sofort, nur das Ausblenden ist verzögert.
  const [hiding, setHiding] = useState<ReadonlyMap<string, "wait" | "fade">>(new Map());
  const [announce, setAnnounce] = useState("");
  const pending = useRef(new Map<string, { path: string; timers: ReturnType<typeof setTimeout>[]; item?: CveListItem; index: number }>());

  function setHideState(id: string, state: "wait" | "fade" | null) {
    setHiding((m) => {
      const n = new Map(m);
      if (state) n.set(id, state);
      else n.delete(id);
      return n;
    });
  }
  function finishHide(id: string) {
    const p = pending.current.get(id);
    if (!p) return;
    p.timers.forEach(clearTimeout);
    pending.current.delete(id);
    dropFromCache(p.path, id);
    setHideState(id, null);
  }
  function cancelHide(id: string) {
    const p = pending.current.get(id);
    if (!p) return;
    p.timers.forEach(clearTimeout);
    pending.current.delete(id);
    setHideState(id, null);
  }
  function startHide(id: string, item: CveListItem) {
    const entry = { path: listPath, timers: [] as ReturnType<typeof setTimeout>[], item, index: cves.data?.findIndex((x) => x.id === id) ?? 0 };
    pending.current.set(id, entry);
    setHideState(id, "wait");
    entry.timers.push(
      setTimeout(() => {
        setHideState(id, "fade");
        entry.timers.push(setTimeout(() => finishHide(id), FADE_MS));
      }, HIDE_WAIT_MS),
    );
  }

  // Lädt ein Live-Ereignis die Liste neu, während eine Zeile noch mit "Rückgängig" sichtbar sein soll, setzen wir sie
  // an ihre Stelle zurück (der Server liefert sie nach dem Entfernen nicht mehr).
  useEffect(() => {
    const list = cves.data;
    if (!list || cves.stale) return;
    const missing = [...pending.current.entries()].filter(([id, p]) => p.path === listPath && p.item && !list.some((x) => x.id === id));
    if (missing.length === 0) return;
    const next = [...list];
    for (const [, p] of missing) next.splice(Math.min(Math.max(p.index, 0), next.length), 0, p.item!);
    cacheSet(listPath, next);
  }, [cves.data, cves.stale, listPath]);

  // Ansicht wechselt (Filter geändert) oder Seite wird verlassen: ausstehendes Ausblenden sofort abschließen.
  useEffect(() => {
    const map = pending.current;
    return () => {
      for (const [id, p] of map) {
        p.timers.forEach(clearTimeout);
        dropFromCache(p.path, id);
      }
      map.clear();
      setHiding(new Map());
    };
  }, [listPath]);
  const filtered = onlyWatch || affectsAll || q.trim() !== "" || distro !== "" || debianFix !== "" || ubuntuFix !== "";
  const deviations = filterDeviations({ affectsAll, distro, debianFix, ubuntuFix });
  const flashed = useFlash(
    cves.data,
    (c) => c.id,
    (c) => `${c.watched}|${c.hosts_vulnerable}|${c.hosts_fix_pending}|${c.hosts_unknown}|${c.updated_at}|${c.distros.map((d) => `${d.source}${d.release}${d.status}`).join(",")}`,
  );

  /** Filter stehen in der URL (teilbar, Zurück-Taste funktioniert). */
  function setParam(key: string, value: string | null) {
    const p = new URLSearchParams(params.toString());
    if (legacy) {
      p.delete("split");
      if (debianFix) p.set("debian", debianFix);
      if (ubuntuFix) p.set("ubuntu", ubuntuFix);
    }
    if (value) p.set(key, value);
    else p.delete(key);
    router.replace(p.toString() ? `${pathname}?${p}` : pathname, { scroll: false });
  }
  const setWatchFilter = (on: boolean) => setParam("watchlist", on ? "1" : null);

  /** Ersetzt nur die betroffene Zeile durch ihren frischen Stand (kein Neuladen der Liste). */
  async function refreshRow(id: string) {
    const rowQs = new URLSearchParams({ q: id, limit: "20" });
    const rows = await api.get<CveListItem[]>(`/cves?${rowQs}`);
    const fresh = rows.find((r) => r.id === id);
    if (fresh) cves.mutate((list) => list.map((x) => (x.id === id ? fresh : x)));
  }

  /** Optimistisch: der Stern springt sofort, die Anfrage läuft im Hintergrund, bei Fehler Rollback mit Hinweis. */
  async function toggle(c: CveListItem) {
    const want = !c.watched;
    if (pendingIds.has(c.id)) return;
    setPendingIds((s) => new Set(s).add(c.id));
    const hadHide = pending.current.has(c.id);
    cancelHide(c.id);
    cves.mutate((list) => list.map((x) => (x.id === c.id ? { ...x, watched: want } : x)));
    if (onlyWatch && !want) {
      startHide(c.id, { ...c, watched: false });
      setAnnounce(t("cves.list.removedAnnounce", { id: c.id }));
    } else if (want && hadHide) {
      setAnnounce(t("cves.list.keptAnnounce", { id: c.id }));
    }
    try {
      const what = t("cves.list.watchFailed", { id: c.id });
      if (want) await api.put(`/watchlist/${c.id}`, undefined, { what });
      else await api.del(`/watchlist/${c.id}`, { what });
      if (!(onlyWatch && !want)) await refreshRow(c.id).catch(() => undefined);
    } catch {
      if (onlyWatch && !want) cancelHide(c.id);
      cves.mutate((list) => list.map((x) => (x.id === c.id ? { ...x, watched: c.watched } : x)));
    } finally {
      setPendingIds((s) => {
        const n = new Set(s);
        n.delete(c.id);
        return n;
      });
    }
  }

  // Stabile Referenz für die memoisierten Zeilen; ruft immer die aktuelle toggle-Version auf.
  const toggleRef = useRef(toggle);
  useEffect(() => {
    toggleRef.current = toggle;
  });
  const onToggle = useCallback((c: CveListItem) => void toggleRef.current(c), []);

  /** Setzt eine CVE auf die Watchlist. Fehler meldet der API-Client als Toast; Rückgabe: ob es geklappt hat. */
  async function watchId(id: string, note?: string): Promise<boolean> {
    try {
      await api.put(`/watchlist/${id}`, note ? { note } : {}, { what: t("cves.list.addFailed") });
      toast.success(t("cves.list.added", { id }));
      await cves.reload();
      return true;
    } catch {
      return false;
    }
  }

  // „/“ springt ins Suchfeld (nicht, solange man schon in einem Eingabefeld tippt).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
      const el = e.target as HTMLElement | null;
      if (el && (el.closest("input, textarea, select, [contenteditable=true]") || el.closest("dialog"))) return;
      e.preventDefault();
      searchRef.current?.focus();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const stats = cves.data ? listStats(cves.data) : null;
  // Anzahl aller Treffer: die Liste selbst liefert nur ihre Seite.
  const total = scopeCount.data?.mine;
  const truncated = (total ?? 0) > PAGE && (scopeCount.data?.affecting ?? 0) > (stats?.affecting ?? 0);
  const chips: { key: string; label: string; remove: () => void }[] = [];
  // Leerer Standard („Meine Hosts“ ohne weitere Filter): freundlicher Hinweis statt „Keine passenden CVEs“.
  const noOtherFilter = !onlyWatch && q.trim() === "" && !distro && !debianFix && !ubuntuFix;
  const onlyMineEmpty = cves.data?.length === 0 && !affectsAll && noOtherFilter;
  // „Alle“ ohne weitere Filter und trotzdem leer: es gibt noch gar keine CVE-Daten.
  const noDataAtAll = cves.data?.length === 0 && affectsAll && noOtherFilter;
  if (distro) chips.push({ key: "distro", label: t("cves.list.chipDistro", { name: distro === "debian" ? "Debian" : "Ubuntu" }), remove: () => setParam("distro", null) });
  if (debianFix) chips.push({ key: "debian", label: `Debian: ${t(debianFix === "fixed" ? "cves.list.fixed" : "cves.list.open")}`, remove: () => setParam("debian", null) });
  if (ubuntuFix) chips.push({ key: "ubuntu", label: `Ubuntu: ${t(ubuntuFix === "fixed" ? "cves.list.fixed" : "cves.list.open")}`, remove: () => setParam("ubuntu", null) });
  if (affectsAll) chips.push({ key: "affects", label: t("cves.list.chipAffects"), remove: () => setParam("affects", null) });
  const resetAll = () => {
    setQInput("");
    router.replace(pathname, { scroll: false });
  };

  const qId = qInput.trim().toUpperCase();
  const suggest = CVE_RE.test(qId) && cves.data && !cves.stale && qInput.trim() === q.trim() && !cves.data.some((c) => c.id === qId) ? qId : null;
  const totalLabel = scopeCount.data ? scopeCount.data.all : null;
  const parts = stats ? statParts(stats) : [];
  // Suchfeld wie die Knöpfe der Leiste: 32 px, mobil 44 px (die Knöpfe kommen aus Controls.tsx).
  const SEARCH_H = "h-8 min-h-8 max-md:h-11 max-md:min-h-11";

  return (
    <>
      <PageHeader
        title={t("cves.list.title")}
        count={
          <span data-testid="affects-count">
            {scopeCount.data ? (
              <>
                {affectingShort(scopeCount.data.affecting)}
                {totalLabel !== null ? ` · ${t("cves.list.total", { n: num(totalLabel) })}` : ""}
              </>
            ) : (
              t("cves.list.counting")
            )}
          </span>
        }
        description={
          parts.length > 0 ? (
            <p className="m-0" aria-live="polite" data-testid="cve-stats">
              {parts.join(" · ")}
              {truncated ? <span className="text-fg3"> {t("cves.list.onPage")}</span> : null}
            </p>
          ) : (
            <span data-testid="cve-stats" className="hidden" />
          )
        }
      />
      <FeedSources />

      <section aria-labelledby="wl-h">
        <h2 id="wl-h" className="sr-only">
          {t("cves.list.listH")}
        </h2>
        <div className="sr-only" role="status" aria-live="polite">{announce}</div>

        {/* Werkzeugleiste: Suche, Filter, Watchlist-Stern, „+ CVE beobachten“; alle gleich hoch (32 px, mobil 44 px). */}
        <div id="cve-filters" role="search" aria-label={t("cves.list.searchFilter")} className="mb-2 flex flex-wrap items-center gap-2">
          <TextInput
            ref={searchRef}
            type="search"
            aria-label={t("cves.list.searchAria")}
            title={t("cves.list.shortcut")}
            value={qInput}
            onChange={(e) => setQInput(e.target.value)}
            placeholder={t("cves.list.searchPlaceholder")}
            className={`${SEARCH_H} min-w-0 basis-full md:basis-64 md:flex-1 md:max-w-xl`}
          />
          <Popover
            label={t("cves.list.filter")}
            width={300}
            trigger={(tg) => (
              <Button
                ref={tg.ref}
                className="min-w-0"
                aria-haspopup={tg["aria-haspopup"]}
                aria-expanded={tg["aria-expanded"]}
                aria-controls={tg["aria-controls"]}
                onClick={tg.toggle}
              >
                <NavIcon name="filter" />
                {t("cves.list.filter")}{deviations > 0 ? <span className="tabular-nums" aria-label={t("cves.list.activeAria", { n: deviations })}> {deviations}</span> : null}
              </Button>
            )}
          >
            {(close) => (
              <FilterPanel
                affectsAll={affectsAll}
                debianFix={debianFix}
                ubuntuFix={ubuntuFix}
                deviations={deviations}
                onChange={(k: string, v: string | null) => setParam(k, v)}
                onReset={() => {
                  const p = new URLSearchParams(params.toString());
                  for (const k of ["affects", "distro", "debian", "ubuntu", "split"]) p.delete(k);
                  router.replace(p.toString() ? `${pathname}?${p}` : pathname, { scroll: false });
                }}
                onClose={close}
              />
            )}
          </Popover>
          <Button
            size="icon"
            variant={onlyWatch ? "active" : "default"}
            aria-pressed={onlyWatch}
            aria-label={t("cves.list.onlyWatch")}
            title={onlyWatch ? t("cves.list.onlyWatchOn") : t("cves.list.onlyWatchShow")}
            onClick={() => setWatchFilter(!onlyWatch)}
          >
            <NavIcon name={onlyWatch ? "star-fill" : "star"} />
          </Button>
          <Button className="ml-auto min-w-0" onClick={() => { setWatchKey((k) => k + 1); setWatching(true); }}>
            <NavIcon name="plus" />
            {t("cves.list.watch")}
          </Button>
        </div>

        {chips.length > 0 ? (
          <ul aria-label={t("cves.list.activeFilters")} className="mb-2 flex flex-wrap items-center gap-2">
            {chips.map((c) => (
              <li key={c.key}>
                <button type="button" onClick={c.remove} aria-label={t("cves.list.removeChip", { label: c.label })} className="inline-flex min-h-7 items-center gap-1.5 rounded-sm border border-line bg-sunk px-2 text-xs text-fg hover:border-control max-md:min-h-11">
                  {c.label}
                  <NavIcon name="close" size={12} />
                </button>
              </li>
            ))}
            {chips.length > 1 ? (
              <li>
                <button type="button" onClick={resetAll} className="inline-flex min-h-7 items-center px-1 text-xs text-accent underline max-md:min-h-11">
                  {t("cves.list.resetAll")}
                </button>
              </li>
            ) : null}
          </ul>
        ) : null}
        {suggest ? (
          <p className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-fg2" data-testid="watch-suggest">
            {t("cves.list.notInList", { id: suggest })}
            <Button className="min-h-8 min-w-0" onClick={() => void watchId(suggest)}>
              <NavIcon name="star" />
              {t("cves.list.watchId", { id: suggest })}
            </Button>
          </p>
        ) : null}

        <WatchDialog key={watchKey} open={watching} onClose={() => setWatching(false)} onWatch={watchId} />

        {cves.error && (cves.stale || !cves.data) ? <ErrorNote message={cves.error} /> : null}
        {!cves.data || (cves.stale && cves.data.length === 0) ? (
          <TableSkeleton what="CVEs" />
        ) : (
          <Paged what={t("cves.list.title")} offset={offset} size={PAGE} total={total} updating={updating || scopeCount.stale} onChange={setOffset}>
              {cves.data.length === 0 ? (
              <Empty title={onlyMineEmpty ? t("cves.list.emptyMine") : noDataAtAll ? t("cves.list.emptyNoData") : filtered ? t("cves.list.emptyNoMatch") : t("cves.list.emptyNoData")}>
                {onlyMineEmpty ? (
                  <>
                    <span className="block">{t("cves.list.emptyMineText")}</span>
                    <span className="mt-2 flex flex-wrap justify-center gap-3">
                      <button type="button" onClick={() => setParam("affects", "all")} onPointerEnter={() => allPath && prefetchApi(allPath)} onFocus={() => allPath && prefetchApi(allPath)} className="text-accent underline max-md:min-h-11">
                        {t("cves.list.showAll")}
                      </button>
                    </span>
                  </>
                ) : filtered && !noDataAtAll ? (
                  <>
                    <span className="block">
                      {t("cves.list.activeList", { list: chips.length > 0 ? chips.map((c) => c.label).join(", ") : t("cves.list.none") })}
                    </span>
                    <span className="mt-2 flex flex-wrap justify-center gap-3">
                      <button type="button" onClick={resetAll} className="text-accent underline max-md:min-h-11">
                        {t("cves.list.resetFilter")}
                      </button>
                    </span>
                  </>
                ) : (
                  <>
                    {t("cves.list.noDataText")}
                  </>
                )}
              </Empty>
            ) : (
                <div className="@container/tbl max-xl:overflow-x-auto">
                  {/* 768–1023 px (Tablet): kleinere Mindestbreiten für Beschreibung und Hosts, damit nichts rechts abgeschnitten wird. */}
                  <table className="tbl stack dist md:[--tbl-min:44.5rem] md:max-lg:[--tbl-min:39.5rem] xl:[--tbl-min:52.5rem] wide:[--tbl-min:63.5rem]">
                    <caption>{t("cves.list.caption")}</caption>
                    <thead>
                      <tr>
                        <th scope="col" className="w-[3%] min-w-10"><span className="th-pad"><span className="sr-only">{t("cves.list.watchSr")}</span></span></th>
                        <SortTh className="w-[10%] min-w-36" label="CVE" hint={sort === "latest" ? (dir === "desc" ? t("cves.list.newestFirst") : t("cves.list.oldestFirst")) : t("cves.list.sortDate")} active={sort === "latest"} dir={dir} onClick={() => sortBy("latest")} />
                        <th scope="col" className="w-[24%] min-w-40 md:max-lg:min-w-32"><span className="th-pad">{t("cves.list.colDesc")}</span></th>
                        <th scope="col" className="w-[22%] min-w-40"><span className="th-pad">{t("cves.list.colDistros")}</span></th>
                        <SortTh className="w-[15%] min-w-52 md:max-lg:min-w-40" label={t("cves.list.colHosts")} hint={t("cves.list.sortHosts")} active={sort === "hosts"} dir={dir} onClick={() => sortBy("hosts")} />
                        <th scope="col" className="w-[8%] min-w-24 max-wide:hidden"><span className="th-pad">{t("cves.list.colPackages")}</span></th>
                        <SortTh label={t("cves.list.colLevel")} className="w-[6%] min-w-20 max-wide:hidden" active={sort === "level"} dir={dir} onClick={() => sortBy("level")} />
                        <SortTh label={t("cves.list.colUpdated")} className="w-[12%] min-w-28 md:max-xl:hidden" active={sort === "updated"} dir={dir} onClick={() => sortBy("updated")} />
                      </tr>
                    </thead>
                    <tbody>
                      {sortedRows.slice(0, rendered).map((c) => (
                        <CveRow
                          key={c.id}
                          c={c}
                          flash={flashed.has(c.id)}
                          hide={hiding.get(c.id)}
                          hostIds={hostIds}
                          onToggle={onToggle}
                        />
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
          </Paged>
        )}
        <p className="mt-4 text-xs text-fg3">
          {t("cves.list.footer")} (<Link href="/">{t("hosts.list.title")}</Link>).
        </p>
      </section>
    </>
  );
}

/** Eine Tabellenzeile. `memo`: Ein Stern-Klick oder ein Live-Update rendert nur die betroffene Zeile neu, nicht alle 100. */
const CveRow = memo(function CveRow({
  c,
  flash,
  hide,
  hostIds,
  onToggle,
}: {
  c: CveListItem;
  flash: boolean;
  hide: "wait" | "fade" | undefined;
  hostIds: ReadonlyMap<string, number>;
  onToggle: (c: CveListItem) => void;
}) {
  const t = useT();
  const [pop, setPop] = useState(false);
  const rowLink = useRowLink(`/cves/${c.id}`);
  return (
      <tr {...rowLink} data-flash={flash ? "" : undefined} data-watched={c.watched ? "" : undefined} data-leaving={hide === "fade" ? "" : undefined}>
        <td className="cell-star">
          <button
            type="button"
            className="star-btn"
            data-on={c.watched ? "" : undefined}
            data-pop={pop ? "" : undefined}
            onClick={() => {
              setPop(true);
              onToggle(c);
            }}
            onAnimationEnd={() => setPop(false)}
            aria-label={c.watched ? t("cves.list.unwatch") : t("cves.list.watchSr")}
            title={c.watched ? t("cves.list.unwatch") : t("cves.list.watchSr")}
          >
            <NavIcon name={c.watched ? "star-fill" : "star"} />
          </button>
        </td>
        <td className="cell-primary">
          <Link href={`/cves/${c.id}`} className="mono whitespace-nowrap font-medium" onPointerEnter={() => prefetchApi(`/cves/${c.id}`)} onFocus={() => prefetchApi(`/cves/${c.id}`)}>
            {c.id}
          </Link>
          {hide !== undefined ? (
            <div className="text-xs text-fg2">
              {t("cves.list.removed")}{" "}
              <button type="button" className="underline" onClick={() => onToggle(c)}>
                {t("cves.src.undo")}
              </button>
            </div>
          ) : null}
          {c.exploited ? <div className="text-xs font-semibold text-crit">{t("cves.list.exploited")}</div> : null}
          {c.level ? <div className="text-xs text-fg3 wide:hidden">{t("cves.list.levelOf", { n: c.level })}</div> : null}
        </td>
        <td className="stacked:order-0 stacked:flex-[1_0_100%]">
          {c.description ? <span className="line-clamp-2 max-w-[64rem] [contain:inline-size] stacked:[contain:none]">{c.description}</span> : <span className="text-fg3">{t("cves.list.notInFeeds")}</span>}
          {c.note ? <div className="text-xs text-accent">{t("cves.list.noteLabel", { note: c.note })}</div> : null}
        </td>
        <td className="cell-status tabular:max-w-0 stacked:flex-[1_0_100%]">
          <Distros c={c} />
        </td>
        <td data-label={t("cves.list.colHosts")} className="tabular:max-w-0">
          <HostChips c={c} ids={hostIds} />
        </td>
        <td className="max-wide:hidden">
          <PackagesCell c={c} />
        </td>
        <td className="mono max-wide:hidden" title={c.priority ?? undefined}>{c.level ? `${c.level}/10` : "–"}</td>
        <td data-label={t("cves.list.colUpdated")} className="md:max-xl:hidden">
          {c.updated_at ? (
            <time dateTime={c.updated_at} title={updatedTitle(c.updated_at, c.last_synced_at, absTime)}>
              {relTime(c.updated_at)}
            </time>
          ) : (
            <span className="text-fg3" title={updatedTitle(null, c.last_synced_at, absTime)}>
              {t("cves.list.unknown")}
            </span>
          )}
        </td>
      </tr>
  );
});

/** Chips der Releases, die auf Hosts laufen; weitere Releases lädt „+ n weitere“ bei Bedarf nach. */
function Distros({ c }: { c: CveListItem }) {
  const t = useT();
  const [more, setMore] = useState(false);
  if (c.distros.length === 0 && c.hidden_releases === 0) return <span className="text-fg3">{t("cves.list.noSourceData")}</span>;
  return (
    // Handy: Chips nebeneinander; „+ n weitere“ als Textlink (volle Trefferfläche, aber ohne schweren Rahmen-Kasten).
    <div className="flex flex-col items-start gap-1 max-md:flex-row max-md:flex-wrap max-md:items-center max-md:gap-x-3 max-md:gap-y-0">
      {c.distros.length === 0 ? <span className="text-fg3">{t("cves.list.noRelease")}</span> : null}
      {c.distros.map((d) => (
        <DistroChip key={`${d.source}/${d.release}`} d={d} />
      ))}
      {more ? <OtherReleases id={c.id} /> : null}
      {c.hidden_releases > 0 ? (
        <button type="button" aria-expanded={more} onClick={() => setMore(!more)} className="max-md:[--hit-x:0px] inline-flex h-(--chip-h) items-center justify-center gap-1.5 whitespace-nowrap rounded-xs border border-line bg-surface px-1.5 text-xs text-fg2 transition-[background-color] duration-(--dur-1) hover:bg-sunk active:bg-sunk max-md:h-auto max-md:min-h-11 max-md:border-0 max-md:bg-transparent max-md:px-0 max-md:text-accent max-md:underline max-md:hover:bg-transparent">
          {more ? t("cves.list.showLess") : t("cves.list.moreReleases", { n: c.hidden_releases })}
          <span className="sr-only"> {t("cves.list.forId", { id: c.id })}</span>
        </button>
      ) : null}
    </div>
  );
}

/** Lädt erst beim Aufklappen die Detaildaten, damit nicht jede der 100 Zeilen einen eigenen Abruf-Hook trägt. */
function OtherReleases({ id }: { id: string }) {
  const detail = useApi<CveDetail>(`/cves/${id}`);
  const others = detail.data?.distros.filter((d) => !d.mine) ?? [];
  return (
    <>
      {others.map((d) => (
        <DistroChip key={`${d.source}/${d.release}`} d={d} />
      ))}
      {detail.error ? <span className="text-crit">{detail.error}</span> : null}
    </>
  );
}

/** Quell-Pakete der Chips ohne Wiederholung (z. B. „linux“). */
function PackagesCell({ c }: { c: CveListItem }) {
  const pk = [...new Set(c.distros.map((d) => d.package))];
  if (pk.length === 0) return <span className="text-fg3">–</span>;
  return <span className="mono text-xs" title={pk.join(", ")}>{pk.slice(0, 2).join(", ")}{pk.length > 2 ? ` +${pk.length - 2}` : ""}</span>;
}

/**
 * Spalte „Hosts“: nur Hostnamen als Chips, jeder ein Link zur Host-Seite. Das Symbol vor dem Namen zeigt den Zustand
 * (Form und Farbe, dazu Tooltip und aria-label). Höchstens 3 Chips in einer Zeile, der Rest steht hinter „+N“ im Popover.
 * Die Namen kommen aus der CVE-Liste, die Adresse aus der Hostliste.
 */
function HostChips({ c, ids }: { c: CveListItem; ids: ReadonlyMap<string, number> }) {
  const t = useT();
  const { names, more } = hostChips(c, 3);
  const all = c.affected_hosts ?? [];
  const state = hostState(c);
  if (names.length === 0 && more === 0) {
    // Keine Namen (nur „unbekannt“ oder gar nichts): Symbol mit Zahl statt Text, zugänglich benannt.
    if (c.hosts_unknown === 0) return <span className="text-fg3" aria-label={t("cves.list.noAffected")}>–</span>;
    const text = t(c.hosts_unknown === 1 ? "cves.list.unknownOne" : "cves.list.unknownMany", { n: c.hosts_unknown });
    return (
      <span className="inline-flex items-center gap-1 text-unknown" title={text} aria-label={text}>
        <Icon name="unknown" size={12} />
        <span className="text-xs tabular-nums">{c.hosts_unknown}</span>
      </span>
    );
  }
  const chip = "inline-flex h-(--chip-h) max-w-[min(8rem,100%)] items-center gap-1 rounded-xs border border-line bg-sunk px-1.5 text-xs no-underline hover:border-accent hover:text-accent max-md:min-h-11 max-md:max-w-[min(7rem,100%)] max-md:px-2";
  const hostLink = (n: string, cls: string) => {
    const id = ids.get(n);
    const label = `${n}: ${state ? state.text : t("cves.list.affected")}`;
    const inner = (
      <>
        {state ? (
          <span className={state.tone}>
            <Icon name={state.icon} size={12} />
          </span>
        ) : null}
        <span className="truncate">{n}</span>
      </>
    );
    return id === undefined ? (
      <span className={cls} title={label} aria-label={label}>
        {inner}
      </span>
    ) : (
      <Link href={`/hosts/${id}`} className={cls} title={label} aria-label={label}>
        {inner}
      </Link>
    );
  };
  const rest = affectedHosts(c) - all.length;
  return (
    <ul className="m-0 flex min-w-0 list-none flex-nowrap items-center gap-1 p-0" aria-label={t("cves.list.affectedHosts")}>
      {names.map((n) => (
        <li key={n} className="min-w-0">{hostLink(n, chip)}</li>
      ))}
      {all.length > names.length || more > 0 ? (
        <li>
          <Popover
            label={t("cves.list.allAffected", { id: c.id })}
            width={240}
            trigger={(tg) => (
              <button
                type="button"
                data-hit="none"
                ref={tg.ref}
                aria-haspopup={tg["aria-haspopup"]}
                aria-expanded={tg["aria-expanded"]}
                aria-controls={tg["aria-controls"]}
                title={t("cves.list.showMoreHosts", { n: more })}
                onClick={tg.toggle}
                className="inline-flex h-(--chip-h) min-h-6 min-w-6 shrink-0 whitespace-nowrap items-center justify-center rounded-xs px-1.5 text-xs text-fg2 hover:text-fg max-md:min-h-11 max-md:min-w-11 max-md:px-3"
              >
                +{more}
                <span className="sr-only"> {t("cves.list.moreHosts")}</span>
              </button>
            )}
          >
            <ul className="m-0 flex list-none flex-col gap-1 p-0 text-xs">
              {all.map((n) => (
                <li key={n}>{hostLink(n, "inline-flex min-h-7 items-center gap-1.5 text-sm no-underline hover:underline max-md:min-h-11")}</li>
              ))}
              {rest > 0 ? <li className="text-fg3">{t("cves.list.andMore", { n: rest })}</li> : null}
            </ul>
          </Popover>
        </li>
      ) : null}
    </ul>
  );
}

export default function CvesPage() {
  return (
    <Suspense fallback={<TableSkeleton what="CVEs" />}>
      <CveView />
    </Suspense>
  );
}

/** Spaltenüberschrift mit Sortierung: Pfeil zeigt die Richtung der aktiven Spalte. */
function SortTh({ label, hint, active, dir, onClick, className }: { label: string; hint?: string; active: boolean; dir: "asc" | "desc"; onClick: () => void; className?: string }) {
  return (
    <th scope="col" className={className} aria-sort={active ? (dir === "asc" ? "ascending" : "descending") : undefined}>
      <span className="th-pad">
        <button type="button" onClick={onClick} className="inline-flex min-h-7 items-center gap-1 font-semibold max-md:min-h-11">
          {label}
          {/* ↑ = höchster Wert / neuestes zuerst, ↓ = niedrigster / ältestes zuerst; inaktive Spalten zeigen den Pfeil blass */}
          <span aria-hidden="true" className={`inline-block w-3 text-center ${active ? "" : "text-fg3"}`}>{active && dir === "asc" ? "↓" : "↑"}</span>
          {hint ? <span className="sr-only">{hint}</span> : null}
        </button>
      </span>
    </th>
  );
}

type Choice = { value: string; label: string };

/** Eine Gruppe aus Schaltflächen, von denen genau eine gilt (Radiogruppe). Änderungen wirken sofort. */
function Segmented({ label, value, options, onPick }: { label: string; value: string; options: Choice[]; onPick: (v: string) => void }) {
  return (
    <div role="radiogroup" aria-label={label} className="flex flex-col gap-1">
      <span className="text-xs font-semibold text-fg2">{label}</span>
      <div className="inline-flex overflow-hidden rounded-[3px] border border-control">
        {options.map((o) => {
          const on = o.value === value;
          return (
            <button
              key={o.value}
              type="button"
              role="radio"
              aria-checked={on}
              onClick={() => onPick(o.value)}
              className={`min-h-9 flex-1 px-3 text-sm max-md:min-h-11 ${on ? "bg-accent-soft font-semibold text-accent" : "bg-surface text-fg hover:bg-sunk"}`}
            >
              {o.label}
            </button>
          );
        })}
      </div>
    </div>
  );
}

/** Inhalt des Filter-Popovers: Betrifft, Debian, Ubuntu. Die Auswahl gilt sofort (URL), „Fertig“ schließt nur. */
function FilterPanel({
  affectsAll,
  debianFix,
  ubuntuFix,
  deviations,
  onChange,
  onReset,
  onClose,
}: {
  affectsAll: boolean;
  debianFix: string;
  ubuntuFix: string;
  deviations: number;
  onChange: (key: string, value: string | null) => void;
  onReset: () => void;
  onClose: () => void;
}) {
  const t = useT();
  const fix: Choice[] = [
    { value: "", label: t("cves.list.any") },
    { value: "fixed", label: t("cves.list.fixed") },
    { value: "open", label: t("cves.list.open") },
  ];
  return (
    <div className="flex flex-col gap-3 p-3">
      <Segmented
        label={t("cves.list.affects")}
        value={affectsAll ? "all" : ""}
        options={[{ value: "", label: t("cves.list.myHosts") }, { value: "all", label: t("cves.list.all") }]}
        onPick={(v) => onChange("affects", v || null)}
      />
      <Segmented label="Debian" value={debianFix} options={fix} onPick={(v) => onChange("debian", v || null)} />
      <Segmented label="Ubuntu" value={ubuntuFix} options={fix} onPick={(v) => onChange("ubuntu", v || null)} />
      <p className="m-0 text-xs text-fg3">{t("cves.list.filterNote")}</p>
      <div className="flex justify-end gap-2">
        <Button className="min-w-0" onClick={onReset} disabled={deviations === 0}>
          {t("cves.list.reset")}
        </Button>
        <Button variant="primary" className="min-w-0" onClick={onClose}>
          {t("cves.list.done")}
        </Button>
      </div>
    </div>
  );
}

/** Kleiner Dialog „CVE beobachten“: Formatprüfung, Duplikat-Hinweis, Fehler am Feld, Erfolg als Toast. */
function WatchDialog({ open, onClose, onWatch }: { open: boolean; onClose: () => void; onWatch: (id: string, note?: string) => Promise<boolean> }) {
  const t = useT();
  const [id, setId] = useState("");
  const [note, setNote] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const v = id.trim().toUpperCase();
    if (!CVE_RE.test(v)) {
      setErr(t("cves.list.formatErr"));
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      const rows = await api.get<CveListItem[]>(`/cves?${new URLSearchParams({ q: v, affects: "all", limit: "20" })}`);
      if (rows.find((r) => r.id === v)?.watched) {
        setErr(t("cves.list.already", { id: v }));
        return;
      }
      if (await onWatch(v, note.trim() || undefined)) onClose();
      else setErr(t("cves.list.notAdded", { id: v }));
    } catch {
      setErr(t("cves.list.checkFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} title={t("cves.list.watch")} onClose={onClose}>
      <form onSubmit={submit} noValidate className="flex flex-col gap-3">
        <Field label={t("cves.list.cveId")}>
          <TextInput
            value={id}
            onChange={(e) => {
              setId(e.target.value);
              setErr(null);
            }}
            placeholder="CVE-2024-1086"
            autoComplete="off"
            spellCheck={false}
            aria-invalid={err ? true : undefined}
            aria-describedby={err ? "watch-err" : undefined}
            autoFocus
          />
        </Field>
        {err ? (
          <p id="watch-err" role="alert" className="m-0 text-xs text-crit">
            {err}
          </p>
        ) : null}
        <Field label={t("cves.list.noteOptional")}>
          <TextInput value={note} onChange={(e) => setNote(e.target.value)} maxLength={500} />
        </Field>
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button type="submit" variant="primary" busy={busy}>
            {t("cves.list.watchBtn")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
