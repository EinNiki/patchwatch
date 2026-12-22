"use client";

import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type RefObject } from "react";
import { Link } from "@/components/Link";
import { usePathname } from "next/navigation";
import { useApi } from "@/lib/useApi";
import { CHANNELS } from "@/lib/channels";
import { useLiveState } from "@/lib/live";
import { useStoredFlag } from "@/lib/useStoredFlag";
import { grafanaBase, useGrafana } from "@/lib/grafana";
import type { Feed, ChannelView, Host, NotificationsResponse } from "@/lib/types";
import { HOST_STATUS } from "@/lib/status";
import { useLiveEvents } from "@/lib/live";
import { Avatar } from "./Avatar";
import { useAuth } from "./AuthProvider";
import { feedSummary } from "./FeedStatus";
import { useAreas, type Areas } from "@/lib/areas";
import { tr, useT } from "@/i18n";
import type { Key } from "@/i18n/de";
import { translateServer } from "@/i18n/serverMessages";
import { Icon, Logo, NavIcon, type NavIconName } from "./Icons";
import { AlertsBell } from "./AlertsBell";
import { CommandPalette, usePaletteShortcut, useShortcutLabel, type PaletteLink } from "./CommandPalette";
import { ThemeSegment, setTheme } from "./Switches";
import { useDarkMode } from "@/lib/useDarkMode";

interface Item {
  href: string;
  label: Key;
  icon: NavIconName;
  /** Pfadpräfixe, bei denen der Eintrag aktiv ist. */
  match: (p: string) => boolean;
  /** Recht, das der Eintrag voraussetzt (fehlt es, erscheint er nicht; der Server prüft trotzdem). */
  needs?: string;
  /** Überschrift einer festen Gruppe (ohne Einklappen) vor diesem Eintrag; in der schmalen Leiste nur eine Trennlinie. */
  heading?: Key;
}

const AREA_OF: Record<string, keyof Areas> = { "/software": "software", "/checks": "monitoring", "/graphs": "monitoring", "/dashboards": "monitoring" };
const areaVisible = (href: string, a: Areas) => { const k = AREA_OF[href]; return !k || a[k]; };

const NAV: Item[] = [
  { href: "/", label: "nav.hosts", icon: "hosts", match: (p) => p === "/" || p.startsWith("/hosts") },
  { href: "/cves", label: "nav.cves", icon: "cves", match: (p) => p.startsWith("/cves"), heading: "nav.group.security" },
  { href: "/software", label: "nav.software", icon: "software", match: (p) => p.startsWith("/software"), needs: "hosts.read" },
  { href: "/containers", label: "nav.containers", icon: "containers", match: (p) => p.startsWith("/containers"), needs: "containers.read" },
  { href: "/checks", label: "nav.checks", icon: "checks", match: (p) => p.startsWith("/checks"), needs: "monitoring.read", heading: "nav.group.monitoring" },
  { href: "/dashboards", label: "nav.grafana", icon: "graph", match: (p) => p.startsWith("/dashboards"), needs: "monitoring.read" },
  { href: "/agents", label: "nav.agents", icon: "agents", match: (p) => p.startsWith("/agents"), heading: "nav.group.admin" },
  { href: "/users", label: "nav.users", icon: "users", match: (p) => p.startsWith("/users"), needs: "users.manage" },
  { href: "/notifications", label: "nav.notifications", icon: "send", match: (p) => p.startsWith("/notifications") },
  { href: "/settings", label: "nav.settings", icon: "settings", match: (p) => p.startsWith("/settings") },
];

function pageName(pathname: string, t: (k: Key) => string): string {
  if (pathname.startsWith("/notifications/")) {
    const kind = pathname.split("/")[2];
    return CHANNELS.find((c) => c.kind === kind)?.label ?? t("nav.notifications");
  }
  const item = NAV.find((n) => n.match(pathname));
  return item ? t(item.label) : "patchwatch";
}

/** Zustand eines Kanals für die Seitenleiste: Symbol plus Text, nie nur Farbe. */
function channelState(ch: ChannelView | undefined): { icon: "ok" | "warn" | "pending"; tone: string; text: string } | null {
  if (!ch) return null;
  if (ch.last_error) return { icon: "warn", tone: "text-warn", text: tr("shell.channel.error", { msg: translateServer(ch.last_error) }) };
  if (ch.enabled) return { icon: "ok", tone: "text-ok", text: tr("shell.channel.on") };
  return { icon: "pending", tone: "text-fg3", text: tr("shell.channel.off") };
}

/** Beschriftung: blendet beim Einklappen in 120 ms aus (bleibt für Screenreader und Tooltips erhalten). */
const LABEL = "min-w-0 flex-1 truncate transition-opacity duration-(--dur-1) ease-(--ease-out) motion-reduce:transition-none rail:opacity-0";
/** Symbolfläche: feste Breite, damit das Symbol in beiden Zuständen an derselben Stelle (Mitte der Rail) steht. */
const ICON = "grid size-5 shrink-0 place-items-center";
/**
 * Gemeinsames Zeilenraster der Seitenleiste (Navigation und Fußbereich): 36 px hoch (mobil 44 px), Symbolspalte 20 px,
 * Text beginnt in jeder Zeile am selben x. Die Fußzeilen teilen sich außerdem eine Schrift (13 px, Gewicht 500, gedämpft).
 */
const FOOT_TEXT = "text-[0.8125rem] font-medium leading-5 text-fg2";

function FeedStrip() {
  const { data } = useApi<Feed[]>("/feeds", 60_000);
  const s = feedSummary(data);
  const t = useT();
  if (!s) return null;
  return (
    <Link
      href="/cves#feeds"
      className={`${rowBase} ${FOOT_TEXT} hover:bg-sunk hover:text-fg`}
      title={t("feeds.title")}
    >
      <span className={`${ICON} ${s.ok ? "text-ok" : s.info.tone === "warn" ? "text-warn" : "text-unknown"}`}>
        <Icon name={s.info.icon} size={16} />
      </span>
      <span className={LABEL}>{s.label}</span>
    </Link>
  );
}

function LiveIndicator() {
  const state = useLiveState();
  const t = useT();
  const text = state === "live" ? t("live.live") : state === "connecting" ? t("live.connecting") : t("live.lost");
  return (
    <p className={`${rowBase} ${FOOT_TEXT}`} role="status" title={text}>
      <span className={ICON}>
        {/* Punkt in derselben 16-px-Fläche wie die Symbole, damit Zustandswechsel nichts verschieben. */}
        <span aria-hidden="true" className="grid size-4 place-items-center">
          <span className={`block size-2 rounded-full ${state === "live" ? "bg-ok" : "border border-fg3"}`} />
        </span>
      </span>
      <span className={LABEL}>{text}</span>
    </p>
  );
}

/** Tooltip der Icon-Rail: sichtbar bei Hover und Tastaturfokus, der Name steht zusätzlich als Text im Link. */
function RailTip({ children }: { children: React.ReactNode }) {
  return (
    <span
      aria-hidden="true"
      className="pointer-events-none absolute left-full top-1/2 z-(--z-overlay) ml-2 hidden -translate-y-1/2 whitespace-nowrap rounded-sm border border-line bg-surface px-2 py-1 text-xs font-normal text-fg opacity-0 shadow-(--shadow-float) transition-opacity duration-(--dur-1) ease-(--ease-out) group-focus-within/item:opacity-100 group-hover/item:opacity-100 rail:block"
    >
      {children}
    </span>
  );
}

/** Zählerplakette: bei breiter Leiste rechts in der Zeile, in der Rail als Punkt am Symbol. Der Text steht auch für Screenreader da. */
function Badge({ count, tone, what, corner }: { count: number; tone: "crit" | "warn"; what: string; corner?: boolean }) {
  if (count <= 0) return null;
  return (
    <span
      className={`pointer-events-none absolute rail:left-[24px] rail:right-auto rail:top-1 rail:translate-y-0 ${corner ? "left-[24px] top-1" : "right-3 top-1/2 -translate-y-1/2"}`}
    >
      <span
        aria-hidden="true"
        className={`inline-flex h-4 min-w-4 items-center justify-center rounded-full px-1 text-[0.6875rem] font-semibold leading-none text-surface ${tone === "crit" ? "bg-crit" : "bg-warn"}`}
      >
        {count > 99 ? "99+" : count}
      </span>
      <span className="sr-only">{`, ${count} ${what}`}</span>
    </span>
  );
}

const rowBase =
  "relative flex min-h-9 items-center gap-2.5 overflow-hidden whitespace-nowrap rounded-sm border-l-2 border-transparent px-2 no-underline max-md:min-h-11";
/** Der Hintergrund der aktiven Zeile ist die gleitende Fläche (GlideSurface), nicht die Zeile selbst. */
const rowState = (active: boolean) => (active ? "font-semibold text-fg" : "text-fg2 hover:bg-sunk hover:text-fg");

/**
 * Gleitende Fläche hinter der aktiven Zeile. Nur `transform` wird animiert (200 ms); Breite und Höhe folgen dem Layout ohne
 * Übergang. Neu gemessen wird beim Seitenwechsel (mit Übergang) und bei jeder Größenänderung der Leiste (ohne Übergang),
 * damit sie beim Einklappen und beim Aufklappen der Gruppe nicht hinterherhinkt.
 */
function placeSurface(n: HTMLElement, el: HTMLElement, animate: boolean) {
  const a = n.querySelector<HTMLElement>('a[aria-current="page"]');
  const nr = n.getBoundingClientRect();
  const ar = a?.getBoundingClientRect();
  if (!animate) el.style.transition = "none";
  // Liegt die aktive Zeile in einer zugeklappten Gruppe (inert), gibt es keine Markierung.
  if (!a || !ar || ar.width === 0 || nr.width === 0 || a.closest("[inert]")) {
    el.style.opacity = "0";
  } else {
    el.style.opacity = "1";
    el.style.width = `${ar.width}px`;
    el.style.height = `${ar.height}px`;
    el.style.transform = `translate(${ar.left - nr.left}px, ${ar.top - nr.top}px)`;
  }
  if (!animate) {
    // Stil jetzt ohne Übergang festschreiben (erzwungenes Layout), danach die Klassen-Übergänge wieder freigeben.
    void el.offsetWidth;
    el.style.transition = "";
  }
}

function useGlide(nav: RefObject<HTMLElement | null>, surface: RefObject<HTMLElement | null>, key: string) {
  const first = useRef(true);
  useLayoutEffect(() => {
    const n = nav.current;
    const el = surface.current;
    if (!n || !el) return;
    placeSurface(n, el, !first.current);
    first.current = false;
    // Der erste Aufruf des Beobachters kommt sofort nach observe() und würde das Gleiten abbrechen: überspringen.
    let initial = true;
    const ro = new ResizeObserver(() => {
      if (initial) {
        initial = false;
        return;
      }
      placeSurface(n, el, false);
    });
    ro.observe(n);
    return () => ro.disconnect();
  }, [nav, surface, key]);
}

/** Menüpunkte, die dieser Benutzer sieht (Rechte, eingeschaltete Bereiche, Grafana nur wenn eingerichtet). */
function useVisibleNav(): Item[] {
  const { me } = useAuth();
  const grafana = grafanaBase(useGrafana().data);
  const { areas } = useAreas();
  return NAV.filter((n) => (!n.needs || (me.permissions ?? []).includes(n.needs)) && (n.href !== "/dashboards" || grafana) && areaVisible(n.href, areas));
}

/**
 * Suche (öffnet die Suche, Strg+K): breit ein ruhiges Feld über die ganze Breite mit Tastenkürzel. In der Rail nur das
 * Symbol und darunter die Glocke (breit sitzt die Glocke im Kopf der Leiste).
 */
function Tools({ onSearch }: { onSearch: () => void }) {
  const t = useT();
  const key = useShortcutLabel();
  return (
    <div className="mb-3 px-2 rail:flex rail:flex-col rail:items-center rail:gap-1">
      <div className="group/item relative">
        <button
          type="button"
          onClick={onSearch}
          aria-label={t("shell.search.open")}
          aria-keyshortcuts="Control+K Meta+K"
          className="flex h-9 w-full items-center gap-2 rounded-md border border-line bg-sunk/60 px-2.5 text-[0.8125rem] text-fg3 transition-colors duration-(--dur-1) hover:border-control hover:text-fg2 max-md:h-11 rail:size-9 rail:justify-center rail:border-transparent rail:bg-transparent rail:px-0 rail:hover:bg-sunk"
        >
          <NavIcon name="search" />
          <span className="min-w-0 flex-1 truncate text-left rail:hidden">{t("shell.search.label")}</span>
          <kbd aria-hidden="true" className="rounded-xs border border-line bg-surface px-1.5 py-px font-sans text-[0.6875rem] leading-4 text-fg3 rail:hidden max-md:hidden">{key}</kbd>
        </button>
        <RailTip>{`${t("shell.search.label")} (${key})`}</RailTip>
      </div>
      <div className="hidden rail:block">
        <AlertsBell />
      </div>
    </div>
  );
}

/** Darstellung Hell/Dunkel: breit als Segmentschalter mit Überschrift, in der Rail ein Symbolknopf (zeigt das Ziel). */
function Appearance() {
  const t = useT();
  const dark = useDarkMode();
  return (
    <div className="mb-2 px-2">
      <p className="m-0 mb-1.5 px-3 text-xs font-semibold uppercase tracking-wide text-fg3 rail:hidden">{t("shell.theme.title")}</p>
      <div className="rail:hidden">
        <ThemeSegment />
      </div>
      <div className="group/item relative hidden rail:block">
        <button
          type="button"
          onClick={() => setTheme(dark ? "light" : "dark")}
          aria-label={dark ? t("common.themeToLight") : t("common.themeToDark")}
          className={`${rowBase} ${FOOT_TEXT} w-full hover:bg-sunk hover:text-fg`}
        >
          <span className={ICON}>
            <NavIcon name={dark ? "sun" : "moon"} />
          </span>
        </button>
        <RailTip>{dark ? t("common.themeToLight") : t("common.themeToDark")}</RailTip>
      </div>
    </div>
  );
}

function NavLinks({ pathname }: { pathname: string }) {
  const t = useT();
  const subId = useId();
  const nav = useRef<HTMLElement>(null);
  const surface = useRef<HTMLSpanElement>(null);
  // Auf-/Zu-Zustand der Gruppe bleibt über Seitenwechsel und Neuladen erhalten; ohne gespeicherte Wahl ist sie auf Unterseiten offen.
  const [stored, setStored] = useStoredFlag("pw-nav:notifications");
  const onSub = pathname.startsWith("/notifications/");
  const expanded = typeof stored === "boolean" ? stored : onSub;
  // Wer eine Kanalseite öffnet (auch aus der Übersicht), sieht den Kanal in der Leiste: Gruppe klappt dann auf. Sonst läge die Markierung auf der zugeklappten Zeile und träfe „Einstellungen“.
  useEffect(() => {
    if (onSub && stored === false) setStored(true);
  }, [onSub, stored, setStored]);
  // Der Menüpunkt „Grafana“ erscheint nur, wenn Grafana eingestellt ist (useVisibleNav).
  const visible = useVisibleNav();
  const channels = useApi<NotificationsResponse>("/notifications", 60_000).data?.channels;
  const hosts = useApi<Host[]>("/hosts", 60_000);
  useLiveEvents(["host_status", "report_received"], () => void hosts.reload());
  // Zähler: Hosts mit kritischem Stand (verwundbar / Sicherheitsupdates offen) und Kanäle mit Fehler.
  const critical = hosts.data?.filter((h) => HOST_STATUS[h.status]?.tone === "crit").length ?? 0;
  const failing = channels?.filter((c) => c.last_error).length ?? 0;
  useGlide(nav, surface, `${pathname}|${expanded}`);

  return (
    <nav ref={nav} aria-label={t("shell.nav.main")} className="relative isolate flex flex-col gap-0.5 px-2">
      <span
        ref={surface}
        aria-hidden="true"
        data-glide
        className="pointer-events-none absolute left-0 top-0 -z-10 rounded-sm border-l-2 border-accent bg-sunk opacity-0 transition-[transform,opacity] duration-(--glide-dur) ease-(--ease-out) motion-reduce:transition-none"
      />
      {visible.map((n) => {
        const active = n.match(pathname);
        const exactNotifications = n.href === "/notifications" && pathname === "/notifications";
        const isGroup = n.href === "/notifications";
        return (
          <div key={n.href}>
            {n.heading ? (
              <>
                <p className="mt-3 px-3 pb-1 text-xs font-semibold uppercase tracking-wide text-fg3 rail:hidden">{t(n.heading)}</p>
                <hr aria-hidden="true" className="my-2 hidden border-line rail:block" />
              </>
            ) : null}
            <div className="group/item relative">
              <Link
                href={n.href}
                aria-current={exactNotifications || (active && !isGroup) ? "page" : undefined}
                // Klick auf „Benachrichtigungen“ klappt die Kanäle auf; ein zweiter Klick auf der Übersicht klappt sie zu.
                onClick={isGroup ? () => setStored(pathname === "/notifications" ? !expanded : true) : undefined}
                className={`${rowBase} font-semibold ${rowState(active && !(isGroup && onSub))} ${isGroup ? "pr-9 rail:pr-3" : ""} ${isGroup && onSub ? "text-fg" : ""} `}
              >
                <span className={ICON}>
                  <NavIcon name={n.icon} />
                </span>
                <span className={LABEL}>{t(n.label)}</span>
              </Link>
              {n.href === "/" ? <Badge count={critical} tone="crit" what={t("shell.badge.critical")} /> : null}
              {isGroup ? <Badge count={failing} tone="warn" what={t("shell.badge.channelErrors")} corner /> : null}
              <RailTip>{t(n.label)}</RailTip>
              {isGroup ? (
                <button
                  type="button"
                  data-hit-overlay=""
                  aria-expanded={expanded}
                  aria-controls={subId}
                  aria-label={`${t(n.label)}: ${expanded ? t("shell.channels.hide") : t("shell.channels.show")}`}
                  onClick={() => setStored(!expanded)}
                  className="absolute inset-y-0 right-0 inline-flex min-w-9 items-center justify-center rounded-r-sm text-fg3 hover:text-fg max-md:min-w-11 rail:hidden"
                >
                  <span className={`transition-transform duration-(--dur-2) ease-(--ease-out) ${expanded ? "rotate-180" : ""}`}>
                    <NavIcon name="chevron" />
                  </span>
                </button>
              ) : null}
            </div>
            {isGroup ? (
              <>
                {/* grid-template-rows 0fr -> 1fr: Höhe animiert ohne feste Maße; die Seitenleiste ist fixiert, der Inhalt springt nicht. */}
                <div
                  id={subId}
                  className={`grid transition-[grid-template-rows,opacity] duration-(--dur-2) ease-(--ease-out) rail:hidden ${
                    expanded ? "grid-rows-[1fr] opacity-100" : "grid-rows-[0fr] opacity-0"
                  }`}
                >
                  {/* Führungslinie unter dem Symbol der Gruppe verbindet die Kanäle optisch mit ihr. */}
                  <ul
                    inert={!expanded}
                    className="relative flex min-h-0 flex-col gap-px overflow-hidden before:absolute before:inset-y-1 before:left-[19px] before:w-px before:bg-line"
                  >
                    {CHANNELS.map((c) => {
                      const href = `/notifications/${c.kind}`;
                      const here = pathname === href;
                      const st = channelState(channels?.find((x) => x.kind === c.kind));
                      return (
                        <li key={c.kind}>
                          <Link
                            href={href}
                            aria-current={here ? "page" : undefined}
                            aria-label={st ? `${c.label}: ${st.text}` : undefined}
                            title={st ? `${c.label}: ${st.text}` : undefined}
                            className={`flex min-h-9 items-center gap-2 rounded-sm border-l-2 border-transparent py-1 pl-10 pr-3 no-underline max-md:min-h-11 ${rowState(here)}`}
                          >
                            <span className="min-w-0 flex-1 truncate">{c.label}</span>
                            {st ? (
                              <span aria-hidden="true" className={st.tone}>
                                <Icon name={st.icon} size={16} />
                              </span>
                            ) : null}
                          </Link>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              </>
            ) : null}
          </div>
        );
      })}
    </nav>
  );
}

function SidebarBody({ pathname, collapse, onSearch }: { pathname: string; collapse?: { collapsed: boolean; toggle: () => void }; onSearch: () => void }) {
  const t = useT();
  const { me, logout } = useAuth();
  const expandBtn = useRef<HTMLButtonElement>(null);
  const hideBtn = useRef<HTMLButtonElement>(null);
  const moved = useRef(false);

  // Nach dem Umschalten bleibt der Fokus auf dem Bedienelement, das jetzt sichtbar ist (das andere ist ausgeblendet).
  useEffect(() => {
    if (!collapse || !moved.current) return;
    (collapse.collapsed ? expandBtn : hideBtn).current?.focus();
  }, [collapse, collapse?.collapsed]);
  const toggle = () => {
    moved.current = true;
    collapse?.toggle();
  };

  return (
    <div className="flex h-full flex-col">
      <div className="flex h-(--topbar-h) shrink-0 items-center border-b border-line">
        <Link
          href="/"
          className="flex h-full min-w-0 flex-1 items-center gap-2.5 overflow-hidden whitespace-nowrap pl-[18px] font-mono text-base font-medium text-fg no-underline sbc:hidden"
        >
          <Logo />
          <span className={LABEL}>patchwatch</span>
        </Link>
        {/* Eingeklappt (ab 1024 px) ist das Logo die Schaltfläche zum Einblenden. */}
        {collapse ? (
          <div className="group/item relative hidden h-full flex-1 sbc:block">
            <button
              ref={expandBtn}
              type="button"
              onClick={toggle}
              aria-expanded={false}
              aria-controls="sidebar"
              className="flex h-full w-full items-center pl-[18px] text-fg hover:bg-sunk"
            >
              <Logo />
              <span className="sr-only">{t("shell.sidebar.show")}</span>
            </button>
            <RailTip>{t("shell.sidebar.show")}</RailTip>
          </div>
        ) : null}
        {/* Glocke im Kopf der breiten Leiste (in der Rail steht sie unter der Suche). Im Off-Canvas Platz für das Kreuz lassen. */}
        <div className={`shrink-0 rail:hidden ${collapse ? "mr-1" : "mr-14"}`}>
          <AlertsBell />
        </div>
        {collapse ? (
          <button
            ref={hideBtn}
            type="button"
            onClick={toggle}
            aria-expanded={true}
            aria-controls="sidebar"
            className="mr-2 hidden size-9 shrink-0 items-center justify-center rounded-sm text-fg3 hover:bg-sunk hover:text-fg lg:inline-flex rail:hidden"
          >
            <NavIcon name="collapse" />
            <span className="sr-only">{t("shell.sidebar.hide")}</span>
          </button>
        ) : null}
      </div>
      <div className="flex-1 overflow-y-auto py-3 rail:overflow-visible">
        <Tools onSearch={onSearch} />
        <NavLinks pathname={pathname} />
        {/* Handy (Off-Canvas): Darstellung scrollt mit der Navigation, sonst bliebe für die Menüpunkte zu wenig Höhe. */}
        <div className="mt-3 border-t border-line pt-3 md:hidden">
          <Appearance />
        </div>
      </div>
      <div className="border-t border-line pt-3 max-md:hidden">
        <Appearance />
      </div>
      <div className="border-t border-line px-2 py-3">
        {/* Gruppe 1: Zustand (Feeds, Live); Gruppe 2: Benutzer und Abmelden, getrennt durch eine feine Linie. */}
        <div className="flex flex-col gap-0.5">
          <FeedStrip />
          <LiveIndicator />
        </div>
        <div role="separator" className="mx-2 my-2 h-px bg-line" />
        <div className="flex flex-col gap-0.5">
          <div className="group/item relative">
            <div className={`${rowBase} ${FOOT_TEXT}`} title={me.display_name || me.username}>
              <span className={ICON}>
                <Avatar name={me.display_name || me.username} version={me.avatar} size={20} />
              </span>
              <p className={LABEL}>
                <span className="sr-only">{t("shell.signedInAs")} </span>
                {me.display_name || me.username}
              </p>
            </div>
            <RailTip>{me.display_name || me.username}</RailTip>
          </div>
          <div className="group/item relative">
            <button
              type="button"
              onClick={(e) => {
                const r = e.currentTarget.getBoundingClientRect();
                void logout({ x: r.left + r.width / 2, y: r.top + r.height / 2 });
              }} className={`${rowBase} ${FOOT_TEXT} w-full cursor-pointer text-left hover:bg-sunk hover:text-fg`}
            >
              <span className={ICON}>
                <NavIcon name="logout" />
              </span>
              <span className={LABEL}>{t("shell.logout")}</span>
            </button>
            <RailTip>{t("shell.logout")}</RailTip>
          </div>
        </div>
      </div>
    </div>
  );
}

const FOCUSABLE = 'a[href], button:not([disabled]), input, select, textarea, [tabindex]:not([tabindex="-1"])';

export function Shell({ children }: { children: React.ReactNode }) {
  const t = useT();
  const pathname = usePathname();
  const [open, setOpen] = useState(false);
  const [prevPath, setPrevPath] = useState(pathname);
  // Eingeklappt (ab 1024 px): in localStorage gemerkt; das Skript im <head> setzt html[data-sb] schon vor dem ersten Bild.
  const [stored, setStored] = useStoredFlag("pw-nav:collapsed");
  const collapsed = stored === true;
  const setCollapsed = (v: boolean) => {
    if (v) document.documentElement.setAttribute("data-sb", "collapsed");
    else document.documentElement.removeAttribute("data-sb");
    setStored(v);
  };
  useEffect(() => {
    // Zustand aus einem anderen Tab übernehmen.
    if (collapsed) document.documentElement.setAttribute("data-sb", "collapsed");
    else document.documentElement.removeAttribute("data-sb");
  }, [collapsed]);
  const menuBtn = useRef<HTMLButtonElement>(null);
  const drawer = useRef<HTMLDivElement>(null);
  // Suche (Strg+K): eine Instanz für Seitenleiste, Off-Canvas und Kopfzeile. Öffnen schließt das Off-Canvas-Menü.
  const [searching, setSearching] = useState(false);
  const openSearch = useCallback(() => {
    setOpen(false);
    setSearching(true);
  }, []);
  usePaletteShortcut(useCallback(() => setSearching((v) => !v), []));
  const visible = useVisibleNav();
  const pages = useMemo<PaletteLink[]>(
    () => [
      ...visible.map((n) => ({ label: t(n.label), href: n.href, icon: n.icon })),
      ...CHANNELS.map((c) => ({ label: `${t("nav.notifications")}: ${c.label}`, href: `/notifications/${c.kind}`, icon: "send" as const })),
    ],
    [visible, t],
  );

  // Navigieren schließt das Menü.
  if (prevPath !== pathname) {
    setPrevPath(pathname);
    setOpen(false);
  }

  // Off-Canvas: Fokus hinein, Tab bleibt gefangen, Esc schließt, Fokus kehrt zurück.
  useEffect(() => {
    if (!open) return;
    const root = drawer.current;
    const btn = menuBtn.current;
    // Der Fokus gelingt erst, wenn das Menü sichtbar ist: Im Moment des Öffnens steht `visibility` noch am Anfang seines
    // Übergangs (hidden), und focus() scheitert dann stillschweigend. Darum bis zu 10 Frames lang erneut versuchen.
    let raf = 0;
    let tries = 0;
    const focusFirst = () => {
      root?.querySelector<HTMLElement>(FOCUSABLE)?.focus();
      if (root && !root.contains(document.activeElement) && ++tries < 10) raf = requestAnimationFrame(focusFirst);
    };
    raf = requestAnimationFrame(focusFirst);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        return;
      }
      if (e.key !== "Tab" || !root) return;
      const els = [...root.querySelectorAll<HTMLElement>(FOCUSABLE)];
      const first = els[0];
      const last = els[els.length - 1];
      if (!first || !last) return;
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      cancelAnimationFrame(raf);
      document.removeEventListener("keydown", onKey);
      btn?.focus();
    };
  }, [open]);

  return (
    <>
      {/* Ab 768 px: feste Seitenleiste (ab 1024 px 220 px oder eingeklappt, dazwischen Icon-Rail). Die Breite animiert in 240 ms. */}
      <aside
        id="sidebar"
        className="fixed inset-y-0 left-0 z-(--z-sidebar) hidden border-r border-line bg-surface transition-[width] duration-(--sb-dur) ease-(--ease-out) motion-reduce:transition-none md:block md:w-(--rail-w) lg:w-(--sb-w)"
      >
        <SidebarBody pathname={pathname} collapse={{ collapsed, toggle: () => setCollapsed(!collapsed) }} onSearch={openSearch} />
      </aside>

      {/* Mobil: Kopfzeile mit Menü-Button und Off-Canvas */}
      <header className="sticky top-0 z-(--z-sidebar) flex h-(--topbar-h) items-center gap-3 border-b border-line bg-surface px-3 md:hidden">
        <button
          ref={menuBtn}
          type="button"
          aria-expanded={open}
          aria-controls="mobile-menu"
          onClick={() => setOpen(true)}
          className="inline-flex min-h-11 items-center gap-2 rounded-sm border border-control bg-surface px-3 font-semibold text-fg hover:bg-sunk"
        >
          <NavIcon name="menu" />
          {t("shell.menu.open")}
        </button>
        <span className="min-w-0 flex-1 truncate font-semibold" title={pageName(pathname, t)}>{pageName(pathname, t)}</span>
        <button
          type="button"
          onClick={openSearch}
          aria-label={t("shell.search.open")}
          className="inline-flex size-11 shrink-0 items-center justify-center rounded-sm border border-line text-fg2 hover:bg-sunk hover:text-fg"
        >
          <NavIcon name="search" />
        </button>
        <AlertsBell align="end" variant="outline" />
      </header>
      <CommandPalette open={searching} onClose={() => setSearching(false)} pages={pages} />
      {/* Off-Canvas bleibt gerendert und blendet per CSS ein/aus; geschlossen ist es inert und unsichtbar. */}
      <div
        inert={!open}
        className={`fixed inset-0 z-(--z-overlay) transition-[visibility] duration-(--dur-2) md:hidden ${open ? "visible" : "invisible"}`}
      >
        <button
          type="button"
          tabIndex={-1}
          aria-hidden="true"
          onClick={() => setOpen(false)}
          className={`absolute inset-0 bg-(--scrim) transition-opacity duration-(--dur-2) ease-(--ease-out) ${open ? "opacity-100" : "opacity-0"}`}
        />
        <div
          id="mobile-menu"
          ref={drawer}
          role="dialog"
          aria-modal="true"
          aria-label={t("shell.nav.mobile")}
          className={`absolute inset-y-0 left-0 w-[272px] max-w-[85vw] border-r border-line bg-surface shadow-(--shadow-float) transition-transform duration-(--dur-2) ease-(--ease-out) ${
            open ? "translate-x-0" : "-translate-x-full"
          }`}
        >
          <button
            type="button"
            onClick={() => setOpen(false)}
            className="absolute right-2 top-2 inline-flex min-h-11 min-w-11 items-center justify-center rounded-sm text-fg2 hover:bg-sunk hover:text-fg"
          >
            <NavIcon name="close" />
            <span className="sr-only">{t("shell.menu.close")}</span>
          </button>
          <SidebarBody pathname={pathname} onSearch={openSearch} />
        </div>
      </div>

      <main id="main" tabIndex={-1} inert={open} className="transition-[padding-left] duration-(--sb-dur) ease-(--ease-out) motion-reduce:transition-none md:pl-(--rail-w) lg:pl-(--sb-w)">
        {/* Volle Breite: Tabellen und Listen haben keine Maximalbreite, nur Formulare begrenzen sich selbst. */}
        {/* Seitenwechsel: neuer Inhalt ist sofort da und blendet in 150 ms ein (nur Opacity). Eine View Transition
            hielt die Aktualisierung bis zum Schnappschuss zurück und kostete 50-100 ms je Klick (docs/perf.md). */}
        <div key={pathname} className="page-in min-w-0 px-4 py-4 md:px-6 md:py-5">
          {children}
        </div>
      </main>
    </>
  );
}
