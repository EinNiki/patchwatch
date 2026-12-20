"use client";

import { useEffect, useId, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { useRouter } from "next/navigation";
import { useApi } from "@/lib/useApi";
import { useDebounced } from "@/lib/useDebounced";
import { useAreas } from "@/lib/areas";
import type { ServiceList } from "@/lib/monitoring";
import type { ContainersOverview, Host } from "@/lib/types";
import { useT } from "@/i18n";
import { useAuth } from "./AuthProvider";
import { NavIcon, type NavIconName } from "./Icons";

export interface PaletteLink {
  label: string;
  href: string;
  icon: NavIconName;
}

interface Row {
  id: string;
  group: string;
  label: string;
  detail?: string;
  href: string;
  icon: NavIconName;
}

const CVE_ID = /^cve-\d{4}-\d{4,7}$/i;
const MAX = 6;

/** Strg+K (macOS: ⌘+K) öffnet die Suche überall in der Anwendung; im offenen Zustand schließt dieselbe Taste sie wieder. */
export function usePaletteShortcut(toggle: () => void) {
  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        toggle();
      }
    };
    document.addEventListener("keydown", on);
    return () => document.removeEventListener("keydown", on);
  }, [toggle]);
}

/** Tastenkürzel für die Anzeige: macOS ⌘ K, sonst Strg K / Ctrl K. */
export function useShortcutLabel(): string {
  const t = useT();
  // Server: immer Strg K; im Browser die Plattform (useSyncExternalStore vermeidet einen Unterschied beim Hydrieren).
  const mac = useSyncExternalStore(
    noop,
    () => /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent),
    () => false,
  );
  return mac ? t("shell.search.keyMac") : t("shell.search.keyCtrl");
}
const noop = () => () => {};

/**
 * Suche und Sprung (Strg+K): Seiten, Hosts, Container und Checks; dazu eine direkte CVE-ID und „durchsuchen“-Aktionen,
 * die auf die Listen mit gesetzter Suche führen. Hosts kommen aus dem Cache, Container und Checks fragt die Suche erst ab
 * zwei Zeichen beim Server an. Tastatur: Pfeile wählen, Enter öffnet, Esc schließt (Combobox mit Listbox).
 */
export function CommandPalette({ open, onClose, pages }: { open: boolean; onClose: () => void; pages: PaletteLink[] }) {
  const t = useT();
  const router = useRouter();
  const { me } = useAuth();
  const { areas } = useAreas();
  const dlg = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const listId = useId();
  const [text, setText] = useState("");
  const [active, setActive] = useState(0);
  const q = text.trim();
  const dq = useDebounced(q, 180);
  const perms = useMemo(() => me.permissions ?? [], [me.permissions]);
  const canContainers = perms.includes("containers.read");
  const canChecks = perms.includes("monitoring.read") && areas.monitoring;
  const remote = open && dq.length >= 2;

  const hosts = useApi<Host[]>(open ? "/hosts" : null, 60_000);
  const containers = useApi<ContainersOverview>(remote && canContainers ? `/containers?limit=${MAX}&q=${encodeURIComponent(dq)}` : null);
  const checks = useApi<ServiceList>(remote && canChecks ? `/monitoring/services?q=${encodeURIComponent(dq)}` : null);

  // Öffnen/Schließen über das native <dialog> (Fokusfalle und Esc vom Browser); beim Öffnen leeres Feld, Fokus hinein.
  useEffect(() => {
    const d = dlg.current;
    if (!d) return;
    if (open && !d.open) {
      setText("");
      setActive(0);
      d.showModal();
      requestAnimationFrame(() => input.current?.focus());
    } else if (!open && d.open) {
      d.close();
    }
  }, [open]);

  const rows = useMemo<Row[]>(() => {
    const out: Row[] = [];
    const lc = q.toLowerCase();
    const gPages = t("shell.search.gPages");
    if (!q) {
      for (const p of pages) out.push({ id: `p${p.href}`, group: gPages, label: p.label, href: p.href, icon: p.icon });
      return out;
    }
    if (CVE_ID.test(q)) {
      const id = q.toUpperCase();
      out.push({ id: "cve", group: t("shell.search.gActions"), label: t("shell.search.openCve", { id }), href: `/cves/${id}`, icon: "cves" });
    }
    for (const p of pages.filter((p) => p.label.toLowerCase().includes(lc)).slice(0, MAX)) {
      out.push({ id: `p${p.href}`, group: gPages, label: p.label, href: p.href, icon: p.icon });
    }
    const hs = (hosts.data ?? []).filter((h) => h.name.toLowerCase().includes(lc) || (h.hostname ?? "").toLowerCase().includes(lc)).slice(0, MAX);
    for (const h of hs) out.push({ id: `h${h.id}`, group: t("shell.search.gHosts"), label: h.name, detail: h.pretty_name ?? undefined, href: `/hosts/${h.id}`, icon: "hosts" });
    // Antworten des Servers gelten nur für den aktuellen Suchtext (sonst blitzen alte Treffer auf).
    if (dq === q) {
      for (const c of (containers.data?.items ?? []).slice(0, MAX)) {
        out.push({ id: `k${c.host_id}/${c.name}`, group: t("shell.search.gContainers"), label: c.name, detail: `${t("shell.search.onHost", { host: c.host_name })} · ${c.image}`, href: `/hosts/${c.host_id}?tab=container`, icon: "containers" });
      }
      for (const s of (checks.data?.items ?? []).slice(0, MAX)) {
        out.push({ id: `c${s.id}`, group: t("shell.search.gChecks"), label: s.name, detail: s.host ? t("shell.search.onHost", { host: s.host }) : undefined, href: `/checks/${s.id}`, icon: "checks" });
      }
    }
    const enc = encodeURIComponent(q);
    const gAct = t("shell.search.gActions");
    out.push({ id: "a-cves", group: gAct, label: t("shell.search.inCves", { q }), href: `/cves?affects=all&q=${enc}`, icon: "search" });
    if (perms.includes("hosts.read") && areas.software) out.push({ id: "a-sw", group: gAct, label: t("shell.search.inSoftware", { q }), href: `/software?q=${enc}`, icon: "search" });
    if (canContainers) out.push({ id: "a-ct", group: gAct, label: t("shell.search.inContainers", { q }), href: `/containers?q=${enc}`, icon: "search" });
    return out;
  }, [q, dq, pages, hosts.data, containers.data, checks.data, t, perms, areas.software, canContainers]);

  const sel = Math.min(active, Math.max(0, rows.length - 1));
  const go = (r: Row | undefined) => {
    if (!r) return;
    onClose();
    router.push(r.href);
  };
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((sel + 1) % Math.max(1, rows.length));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((sel - 1 + rows.length) % Math.max(1, rows.length));
    } else if (e.key === "Enter") {
      e.preventDefault();
      go(rows[sel]);
    }
  };
  // Gewählte Zeile bleibt sichtbar, auch wenn sie per Tastatur aus dem Bild läuft.
  useEffect(() => {
    document.getElementById(`${listId}-${sel}`)?.scrollIntoView({ block: "nearest" });
  }, [sel, listId]);

  let last = "";
  return (
    <dialog
      ref={dlg}
      className="cmdk"
      aria-label={t("shell.search.title")}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        // Klick auf den Hintergrund (außerhalb des Inhalts) schließt.
        if (e.target === dlg.current) onClose();
      }}
    >
      <div className="flex items-center gap-2 border-b border-line px-3">
        <span className="text-fg3">
          <NavIcon name="search" />
        </span>
        <input
          ref={input}
          type="text"
          role="combobox"
          aria-expanded={true}
          aria-controls={listId}
          aria-autocomplete="list"
          aria-activedescendant={rows.length ? `${listId}-${sel}` : undefined}
          aria-label={t("shell.search.title")}
          placeholder={t("shell.search.placeholder")}
          value={text}
          maxLength={200}
          spellCheck={false}
          autoComplete="off"
          onChange={(e) => {
            setText(e.target.value);
            setActive(0);
          }}
          onKeyDown={onKey}
          className="min-h-12 min-w-0 flex-1 bg-transparent text-base text-fg outline-none placeholder:text-fg3"
        />
        <kbd className="hidden rounded-xs border border-line px-1.5 py-0.5 font-sans text-[0.6875rem] text-fg3 md:inline">Esc</kbd>
      </div>
      <ul id={listId} role="listbox" aria-label={t("shell.search.title")} className="m-0 max-h-[min(60dvh,26rem)] list-none overflow-y-auto p-1.5">
        {rows.length === 0 ? (
          <li className="px-3 py-6 text-center text-sm text-fg2">{t("shell.search.empty", { q })}</li>
        ) : (
          rows.map((r, i) => {
            const head = r.group !== last ? r.group : null;
            last = r.group;
            return (
              <li key={r.id} role="presentation">
                {head ? <div role="presentation" className="px-2 pb-1 pt-2 text-xs font-semibold uppercase tracking-wide text-fg3">{head}</div> : null}
                <div
                  id={`${listId}-${i}`}
                  role="option"
                  aria-selected={i === sel}
                  onMouseMove={() => i !== sel && setActive(i)}
                  onClick={() => go(r)}
                  className={`flex min-h-10 cursor-pointer items-center gap-2.5 rounded-sm px-2 py-1.5 text-sm max-md:min-h-11 ${i === sel ? "bg-sunk text-fg" : "text-fg2"}`}
                >
                  <span className={i === sel ? "text-accent" : "text-fg3"}>
                    <NavIcon name={r.icon} />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-fg">{r.label}</span>
                    {r.detail ? <span className="block truncate text-xs text-fg3">{r.detail}</span> : null}
                  </span>
                </div>
              </li>
            );
          })
        )}
      </ul>
      <p className="m-0 hidden border-t border-line px-3 py-2 text-xs text-fg3 md:block">{t("shell.search.hint")}</p>
    </dialog>
  );
}
