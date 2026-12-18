"use client";

import Link from "next/link";
import { useApi } from "@/lib/useApi";
import { useLiveEvents } from "@/lib/live";
import { HOST_STATUS } from "@/lib/status";
import { stateInfo, type ServiceList } from "@/lib/monitoring";
import { CHANNELS } from "@/lib/channels";
import { useAreas } from "@/lib/areas";
import type { Feed, Host, NotificationsResponse } from "@/lib/types";
import { useT } from "@/i18n";
import { useAuth } from "./AuthProvider";
import { feedSummary } from "./FeedStatus";
import { Icon, NavIcon } from "./Icons";
import { Popover } from "./Popover";
import { Button } from "./Controls";

type Tone = "crit" | "warn" | "unknown";
interface Alert {
  key: string;
  href: string;
  text: string;
  detail?: string;
  tone: Tone;
  icon: "crit" | "warn" | "unknown" | "clock";
}

const TONE_TEXT: Record<Tone, string> = { crit: "text-crit", warn: "text-warn", unknown: "text-unknown" };
/** Je Gruppe höchstens so viele Zeilen; der Rest steht als „+n weitere“ mit Link zur passenden Liste. */
const MAX_PER_GROUP = 5;

/**
 * Offene Meldungen aus Daten, die die Oberfläche ohnehin lädt (Hosts, Checks, Quellen, Kanäle): kritische und stumme
 * Hosts, harte Check-Probleme ohne Bestätigung und außerhalb einer Wartung, veraltete Quellen, Kanäle mit Versandfehler.
 * Rein lesend; die Zahl an der Glocke ist die Summe der Einträge.
 */
function useAlerts() {
  const t = useT();
  const { me } = useAuth();
  const { areas } = useAreas();
  const canChecks = (me.permissions ?? []).includes("monitoring.read") && areas.monitoring;
  const hosts = useApi<Host[]>("/hosts", 60_000);
  const checks = useApi<ServiceList>(canChecks ? "/monitoring/services?problems=1" : null, 60_000, ["service_state"]);
  const feeds = useApi<Feed[]>("/feeds", 60_000);
  const channels = useApi<NotificationsResponse>("/notifications", 60_000).data?.channels;
  useLiveEvents(["host_status", "report_received"], () => void hosts.reload());

  const hostAlerts: Alert[] = (hosts.data ?? [])
    .filter((h) => {
      const tone = HOST_STATUS[h.status]?.tone;
      return tone === "crit" || h.status === "stale";
    })
    .sort((a, b) => (HOST_STATUS[a.status]?.rank ?? 9) - (HOST_STATUS[b.status]?.rank ?? 9) || a.name.localeCompare(b.name))
    .map((h) => {
      const info = HOST_STATUS[h.status]!;
      return { key: `h${h.id}`, href: `/hosts/${h.id}`, text: h.name, detail: info.label, tone: info.tone === "crit" ? "crit" : "unknown", icon: info.tone === "crit" ? "crit" : "clock" };
    });

  const checkAlerts: Alert[] = (checks.data?.items ?? [])
    .filter((s) => s.state !== null && s.state > 0 && s.state_type === "hard" && !s.ack && !s.in_maintenance)
    .sort((a, b) => (b.state === 2 ? 1 : 0) - (a.state === 2 ? 1 : 0) || a.name.localeCompare(b.name))
    .map((s) => {
      const info = stateInfo(s.state);
      const tone: Tone = s.state === 2 ? "crit" : s.state === 1 ? "warn" : "unknown";
      return { key: `c${s.id}`, href: `/checks/${s.id}`, text: s.host ? t("shell.alerts.checkOn", { check: s.name, host: s.host }) : s.name, detail: info.label, tone, icon: tone === "unknown" ? "unknown" : tone };
    });

  const sourceAlerts: Alert[] = [];
  const fs = feedSummary(feeds.data);
  if (fs && !fs.ok) sourceAlerts.push({ key: "feeds", href: "/cves#feeds", text: fs.label, tone: fs.info.tone === "warn" ? "warn" : "unknown", icon: fs.info.tone === "warn" ? "clock" : "unknown" });
  for (const ch of channels ?? []) {
    if (!ch.last_error) continue;
    const label = CHANNELS.find((c) => c.kind === ch.kind)?.label ?? ch.kind;
    sourceAlerts.push({ key: `n${ch.kind}`, href: `/notifications/${ch.kind}`, text: t("shell.alerts.channel", { channel: label }), tone: "warn", icon: "warn" });
  }

  const groups = [
    { key: "hosts", title: t("shell.alerts.gHosts"), items: hostAlerts, all: "/" },
    { key: "checks", title: t("shell.alerts.gChecks"), items: checkAlerts, all: "/checks" },
    { key: "sources", title: t("shell.alerts.gSources"), items: sourceAlerts, all: "/cves#feeds" },
  ].filter((g) => g.items.length > 0);
  const total = hostAlerts.length + checkAlerts.length + sourceAlerts.length;
  const worst: Tone | null = [...hostAlerts, ...checkAlerts, ...sourceAlerts].some((a) => a.tone === "crit") ? "crit" : total > 0 ? "warn" : null;
  return { groups, total, worst };
}

/**
 * Glocke mit Zähler: öffnet ein Fenster mit den offenen Meldungen, je Zeile ein Link zur Ursache. Der Zähler steht
 * zusätzlich im zugänglichen Namen (nie nur Farbe).
 */
export function AlertsBell({ className = "", align = "start" }: { className?: string; align?: "start" | "end" }) {
  const t = useT();
  const { groups, total, worst } = useAlerts();
  const countText = total === 1 ? t("shell.alerts.countOne") : t("shell.alerts.count", { n: total });
  return (
    <Popover
      label={t("shell.alerts.title")}
      width={340}
      align={align}
      trigger={(tr) => (
        <Button
          ref={tr.ref}
          size="icon"
          onClick={tr.toggle}
          aria-haspopup={tr["aria-haspopup"]}
          aria-expanded={tr["aria-expanded"]}
          aria-controls={tr["aria-controls"]}
          aria-label={total > 0 ? `${t("shell.alerts.button")}, ${countText}` : t("shell.alerts.button")}
          title={t("shell.alerts.title")}
          className={`relative size-9! shrink-0 border-line! text-fg2 hover:text-fg max-md:size-11! ${tr.open ? "bg-sunk! text-fg" : ""} ${className}`}
        >
          <NavIcon name="bell" />
          {total > 0 ? (
            <span
              aria-hidden="true"
              className={`absolute -right-1 -top-1 inline-flex h-4 min-w-4 items-center justify-center rounded-full px-1 text-[11px] font-semibold leading-none text-surface ${worst === "crit" ? "bg-crit" : "bg-warn"}`}
            >
              {total > 99 ? "99+" : total}
            </span>
          ) : null}
        </Button>
      )}
    >
      {(close) => (
        <div className="flex flex-col gap-3">
          <div className="flex items-baseline justify-between gap-2">
            <h2 className="m-0 text-sm font-semibold">{t("shell.alerts.title")}</h2>
            {total > 0 ? <span className="text-xs text-fg3">{countText}</span> : null}
          </div>
          {total === 0 ? (
            <p className="m-0 flex items-start gap-2 text-sm text-fg2">
              <span className="mt-0.5 text-ok">
                <Icon name="ok" size={16} />
              </span>
              <span>
                <span className="block font-semibold text-fg">{t("shell.alerts.none")}</span>
                {t("shell.alerts.noneText")}
              </span>
            </p>
          ) : (
            groups.map((g) => (
              <section key={g.key} aria-label={g.title}>
                <h3 className="m-0 mb-1 text-xs font-semibold uppercase tracking-wide text-fg3">{g.title}</h3>
                <ul className="m-0 flex list-none flex-col p-0">
                  {g.items.slice(0, MAX_PER_GROUP).map((a) => (
                    <li key={a.key}>
                      <Link href={a.href} onClick={close} className="flex min-h-9 items-start gap-2 rounded-sm px-1.5 py-1.5 text-fg no-underline hover:bg-sunk max-md:min-h-11">
                        <span className={`mt-0.5 shrink-0 ${TONE_TEXT[a.tone]}`}>
                          <Icon name={a.icon} size={16} />
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="block truncate">{a.text}</span>
                          {a.detail ? <span className="block truncate text-xs text-fg2">{a.detail}</span> : null}
                        </span>
                      </Link>
                    </li>
                  ))}
                </ul>
                {g.items.length > MAX_PER_GROUP ? (
                  <Link href={g.all} onClick={close} className="mt-1 inline-flex min-h-8 items-center px-1.5 text-xs max-md:min-h-11">
                    {t("shell.alerts.more", { n: g.items.length - MAX_PER_GROUP })} · {t("shell.alerts.showAll")}
                  </Link>
                ) : null}
              </section>
            ))
          )}
        </div>
      )}
    </Popover>
  );
}
