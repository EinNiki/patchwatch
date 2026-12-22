"use client";

import { translateServer } from "@/i18n/serverMessages";
import { useT } from "@/i18n";
import { InfoTip } from "@/components/InfoTip";
import { terms } from "@/lib/terms";
import { absTime, kernelBase } from "@/lib/format";
import { agentMode } from "@/lib/patch";
import type { Feed, Host } from "@/lib/types";
import type { FeedNotice } from "@/lib/hostCves";
import { Uptime } from "@/components/Uptime";
import { RelTime } from "@/components/RelTime";
import { Mono, Ver } from "@/components/Version";
import { StatusBadge } from "@/components/StatusBadge";
import { FEED_STATE } from "@/components/FeedSources";
import { Icon } from "@/components/Icons";

function Fact({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-xs text-fg3 @sm:text-sm">
        {label}
        {hint ? <InfoTip label={label} text={hint} /> : null}
      </dt>
      <dd className="m-0 mb-1.5 min-w-0 [overflow-wrap:anywhere] @sm:mb-0">{children}</dd>
    </>
  );
}

/** Quellen, die für diesen Host zählen: die Distributions-Quelle plus aktive Anreicherungsquellen. */
function responsibleFeeds(feeds: Feed[] | undefined, osId: string | null): Feed[] {
  return (feeds ?? []).filter((f) => f.enabled && (f.type === osId || f.enrich_only));
}

/** Host-Details: ab 1280 px als rechte Spalte, darunter als aufklappbarer Abschnitt (siehe Seite). */
export function HostDetails({ host: h, feeds, notice }: { host: Host; feeds: Feed[] | undefined; notice: FeedNotice }) {
  const t = useT();
  const windows = h.os_id === "windows";
  const newer = h.newest_kernel && h.running_kernel && h.newest_kernel !== h.running_kernel;
  const used = responsibleFeeds(feeds, h.os_id);
  const issue = h.cve_source_issue ? translateServer(h.cve_source_issue) : null;
  return (
    // Container: in der schmalen Spalte steht die Beschriftung über dem Wert, ab 24 rem Breite daneben.
    <div className="@container">
    <dl className="grid grid-cols-1 gap-x-4 gap-y-0 text-sm @sm:grid-cols-[max-content_minmax(0,1fr)] @sm:gap-y-1.5">
      <Fact label={t(windows ? "hosts.det.system" : "hosts.det.distro")}>
        {h.pretty_name ?? "–"} {h.os_codename ? <span className="text-fg3">({h.os_codename})</span> : null}
      </Fact>
      <Fact label={t("hosts.det.network")}>
        {h.hostname || h.last_report_ip ? (
          <span className="inline-flex flex-wrap items-baseline gap-x-2">
            {h.hostname ? <Ver>{h.hostname}</Ver> : null}
            {h.last_report_ip ? <Ver className="text-fg2">{h.last_report_ip}</Ver> : null}
          </span>
        ) : (
          <span className="text-fg3">–</span>
        )}
      </Fact>
      <Fact label={t(windows ? "hosts.det.build" : "hosts.det.runningKernel")}>
        {h.running_kernel ? <Ver>{h.running_kernel}</Ver> : "–"}
      </Fact>
      {windows ? null : (
      <>
      <Fact label={t("hosts.det.newestKernel")}>
        {h.newest_kernel ? (
          <>
            <Ver>{h.newest_kernel}</Ver> <Ver className="text-fg2">{h.newest_kernel_version ?? ""}</Ver>
          </>
        ) : (
          "–"
        )}
      </Fact>
      <Fact label={t("hosts.det.kernelPackage")}>
        {h.kernel_package ? (
          <>
            <Ver>{h.kernel_package}</Ver> <Ver className="text-fg2">{h.kernel_package_version ?? ""}</Ver>
          </>
        ) : (
          <span className="text-fg3">{t("hosts.det.notDetermined")}</span>
        )}
      </Fact>
      </>
      )}
      <Fact label={t("hosts.det.rebootNeeded")}>
        {h.reboot_needed ? (
          <span className="inline-flex flex-wrap items-center gap-x-2 text-warn">
            <Icon name="reboot" /> {t("hosts.det.yes")}
            <span className="text-fg2">
              {newer ? t("hosts.det.kernelChange", { from: kernelBase(h.running_kernel), to: kernelBase(h.newest_kernel) }) : null}
              {newer && h.reboot_required_file ? " · " : null}
              {h.reboot_required_file ? t(windows ? "hosts.det.rebootWindows" : "hosts.det.rebootFile") : null}
            </span>
          </span>
        ) : (
          t("hosts.det.no")
        )}
      </Fact>
      <Fact label={t("hosts.det.uptime")}>
        <Uptime lastReportAt={h.last_report_at} seconds={h.uptime_seconds} withBoot />
      </Fact>
      <Fact label={terms.dataLabel} hint={terms.dataTip}>
        <RelTime iso={h.last_report_at} /> <span className="text-fg3">· {absTime(h.last_report_at)}</span>
      </Fact>
      <Fact label={terms.activeLabel} hint={terms.activeTip}>
        {h.last_checkin_at ? (
          <>
            <RelTime iso={h.last_checkin_at} /> <span className="text-fg3">· {absTime(h.last_checkin_at)}</span>
          </>
        ) : (
          <span className="text-fg3">{t("hosts.det.noneYet")}</span>
        )}
      </Fact>
      <Fact label="Agent">
        {h.agent_version ? (
          <>
            <Ver>{h.agent_version}</Ver> <span className="text-fg2">· {t(agentMode(h) === "write" ? "hosts.patch.mode.write" : "hosts.patch.mode.readOnly")}</span>
          </>
        ) : (
          <span className="text-fg3">–</span>
        )}
      </Fact>
      <Fact label={t("hosts.det.openUpdates")}>
        {h.updates_pending == null ? (
          <span className="text-fg3">–</span>
        ) : (
          <>
            {h.updates_pending ? (
              <a href="#updates" className="underline">
                {t("hosts.det.show", { n: h.updates_pending })}
              </a>
            ) : (
              h.updates_pending
            )}
            {h.updates_security ? <span className="font-semibold text-crit"> · {t("hosts.det.ofSecurity", { n: h.updates_security })}</span> : <span className="text-fg3"> · {t("hosts.det.ofSecurity", { n: 0 })}</span>}
          </>
        )}
      </Fact>
      {h.is_proxmox ? (
        <Fact label="Proxmox VE">
          <Mono>{h.proxmox_version}</Mono>
        </Fact>
      ) : null}
      <Fact label={t("hosts.det.sources")}>
        {used.length === 0 ? (
          <span className="text-warn">{t("hosts.det.noSource", { os: windows ? "Windows" : (h.os_id ?? t("hosts.det.thisDistro")) })}</span>
        ) : (
          <span className="flex flex-wrap gap-1">
            {used.map((f) => (
              <span key={f.source} className="inline-flex items-center gap-1" title={`${f.label}: ${FEED_STATE[f.state].label}`}>
                <span className="text-fg2">{f.label}</span>
                <StatusBadge info={FEED_STATE[f.state]} />
              </span>
            ))}
          </span>
        )}
      </Fact>
      <Fact label={t("hosts.det.assessment")}>
        {notice.restricted || issue ? (
          <span className="text-warn">{t("hosts.det.restricted")}{issue ? `: ${issue}` : ""}</span>
        ) : (
          <span>{t("hosts.det.complete")}</span>
        )}
      </Fact>
    </dl>
    </div>
  );
}
