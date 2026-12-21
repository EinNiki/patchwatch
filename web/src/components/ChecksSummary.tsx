import { Icon } from "@/components/Icons";
import { Panel, Rows } from "@/components/Panel";
import type { ServiceCounts } from "@/lib/monitoring";
import { stateInfo } from "@/lib/monitoring";
import { useT } from "@/i18n";

const TONE = { ok: "bg-ok-soft text-ok", warn: "bg-warn-soft text-warn", crit: "bg-crit-soft text-crit", unknown: "bg-unknown-soft text-unknown" } as const;

/** Summenkasten wie in Thruk: Titel, obere Zeile je Zustand eingefärbt (Icon + Zahl), untere Zeile Probleme, unbehandelt, alle. */
function Totals({ title, what, counts }: { title: string; what: string; counts: ServiceCounts }) {
  const t = useT();
  const problems = counts.warning + counts.critical + counts.unknown;
  const top = [
    { label: stateInfo(0).label, n: counts.ok, tone: "ok" as const, icon: "ok" as const },
    { label: stateInfo(1).label, n: counts.warning, tone: "warn" as const, icon: "warn" as const },
    { label: stateInfo(3).label, n: counts.unknown, tone: "unknown" as const, icon: "unknown" as const },
    { label: stateInfo(2).label, n: counts.critical, tone: "crit" as const, icon: "crit" as const },
    { label: stateInfo(null).label, n: counts.pending, tone: null, icon: "pending" as const },
  ];
  const bottom = [
    { label: t("monitoring.sum.allProblems"), n: problems, span: 2 },
    { label: t("monitoring.sum.unhandled"), n: Math.max(0, problems - counts.acknowledged), span: 2 },
    { label: what, n: counts.total, span: 1 },
  ];
  return (
    <Panel title={title}>
      <table className="w-full table-fixed border-collapse text-center text-sm">
        <thead>
          <tr>
            {top.map((i) => (
              <th key={i.label} scope="col" className="px-1 pt-1 text-xs font-semibold text-fg2 hyphens-auto">{i.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          <tr>
            {top.map((i) => (
              <td key={i.label} className={`px-1 py-1 font-semibold tabular-nums ${i.n > 0 && i.tone ? TONE[i.tone] : "text-fg3"}`}>
                {i.n > 0 && i.tone && i.tone !== "ok" ? (
                  <span className="inline-flex items-center gap-1">
                    <Icon name={i.icon} size={14} />
                    {i.n}
                  </span>
                ) : (
                  i.n
                )}
              </td>
            ))}
          </tr>
        </tbody>
      </table>
      <table className="w-full table-fixed border-collapse text-center text-sm">
        <tbody>
          <tr>
            {bottom.map((i) => (
              <th key={i.label} scope="col" colSpan={i.span} className="px-1 pt-1 text-xs font-semibold text-fg2">{i.label}</th>
            ))}
          </tr>
          <tr>
            {bottom.map((i) => (
              <td key={i.label} colSpan={i.span} className={`px-1 py-1 tabular-nums ${i.n === 0 ? "text-fg3" : "font-semibold"}`}>{i.n}</td>
            ))}
          </tr>
        </tbody>
      </table>
    </Panel>
  );
}

/** Kopfbereich der Check-Ansichten wie in Thruk: Übersicht, Host-Summen und Check-Summen nebeneinander, gleich hoch. */
export function ChecksSummary({ counts, hostCounts, info }: { counts: ServiceCounts; hostCounts?: ServiceCounts; info?: [string, React.ReactNode][] }) {
  const t = useT();
  return (
    // Container-Abfrage statt Bildschirmbreite: Auf der Host-Seite steht die Übersicht neben den Host-Details und ist
    // deutlich schmaler als auf /checks. Schmal: untereinander; mittel: Übersicht über die ganze Breite, die beiden
    // Summenkästen nebeneinander; breit: alle drei nebeneinander.
    <div className="@container mb-3">
    <div className={`grid gap-3 @[40rem]:grid-cols-2 [&>section]:h-full ${info ? "@[62rem]:grid-cols-3" : ""}`}>
      {/* Ohne `info` (Host-Seite) nur die beiden Summenkästen; die Eckdaten stehen dort in einer Zeile darüber. */}
      {info ? (
        <Panel title={t("monitoring.sum.overview")} className="@[40rem]:col-span-2 @[62rem]:col-span-1">
          <Rows rows={info} />
        </Panel>
      ) : null}
      {hostCounts ? <Totals title={t("monitoring.sum.hostTotals")} what={t("monitoring.sum.allHosts")} counts={hostCounts} /> : <Totals title={t("monitoring.sum.hostTotals")} what={t("monitoring.sum.allHosts")} counts={{ total: 1, ok: counts.critical + counts.unknown + counts.warning === 0 ? 1 : 0, warning: counts.critical + counts.unknown === 0 && counts.warning > 0 ? 1 : 0, unknown: counts.critical === 0 && counts.unknown > 0 ? 1 : 0, critical: counts.critical > 0 ? 1 : 0, pending: 0, acknowledged: 0 }} />}
      <Totals title={t("monitoring.sum.checkTotals")} what={t("monitoring.sum.allChecks")} counts={counts} />
    </div>
    </div>
  );
}
