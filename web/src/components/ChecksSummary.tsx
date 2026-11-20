import { Icon } from "@/components/Icons";
import type { ServiceCounts } from "@/lib/monitoring";

/** Kurze Zählung (Kritisch, Warnung, Unbekannt, OK, Ausstehend); Nullwerte gedämpft, Probleme mit Icon. */
export function ChecksSummary({ counts }: { counts: ServiceCounts }) {
  const items = [
    { label: "Kritisch", n: counts.critical, tone: "crit" as const },
    { label: "Warnung", n: counts.warning, tone: "warn" as const },
    { label: "Unbekannt", n: counts.unknown, tone: "unknown" as const },
    { label: "OK", n: counts.ok, tone: "ok" as const },
    { label: "Ausstehend", n: counts.pending, tone: null },
  ];
  const cls = { crit: "text-crit", warn: "text-warn", unknown: "text-unknown", ok: "text-ok" };
  return (
    <dl className="mb-3 flex flex-wrap gap-x-6 gap-y-1 text-sm" aria-label="Zusammenfassung der Checks">
      {items.map((i) => (
        <div key={i.label} className="flex items-baseline gap-1.5">
          <dt className="text-fg3">{i.label}</dt>
          <dd className="tabular-nums">
            {i.n > 0 && i.tone && i.tone !== "ok" ? (
              <span className={`inline-flex items-center gap-1 font-semibold ${cls[i.tone]}`}>
                <Icon name={i.tone} size={14} />
                {i.n}
              </span>
            ) : (
              <span className={i.n === 0 ? "text-fg3" : ""}>{i.n}</span>
            )}
          </dd>
        </div>
      ))}
    </dl>
  );
}
