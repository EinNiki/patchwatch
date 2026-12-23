import { Button } from "@/components/Controls";
import { StatusBadge } from "@/components/StatusBadge";
import { securityView } from "@/lib/containers";
import type { ContainerItem } from "@/lib/types";
import { useT } from "@/i18n";

/**
 * Zelle „Sicherheit“: immer genau eine Zeile (Chip plus ein Knopf), damit alle Zeilen der Tabelle gleich hoch sind.
 * Mit Funden öffnet der Knopf die Liste der CVEs, ohne SBOM erzeugt er eines. Erklärungen stehen im Fenster.
 */
export function ContainerSecurity({ item, onOpen, onSbom, canSbom, aligned = false }: { item: ContainerItem; onOpen: (c: ContainerItem) => void; onSbom: (c: ContainerItem) => void; canSbom: boolean; aligned?: boolean }) {
  const t = useT();
  const running = item.sbom_job?.status === "queued" || item.sbom_job?.status === "running";
  const v = securityView(item.sbom);
  // Gleiche Kennung mehrfach (mehrere Komponenten): einmal zählen.
  const cves = new Set((item.sbom?.findings ?? []).map((f) => f.id)).size;
  // Every button in this column has the same size, whatever it says.
  const btn = "w-32! px-2!";
  return (
    <div className={`flex flex-wrap items-center gap-x-2 gap-y-1 ${aligned ? "whitespace-nowrap tabular:@max-[56rem]/tbl:flex-col tabular:@max-[56rem]/tbl:items-start" : ""}`}>
      {/* Feste Breite nur in der Tabellenansicht (Knöpfe untereinander); gestapelt folgt der Knopf direkt dem Chip. Unter
          56 rem Tabellenbreite steht der Knopf einheitlich unter dem Chip, statt die Tabelle zu verbreitern. */}
      <span className="inline-flex shrink-0 tabular:min-w-32"><StatusBadge info={!item.sbom && item.sbom_blocked ? { ...v.info, label: t("containers.sec.impossible") } : v.info} /></span>
      {cves > 0 ? (
        <Button size="icon" className={btn} aria-haspopup="dialog" aria-label={t("containers.sec.showCves", { n: cves, unit: t(cves === 1 ? "containers.sec.cveOne" : "containers.sec.cveMany"), name: item.name })} onClick={() => onOpen(item)}>
          {cves} {t(cves === 1 ? "containers.sec.cveOne" : "containers.sec.cveMany")}
        </Button>
      ) : item.sbom ? null : running ? (
        <Button size="icon" className={btn} aria-haspopup="dialog" aria-label={t("containers.sec.runningAria", { name: item.name })} onClick={() => onSbom(item)}>
          {t("containers.sec.running")}
        </Button>
      ) : canSbom && !item.sbom_blocked ? (
        <Button size="icon" className={btn} aria-haspopup="dialog" aria-label={t("containers.sec.generateAria", { name: item.name })} onClick={() => onSbom(item)}>
          {t("containers.sec.generate")}
        </Button>
      ) : canSbom && item.sbom_blocked ? (
        <Button size="icon" className={btn} aria-haspopup="dialog" aria-label={t("containers.sec.whyAria", { name: item.name })} onClick={() => onOpen(item)}>
          {t("containers.sec.why")}
        </Button>
      ) : null}
    </div>
  );
}
