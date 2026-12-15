import Link from "next/link";
import { Button } from "@/components/Controls";
import { StatusBadge } from "@/components/StatusBadge";
import { FindingLink } from "@/components/FindingLinks";
import { securityView } from "@/lib/containers";
import type { ContainerItem } from "@/lib/types";

/**
 * Zelle „Sicherheit“: Chip, die ersten CVEs als Links und `+N` für das Fenster mit allen (wie auf der Software-Seite).
 * Ohne SBOM steht ehrlich „Kein SBOM“ mit Weg zum Import.
 */
export function ContainerSecurity({ item, onOpen }: { item: ContainerItem; onOpen: (c: ContainerItem) => void }) {
  const v = securityView(item.sbom);
  const found = item.sbom?.findings ?? [];
  // Gleiche Kennung mehrfach (mehrere Komponenten): einmal zeigen.
  const ids = [...new Set(found.map((f) => f.id))];
  const extra = ids.length - 2;
  return (
    <div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <StatusBadge info={v.info} />
        {ids.slice(0, 2).map((id) => {
          const f = found.find((x) => x.id === id)!;
          return <FindingLink key={id} finding={{ id, url: f.url, source: "osv", status: "vulnerable", fix_version: null, reason: "" }} />;
        })}
        {ids.length ? (
          <Button size="icon" className="ml-auto w-auto! min-w-10 px-2! max-md:ml-0" aria-haspopup="dialog" aria-label={`${extra > 0 ? `+${extra}` : ids.length} ${extra > 0 ? "weitere Meldungen" : ids.length === 1 ? "Meldung" : "Meldungen"} zu ${item.name} anzeigen`} onClick={() => onOpen(item)}>
            {extra > 0 ? `+${extra}` : ids.length}
          </Button>
        ) : null}
      </div>
      {item.sbom ? (
        v.detail ? <p className="mt-1 max-w-prose text-xs text-fg3">{v.detail}</p> : null
      ) : (
        // Ohne SBOM nur der Weg zum Import; die Erklärung steht im Fenster (sonst wiederholt sie sich in jeder Zeile).
        <p className="mt-1 whitespace-nowrap text-xs"><Link href="/software">SBOM importieren</Link></p>
      )}
    </div>
  );
}
