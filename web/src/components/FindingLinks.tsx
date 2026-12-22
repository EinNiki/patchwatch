"use client";

import { Link } from "@/components/Link";
import { useT } from "@/i18n";
import type { SoftwareFinding } from "@/lib/software";

/** Ein Fund als Link: CVE-IDs führen direkt zur CVE-Seite, andere Kennungen (z. B. GHSA) zur OSV-Quelle. */
export function FindingLink({ finding }: { finding: SoftwareFinding }) {
  const t = useT();
  if (/^CVE-\d{4}-\d{4,}$/i.test(finding.id)) {
    return <Link className="mono whitespace-nowrap" href={`/cves/${encodeURIComponent(finding.id.toUpperCase())}`}>{finding.id}</Link>;
  }
  if (finding.url) {
    return <a className="mono whitespace-nowrap" href={finding.url} target="_blank" rel="noopener noreferrer">{finding.id} <span className="sr-only">{t("cves.finding.osv")}</span></a>;
  }
  return <span className="mono">{finding.id}</span>;
}

/** Die ersten Funde direkt in der Zeile, damit man ohne Aufklappen zur CVE springen kann. */
export function FindingLinks({ findings, total }: { findings: SoftwareFinding[]; total: number }) {
  const t = useT();
  if (findings.length === 0) return null;
  return (
    <p className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-sm">
      {findings.map((f) => <FindingLink key={`${f.source}:${f.id}`} finding={f} />)}
      {total > findings.length ? <span className="text-xs text-fg3">{t("cves.finding.more", { n: total - findings.length })}</span> : null}
    </p>
  );
}
