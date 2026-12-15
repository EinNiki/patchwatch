import { absTime, relTime } from "@/lib/format";
import { useT } from "@/i18n";

/** Relative Zeit; absoluter Wert als `title` und `dateTime`. */
export function RelTime({ iso, className = "" }: { iso: string | null; className?: string }) {
  const t = useT(); // abonniert die Sprache: ein Umschalten zeichnet die Zeit neu
  if (!iso) return <span className={`text-fg3 ${className}`}>{t("time.never")}</span>;
  return (
    <time dateTime={iso} title={absTime(iso)} className={className}>
      {relTime(iso)}
    </time>
  );
}
