"use client";

import { Button, Field, Select, Switch } from "@/components/Controls";
import { Dialog } from "@/components/Dialog";
import { useT } from "@/i18n";
import { GRAPH_COLORS, GRAPH_STYLES, colorHex, type GraphStyle, type MetricLook } from "@/lib/graphLook";

/** Einstellungen eines einzelnen Graphen: Stil, Farbe (Palette oder eigene) und Schwellenlinien. Wirkt sofort, bleibt im Browser gespeichert. */
export function MetricLookDialog({
  open,
  onClose,
  label,
  value,
  fallback,
  onChange,
}: {
  open: boolean;
  onClose: () => void;
  label: string;
  value: MetricLook;
  /** Allgemeine Wahl, die gilt, solange nichts Eigenes gesetzt ist. */
  fallback: { style: GraphStyle; color: string };
  onChange: (v: MetricLook) => void;
}) {
  const t = useT();
  const color = colorHex(value.color ?? fallback.color);
  return (
    <Dialog open={open} title={t("monitoring.look.title", { label })} onClose={onClose}>
      <div className="flex flex-col gap-3">
        <p className="m-0 text-sm text-fg2">{t("monitoring.look.hint")}</p>
        <Field label={t("monitoring.look.style")}>
          <Select value={value.style ?? ""} onChange={(e) => onChange({ ...value, style: (e.target.value || undefined) as GraphStyle | undefined })} aria-label={t("monitoring.look.style")}>
            <option value="">{t("monitoring.look.asGeneral", { style: t(GRAPH_STYLES.find((s) => s.id === fallback.style)?.label ?? GRAPH_STYLES[0].label) })}</option>
            {GRAPH_STYLES.map((s) => (
              <option key={s.id} value={s.id}>{t(s.label)}</option>
            ))}
          </Select>
        </Field>
        <Field label={t("monitoring.look.color")}>
          <div className="flex flex-wrap items-center gap-2">
            {GRAPH_COLORS.map((c) => (
              <Button
                key={c.id}
                variant="ghost"
                size="icon"
                aria-label={t(c.label)}
                aria-pressed={(value.color ?? fallback.color) === c.id}
                onClick={() => onChange({ ...value, color: c.id })}
                className="rounded-full border-2 border-line p-0 aria-pressed:border-fg"
                style={{ background: c.hex }}
              />
            ))}
            <label className="inline-flex items-center gap-2 text-sm text-fg2">
              {t("monitoring.look.custom")}
              <input
                type="color"
                value={color}
                onChange={(e) => onChange({ ...value, color: e.target.value })}
                aria-label={t("monitoring.look.customAria")}
                className="h-8 w-10 cursor-pointer rounded-xs border border-control bg-sunk p-0.5 max-md:h-11"
              />
            </label>
          </div>
        </Field>
        <Switch label={t("monitoring.look.thresholds")} checked={value.thresholds !== false} onChange={(e) => onChange({ ...value, thresholds: e.target.checked })} />
        <div className="flex justify-between gap-2">
          <Button onClick={() => onChange({})}>{t("monitoring.look.reset")}</Button>
          <Button variant="primary" onClick={onClose}>{t("monitoring.look.done")}</Button>
        </div>
      </div>
    </Dialog>
  );
}
