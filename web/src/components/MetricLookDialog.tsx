"use client";

import { Button, Field, Select, Switch } from "@/components/Controls";
import { Dialog } from "@/components/Dialog";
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
  const color = colorHex(value.color ?? fallback.color);
  return (
    <Dialog open={open} title={`Graph „${label}“`} onClose={onClose}>
      <div className="flex flex-col gap-3">
        <p className="m-0 text-sm text-fg2">Gilt nur für diesen Graphen und bleibt in diesem Browser gespeichert.</p>
        <Field label="Stil">
          <Select value={value.style ?? ""} onChange={(e) => onChange({ ...value, style: (e.target.value || undefined) as GraphStyle | undefined })} aria-label="Stil">
            <option value="">Wie allgemein ({GRAPH_STYLES.find((s) => s.id === fallback.style)?.label})</option>
            {GRAPH_STYLES.map((s) => (
              <option key={s.id} value={s.id}>{s.label}</option>
            ))}
          </Select>
        </Field>
        <Field label="Farbe">
          <div className="flex flex-wrap items-center gap-2">
            {GRAPH_COLORS.map((c) => (
              <Button
                key={c.id}
                variant="ghost"
                size="icon"
                aria-label={c.label}
                aria-pressed={(value.color ?? fallback.color) === c.id}
                onClick={() => onChange({ ...value, color: c.id })}
                className="rounded-full border-2 border-line p-0 aria-pressed:border-fg"
                style={{ background: c.hex }}
              />
            ))}
            <label className="inline-flex items-center gap-2 text-sm text-fg2">
              Eigene
              <input
                type="color"
                value={color}
                onChange={(e) => onChange({ ...value, color: e.target.value })}
                aria-label="Eigene Farbe"
                className="h-8 w-10 cursor-pointer rounded-xs border border-control bg-sunk p-0.5 max-md:h-11"
              />
            </label>
          </div>
        </Field>
        <Switch label="Schwellen als Linien zeigen" checked={value.thresholds !== false} onChange={(e) => onChange({ ...value, thresholds: e.target.checked })} />
        <div className="flex justify-between gap-2">
          <Button onClick={() => onChange({})}>Zurücksetzen</Button>
          <Button variant="primary" onClick={onClose}>Fertig</Button>
        </div>
      </div>
    </Dialog>
  );
}
