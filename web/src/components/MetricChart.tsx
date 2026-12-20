"use client";

import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Icon } from "@/components/Icons";
import { absTime, clockTime, dayMonthLabel } from "@/lib/format";
import { Button } from "@/components/Controls";
import { MetricLookDialog } from "@/components/MetricLookDialog";
import { DEFAULT_LOOK, colorHex, loadMetricLook, saveMetricLook, type GraphLook, type MetricLook } from "@/lib/graphLook";
import { useT } from "@/i18n";
import { axisTicks, formatValue, thresholdLines, valueDomain, type Metric, type Point, type Series } from "@/lib/monitoring";

const PLOT_H = 160;
const AXIS_H = 22;
const PAD_L = 64;
const PAD_R = 12;
const PAD_T = 8;

/** Achsenbeschriftung in derselben Zeitzone wie alle anderen Zeiten der Oberfläche (Europe/Berlin). */
function timeLabel(ms: number, spanMs: number): string {
  return spanMs <= 36 * 3600_000 ? clockTime(new Date(ms).toISOString()) : dayMonthLabel(ms);
}

/** Linienzüge; eine Lücke von mehr als drei Eimern unterbricht die Linie (fehlende Daten werden nie verbunden). */
function segments(points: Point[], bucketMs: number): Point[][] {
  const out: Point[][] = [];
  for (const p of points) {
    const last = out[out.length - 1];
    if (last && p[0] - last[last.length - 1][0] <= bucketMs * 3) last.push(p);
    else out.push([p]);
  }
  return out;
}

/**
 * Zeitreihe einer Messgröße: Mittel als 2-px-Linie, Spanne (Minimum bis Maximum je Eimer) als leichte Fläche, Schwellen als
 * gestrichelte Linien in der Statusfarbe mit Text. Eine Reihe je Graph (der Titel nennt sie, keine Legende). Fadenkreuz und
 * Tooltip mit Maus und Tastatur (Pfeiltasten); jeder Wert steht zusätzlich in der Tabelle darunter.
 */
export function MetricChart({ metric, series, loading, look = DEFAULT_LOOK }: { metric: Metric; series: Series | undefined; loading: boolean; look?: GraphLook }) {
  const t = useT();
  const box = useRef<HTMLDivElement>(null);
  // 0 bis zur ersten Messung: erst dann wird gezeichnet (keine feste Startbreite, kein Überlauf auf schmalen Geräten).
  const [width, setWidth] = useState(0);
  const [hover, setHover] = useState<number | null>(null);
  const descId = useId();
  const gradId = useId();
  // Eigene Einstellung dieses Graphen (überschreibt die allgemeine Wahl); lokal gespeichert.
  const [own, setOwn] = useState<MetricLook>(() => loadMetricLook(metric.id));
  const [editing, setEditing] = useState(false);
  const changeOwn = (v: MetricLook) => {
    setOwn(v);
    saveMetricLook(metric.id, v);
  };
  const color = colorHex(own.color ?? look.color);
  look = { ...look, style: own.style ?? look.style };
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setWidth(Math.max(240, Math.round(e.contentRect.width))));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const points = useMemo(() => series?.points ?? [], [series]);
  const unit = metric.unit;
  const warn = thresholdLines(metric.warn);
  const crit = thresholdLines(metric.crit);
  const [lo, hi] = valueDomain(points, unit, [...warn, ...crit]);
  const ticks = axisTicks(lo, hi, unit, 4);
  const yMin = Math.min(lo, ticks[0] ?? lo);
  const yMax = Math.max(hi, ticks[ticks.length - 1] ?? hi);
  const spanMs = points.length > 1 ? points[points.length - 1][0] - points[0][0] : 3600_000;
  const t0 = points[0]?.[0] ?? 0;
  const t1 = points.length > 1 ? points[points.length - 1][0] : t0 + spanMs;
  const plotW = width - PAD_L - PAD_R;
  const x = (t: number) => PAD_L + (t1 === t0 ? plotW / 2 : ((t - t0) / (t1 - t0)) * plotW);
  const y = (v: number) => PAD_T + PLOT_H - ((v - yMin) / (yMax - yMin || 1)) * PLOT_H;
  const bucketMs = (series?.bucket_secs ?? 60) * 1000;
  const segs = segments(points, bucketMs);
  const xTicks = points.length > 1 ? [0, 0.25, 0.5, 0.75, 1].map((f) => t0 + f * (t1 - t0)) : [];
  const last = points[points.length - 1];
  const cur = hover !== null ? points[hover] : undefined;
  const stats = points.length
    ? { min: Math.min(...points.map((p) => p[2])), max: Math.max(...points.map((p) => p[3])), mean: points.reduce((a, p) => a + p[1], 0) / points.length }
    : null;
  const baseY = y(Math.max(yMin, Math.min(0, yMax)));
  const barW = Math.max(1, Math.min(24, (plotW / Math.max(1, points.length)) * 0.8));
  const stepPath = (s: Point[]) => `M${s.map((p, i) => (i === 0 ? `${x(p[0])},${y(p[1])}` : `${x(p[0])},${y(s[i - 1][1])}L${x(p[0])},${y(p[1])}`)).join("L")}`;

  function nearest(clientX: number) {
    const el = box.current;
    if (!el || points.length === 0) return;
    const rx = clientX - el.getBoundingClientRect().left;
    let best = 0;
    for (let i = 1; i < points.length; i++) if (Math.abs(x(points[i][0]) - rx) < Math.abs(x(points[best][0]) - rx)) best = i;
    setHover(best);
  }

  function onKey(e: React.KeyboardEvent) {
    if (points.length === 0) return;
    const i = hover ?? points.length - 1;
    const next = e.key === "ArrowLeft" ? i - 1 : e.key === "ArrowRight" ? i + 1 : e.key === "Home" ? 0 : e.key === "End" ? points.length - 1 : null;
    if (next === null) return;
    e.preventDefault();
    setHover(Math.max(0, Math.min(points.length - 1, next)));
  }

  // Alle Schwellen stehen in der Beschriftung; gezeichnet werden nur die im Wertebereich.
  const thresholds: { v: number; tone: "warn" | "crit"; label: string }[] = [
    ...warn.map((v) => ({ v, tone: "warn" as const, label: t("monitoring.chart.warn", { v: formatValue(v, unit) }) })),
    ...crit.map((v) => ({ v, tone: "crit" as const, label: t("monitoring.chart.crit", { v: formatValue(v, unit) }) })),
  ];
  const lines = own.thresholds === false ? [] : thresholds.filter((l) => l.v >= yMin && l.v <= yMax);

  return (
    <figure className="m-0 min-w-0 rounded-sm border border-line bg-surface p-3" aria-describedby={descId}>
      <figcaption className="mb-2 flex flex-wrap items-baseline gap-x-2 text-sm">
        <Button
          variant="ghost"
          size="icon"
          onClick={() => setEditing(true)}
          aria-label={t("monitoring.chart.setAria", { label: metric.label })}
          title={t("monitoring.chart.setTitle")}
          className="order-last ml-auto text-fg3"
        >
          <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" aria-hidden="true">
            <path d="M2 4.5h6M11 4.5h3M2 11.5h3M8 11.5h6" />
            <circle cx="9.5" cy="4.5" r="1.6" />
            <circle cx="6.5" cy="11.5" r="1.6" />
          </svg>
        </Button>
        <span className="font-mono font-semibold">{metric.label}</span>
        <span className="text-fg2">
          {t("monitoring.chart.last")} <span className="font-semibold text-fg">{formatValue(metric.last_value, unit)}</span>
        </span>
        {thresholds.length ? (
          <span className="flex flex-wrap gap-x-2 text-xs text-fg3">
            {thresholds.map((l) => (
              <span key={`${l.tone}${l.v}`} className="inline-flex items-center gap-1">
                <span aria-hidden className={l.tone === "crit" ? "text-crit" : "text-warn"}>
                  <Icon name={l.tone} size={12} />
                </span>
                {l.label}
              </span>
            ))}
          </span>
        ) : null}
      </figcaption>
      <div
        ref={box}
        tabIndex={points.length ? 0 : -1}
        role="group"
        aria-roledescription={t("monitoring.chart.role")}
        aria-label={t("monitoring.chart.region", { label: metric.label })}
        onPointerMove={(e) => nearest(e.clientX)}
        onPointerLeave={() => setHover(null)}
        onFocus={() => setHover((h) => h ?? (points.length ? points.length - 1 : null))}
        onBlur={() => setHover(null)}
        onKeyDown={onKey}
        className={`relative rounded-xs bg-surface outline-offset-2 transition-opacity duration-(--dur-1) ${loading && points.length ? "opacity-60" : ""}`}
        style={{ height: PAD_T + PLOT_H + AXIS_H }}
      >
        {width === 0 ? null : points.length === 0 ? (
          <p className="absolute inset-0 m-0 flex items-center justify-center text-sm text-fg3">
            {loading ? t("monitoring.chart.loadingValues") : t("monitoring.chart.noValues")}
          </p>
        ) : (
          <svg width={width} height={PAD_T + PLOT_H + AXIS_H} aria-hidden="true" className="block overflow-visible">
            {ticks.map((t) => (
              <g key={t}>
                <line x1={PAD_L} x2={width - PAD_R} y1={y(t)} y2={y(t)} stroke="var(--line)" strokeWidth={1} />
                <text x={PAD_L - 6} y={y(t)} dy="0.32em" textAnchor="end" className="fill-fg3 text-[0.6875rem] tabular-nums">
                  {formatValue(t, unit)}
                </text>
              </g>
            ))}
            {xTicks.map((t, i) => (
              <text
                key={t}
                x={x(t)}
                y={PAD_T + PLOT_H + 15}
                textAnchor={i === 0 ? "start" : i === xTicks.length - 1 ? "end" : "middle"}
                className="fill-fg3 text-[0.6875rem] tabular-nums"
              >
                {timeLabel(t, spanMs)}
              </text>
            ))}
            <defs>
              <linearGradient id={gradId} x1="0" x2="0" y1="0" y2="1">
                <stop offset="0%" stopColor={color} stopOpacity={0.35} />
                <stop offset="100%" stopColor={color} stopOpacity={0} />
              </linearGradient>
            </defs>
            {look.style === "line"
              ? segs.map((s, i) =>
                  s.length > 1 ? (
                    <path
                      key={`a${i}`}
                      d={`M${s.map((p) => `${x(p[0])},${y(p[3])}`).join("L")}L${[...s].reverse().map((p) => `${x(p[0])},${y(p[2])}`).join("L")}Z`}
                      fill={color}
                      fillOpacity={0.1}
                    />
                  ) : null,
                )
              : null}
            {look.style === "area" || look.style === "step"
              ? segs.map((s, i) =>
                  s.length > 1 ? (
                    <path
                      key={`f${i}`}
                      d={`${look.style === "step" ? stepPath(s) : `M${s.map((p) => `${x(p[0])},${y(p[1])}`).join("L")}`}L${x(s[s.length - 1][0])},${baseY}L${x(s[0][0])},${baseY}Z`}
                      fill={`url(#${gradId})`}
                    />
                  ) : null,
                )
              : null}
            {look.style === "bars"
              ? points.map((p) => (
                  <rect key={`b${p[0]}`} x={x(p[0]) - barW / 2} y={Math.min(y(p[1]), baseY)} width={barW} height={Math.max(1, Math.abs(baseY - y(p[1])))} fill={color} fillOpacity={0.85} rx={1} />
                ))
              : null}
            {lines.map((l) => (
              <line
                key={`t${l.tone}${l.v}`}
                x1={PAD_L}
                x2={width - PAD_R}
                y1={y(l.v)}
                y2={y(l.v)}
                stroke={l.tone === "crit" ? "var(--crit)" : "var(--warn)"}
                strokeWidth={1}
                strokeDasharray="4 3"
              />
            ))}
            {look.style !== "bars"
              ? segs.map((s, i) =>
                  s.length > 1 ? (
                    <path
                      key={`l${i}`}
                      d={look.style === "step" ? stepPath(s) : `M${s.map((p) => `${x(p[0])},${y(p[1])}`).join("L")}`}
                      fill="none"
                      stroke={color}
                      strokeWidth={look.style === "area" ? 1.5 : 2}
                      strokeLinejoin="round"
                      strokeLinecap="round"
                    />
                  ) : (
                    <circle key={`l${i}`} cx={x(s[0][0])} cy={y(s[0][1])} r={3} fill={color} />
                  ),
                )
              : null}
            {last && !cur ? <circle cx={x(last[0])} cy={y(last[1])} r={4} fill={color} stroke="var(--surface)" strokeWidth={2} /> : null}
            {cur ? (
              <g>
                <line x1={x(cur[0])} x2={x(cur[0])} y1={PAD_T} y2={PAD_T + PLOT_H} stroke="var(--text-3)" strokeWidth={1} />
                <circle cx={x(cur[0])} cy={y(cur[1])} r={4} fill={color} stroke="var(--surface)" strokeWidth={2} />
              </g>
            ) : null}
          </svg>
        )}
        {cur ? (
          <div
            className="pointer-events-none absolute top-1 z-10 rounded-[6px] border border-line bg-surface px-2 py-1 text-xs shadow-(--shadow-float)"
            style={x(cur[0]) > width / 2 ? { right: width - x(cur[0]) + 8 } : { left: x(cur[0]) + 8 }}
          >
            <div className="text-sm font-semibold tabular-nums text-fg">{formatValue(cur[1], unit)}</div>
            {cur[2] !== cur[3] ? (
              <div className="tabular-nums text-fg2">
                {t("monitoring.chart.to", { a: formatValue(cur[2], unit), b: formatValue(cur[3], unit) })}
              </div>
            ) : null}
            <div className="text-fg3">{absTime(new Date(cur[0]).toISOString())}</div>
          </div>
        ) : null}
      </div>
      {stats ? (
        <table className="mt-2 w-full border-collapse text-xs" aria-label={t("monitoring.chart.statsAria", { label: metric.label })}>
          <thead>
            <tr className="text-fg3">
              <th scope="col" className="py-0.5 pr-2 text-left font-medium">{t("monitoring.chart.series")}</th>
              <th scope="col" className="px-2 text-right font-medium">{t("monitoring.chart.latest")}</th>
              <th scope="col" className="px-2 text-right font-medium">{t("monitoring.chart.min")}</th>
              <th scope="col" className="px-2 text-right font-medium">{t("monitoring.chart.max")}</th>
              <th scope="col" className="pl-2 text-right font-medium">{t("monitoring.chart.mean")}</th>
            </tr>
          </thead>
          <tbody>
            <tr className="tabular-nums">
              <th scope="row" className="py-0.5 pr-2 text-left font-normal">
                <span className="inline-flex items-center gap-1.5">
                  <span aria-hidden className="inline-block h-0.5 w-3 rounded-full" style={{ background: color }} />
                  <span className="font-mono">{metric.label}</span>
                </span>
              </th>
              <td className="px-2 text-right">{formatValue(last?.[1], unit)}</td>
              <td className="px-2 text-right">{formatValue(stats.min, unit)}</td>
              <td className="px-2 text-right">{formatValue(stats.max, unit)}</td>
              <td className="pl-2 text-right">{formatValue(stats.mean, unit)}</td>
            </tr>
          </tbody>
        </table>
      ) : null}
      <p id={descId} className="sr-only" aria-live="polite">
        {cur ? `${absTime(new Date(cur[0]).toISOString())}: ${formatValue(cur[1], unit)}` : t("monitoring.chart.values", { n: points.length })}
      </p>
      {points.length ? (
        <details className="mt-1 text-xs">
          <summary className="inline-flex min-h-8 cursor-pointer items-center text-fg2 max-md:min-h-11">{t("monitoring.chart.asTable")}</summary>
          <div className="max-h-64 overflow-y-auto">
            <table className="tbl">
              <caption>{t("monitoring.chart.tableCaption", { label: metric.label })}</caption>
              <thead>
                <tr>
                  <th scope="col"><span className="th-pad">{t("monitoring.chart.colTime")}</span></th>
                  <th scope="col" className="num"><span className="th-pad">{t("monitoring.chart.colMean")}</span></th>
                  <th scope="col" className="num"><span className="th-pad">{t("monitoring.chart.colMin")}</span></th>
                  <th scope="col" className="num"><span className="th-pad">{t("monitoring.chart.colMax")}</span></th>
                </tr>
              </thead>
              <tbody>
                {[...points].reverse().map((p) => (
                  <tr key={p[0]}>
                    <td>{absTime(new Date(p[0]).toISOString())}</td>
                    <td className="num tabular-nums">{formatValue(p[1], unit)}</td>
                    <td className="num tabular-nums">{formatValue(p[2], unit)}</td>
                    <td className="num tabular-nums">{formatValue(p[3], unit)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      ) : null}
      <MetricLookDialog
        open={editing}
        onClose={() => setEditing(false)}
        label={metric.label}
        value={own}
        fallback={{ style: look.style, color: look.color }}
        onChange={changeOwn}
      />
    </figure>
  );
}
