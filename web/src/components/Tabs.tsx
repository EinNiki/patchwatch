"use client";

import { useEffect, useRef } from "react";

/**
 * Reiter (WAI-ARIA-Muster): Pfeiltasten wechseln, nur der aktive Reiter ist per Tab erreichbar. Die Leiste und der Inhalt
 * gehören zusammen; `idPrefix` trennt mehrere Gruppen auf einer Seite. Höhe 32 px, Touch 44 px.
 * Too many tabs for the width (phone): the bar scrolls sideways, never the page, and keeps the active tab in view.
 */
export function Tabs<T extends string>({
  label,
  tabs,
  value,
  onChange,
  idPrefix = "",
  children,
}: {
  label: string;
  tabs: readonly { id: T; label: string }[];
  value: T;
  onChange: (id: T) => void;
  idPrefix?: string;
  children: React.ReactNode;
}) {
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});
  const bar = useRef<HTMLDivElement>(null);
  useEffect(() => {
    // Not scrollIntoView: that would also move the page up or down.
    const b = bar.current?.getBoundingClientRect();
    const a = refs.current[value]?.getBoundingClientRect();
    if (!b || !a) return;
    if (a.left < b.left) bar.current!.scrollLeft += a.left - b.left;
    else if (a.right > b.right) bar.current!.scrollLeft += a.right - b.right;
  }, [value]);
  function onKey(e: React.KeyboardEvent, i: number) {
    const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!d) return;
    e.preventDefault();
    const next = tabs[(i + d + tabs.length) % tabs.length]!;
    onChange(next.id);
    refs.current[next.id]?.focus();
  }
  return (
    <>
      <div ref={bar} role="tablist" aria-label={label} className="mb-4 flex gap-1 overflow-x-auto shadow-[inset_0_-1px_0_var(--line)] [scrollbar-width:none]">
        {tabs.map((t, i) => (
          <button
            key={t.id}
            ref={(el) => {
              refs.current[t.id] = el;
            }}
            type="button"
            role="tab"
            id={`${idPrefix}tab-${t.id}`}
            aria-selected={value === t.id}
            aria-controls={`${idPrefix}panel-${t.id}`}
            tabIndex={value === t.id ? 0 : -1}
            onClick={() => onChange(t.id)}
            onKeyDown={(e) => onKey(e, i)}
            className={`min-h-8 shrink-0 border-b-2 px-3 text-sm font-semibold whitespace-nowrap focus-visible:-outline-offset-2 max-md:min-h-11 ${value === t.id ? "border-accent text-fg" : "border-transparent text-fg2 hover:text-fg"}`}
          >
            {t.label}
          </button>
        ))}
      </div>
      <div role="tabpanel" id={`${idPrefix}panel-${value}`} aria-labelledby={`${idPrefix}tab-${value}`}>
        {children}
      </div>
    </>
  );
}
