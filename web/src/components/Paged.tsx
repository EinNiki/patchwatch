"use client";

import { useEffect, useRef, type ReactNode } from "react";
import { Button } from "@/components/Controls";
import { num, useT } from "@/i18n";
import { pageOf } from "@/lib/pager";

/**
 * A list shown page by page, with "previous" and "next" below it as soon as there is more than one page. It wraps the
 * empty state too: when the list became shorter than `offset`, the page comes back empty and the last one is loaded.
 * `total`: number of entries over all pages, `undefined` while unknown. `what` names the list for screen readers.
 * `updating`: the entries and the total still belong to the previous page or filter. They are dimmed, and nothing is
 * concluded from the total yet.
 * A page with a sticky bar above the list sets its height as `--list-bar-h`, so that the bar does not cover the first rows.
 */
export function Paged({ what, offset, size, total, updating = false, onChange, children }: {
  what: string;
  offset: number;
  size: number;
  total: number | undefined;
  updating?: boolean;
  onChange: (offset: number) => void;
  children: ReactNode;
}) {
  const t = useT();
  const start = useRef<HTMLDivElement>(null);
  const page = total === undefined ? null : pageOf(offset, size, total);
  const valid = page?.offset ?? offset;
  useEffect(() => {
    if (!updating && valid !== offset) onChange(valid);
  });

  function go(to: number) {
    onChange(to);
    // Moves only when the start of the list is above the visible part.
    start.current?.scrollIntoView({ block: "nearest" });
  }

  const step = (to: number | null, label: string) => (
    <Button disabled={to === null} onClick={() => to !== null && go(to)}>
      {label}
    </Button>
  );
  return (
    <div>
      <div ref={start} className="scroll-mt-[calc(var(--topbar-h)+var(--list-bar-h,0rem))] md:scroll-mt-(--list-bar-h,0rem)" />
      <div className="updatable" data-updating={updating ? "" : undefined} aria-busy={updating || undefined}>
        {children}
      </div>
      {page && total !== undefined && total > size ? (
        <nav aria-label={t("pager.label", { what })} className="mt-3 flex flex-wrap items-center justify-between gap-2">
          <span className="text-sm text-fg3 tabular-nums" aria-live="polite">
            {t("pager.range", { from: num(page.from), to: num(page.to), total: num(total) })}
          </span>
          <div className="flex gap-2">
            {step(page.previous, t("pager.previous"))}
            {step(page.next, t("pager.next"))}
          </div>
        </nav>
      ) : null}
    </div>
  );
}
