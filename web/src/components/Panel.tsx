import type { ReactNode } from "react";

/** Kasten mit Titelleiste (Thruk-Stil): Rahmen, abgesetzter Titel, optional Fußzeile. */
export function Panel({ title, children, footer, className = "", actions }: { title: ReactNode; children: ReactNode; footer?: ReactNode; className?: string; actions?: ReactNode }) {
  return (
    <section className={`min-w-0 overflow-hidden rounded-sm border border-line bg-surface ${className}`}>
      <div className="flex items-center justify-between gap-2 border-b border-line bg-sunk px-3 py-1.5">
        <h2 className="m-0 text-[0.8125rem] font-semibold">{title}</h2>
        {actions}
      </div>
      <div className="min-w-0">{children}</div>
      {footer ? <div className="border-t border-line bg-sunk px-3 py-1 text-xs text-fg2">{footer}</div> : null}
    </section>
  );
}

/** Schlüssel-Wert-Zeilen in einem Panel (zweispaltig, Schlüssel gedämpft). */
export function Rows({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="m-0 grid grid-cols-[minmax(7rem,max-content)_1fr] gap-x-4 gap-y-1 px-3 py-2 text-sm">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-fg3">{k}</dt>
          <dd className="m-0 min-w-0 [overflow-wrap:anywhere]">{v}</dd>
        </div>
      ))}
    </dl>
  );
}
