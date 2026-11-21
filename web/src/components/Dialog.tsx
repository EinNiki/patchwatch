"use client";

import { useEffect, useId, useRef } from "react";
import { useModal } from "@/components/useModal";
import { Button } from "@/components/Controls";
import { NavIcon } from "@/components/Icons";

/**
 * Modaler Dialog auf Basis von <dialog> (Fokusfalle, Klick auf den Hintergrund und Esc schließen, Scrollsperre, Fokus zurück; siehe `useModal`).
 * `dismissible=false`: Esc schließt nicht (z. B. solange ein Token nur jetzt sichtbar ist).
 */
export function Dialog({
  open,
  title,
  onClose,
  dismissible = true,
  wide = false,
  movable = false,
  footer,
  footerRef,
  children,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  dismissible?: boolean;
  /** Breites Fenster (64 rem) für Tabellen. */
  wide?: boolean;
  /** Verschiebbar (am Titel ziehen) und in der Größe änderbar (Ecke unten rechts); die Position gilt nur bis zum Schließen. */
  movable?: boolean;
  /** Feste Fußleiste (z. B. Abbrechen/Speichern): Kopf und Fuß bleiben stehen, nur der Inhalt dazwischen scrollt (genau ein Scrollbereich). */
  footer?: React.ReactNode;
  /** Wie `footer`, aber als leerer Platz, in den der Inhalt per Portal rendert (wenn der Formularzustand unterhalb des Dialogs liegt). */
  footerRef?: (el: HTMLDivElement | null) => void;
  children: React.ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useModal(ref, open, onClose, dismissible);
  const pos = useRef({ x: 0, y: 0 });
  // Beim Öffnen immer zentriert und in Standardgröße starten.
  useEffect(() => {
    if (!movable || !open || !ref.current) return;
    pos.current = { x: 0, y: 0 };
    ref.current.style.translate = "";
    ref.current.style.width = "";
    ref.current.style.height = "";
  }, [movable, open]);
  function startDrag(e: React.PointerEvent<HTMLDivElement>) {
    const d = ref.current;
    if (!movable || !d || (e.target as Element).closest("button")) return;
    const start = { px: e.clientX, py: e.clientY, x: pos.current.x, y: pos.current.y };
    const box = d.getBoundingClientRect();
    const move = (ev: PointerEvent) => {
      // Das Fenster bleibt mit mindestens 48 px im sichtbaren Bereich.
      const nx = Math.min(Math.max(start.x + ev.clientX - start.px, -box.left + start.x - box.width + 48), innerWidth - box.left + start.x - 48);
      const ny = Math.min(Math.max(start.y + ev.clientY - start.py, -box.top + start.y), innerHeight - box.top + start.y - 48);
      pos.current = { x: nx, y: ny };
      d.style.translate = `${nx}px ${ny}px`;
    };
    const up = () => { removeEventListener("pointermove", move); removeEventListener("pointerup", up); };
    addEventListener("pointermove", move);
    addEventListener("pointerup", up);
    e.preventDefault();
  }
  return (
    <dialog ref={ref} aria-labelledby={titleId} aria-modal="true" className={`${movable ? "" : "w-full"} ${movable ? "h-[min(44rem,90dvh)] max-h-[95dvh] min-h-48 min-w-72 max-w-[95vw] resize overflow-hidden open:flex flex-col" : wide ? "max-w-[64rem]" : "max-w-[40rem]"} ${movable ? (wide ? "w-[min(64rem,95vw)]" : "w-[min(40rem,95vw)]") : ""} ${footer || footerRef ? "max-h-[calc(100dvh-2rem)] flex-col overflow-hidden open:flex" : ""}`}>
      <div onPointerDown={startDrag} className={`mb-3 flex shrink-0 items-start justify-between gap-3 ${movable ? "cursor-move touch-none select-none" : ""}`}>
        <h2 id={titleId} className="text-lg font-semibold">
          {title}
        </h2>
        {/* X-Knopf nur, wo Schließen ohne Datenverlust möglich ist (nicht beim einmalig angezeigten Token/Passwort). */}
        {dismissible ? (
          <Button size="icon" aria-label="Schließen" title="Schließen" onClick={onClose} className="-mr-1 -mt-1">
            <NavIcon name="close" />
          </Button>
        ) : null}
      </div>
      {footer || footerRef ? (
        <>
          <div data-dialog-body className="-mx-1 min-h-0 flex-1 overflow-y-auto px-1">
            {children}
          </div>
          <div ref={footerRef} className="mt-3 shrink-0 border-t border-line pt-3">
            {footer}
          </div>
        </>
      ) : movable ? (
        <div className="min-h-0 flex-1 overflow-auto">{children}</div>
      ) : (
        children
      )}
    </dialog>
  );
}
