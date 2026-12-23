"use client";

import { useEffect, useId, useRef } from "react";
import { useModal } from "@/components/useModal";
import { Button } from "@/components/Controls";
import { NavIcon } from "@/components/Icons";
import { useT } from "@/i18n";
import { useMediaQuery } from "@/lib/useMediaQuery";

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
  tall = false,
  floating: canFloat = false,
  sizeKey,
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
  /** Hohes Fenster (44 rem) mit scrollendem Inhalt, z. B. für lange Tabellen. */
  tall?: boolean;
  /** For looking something up: from 768 px on the page behind stays usable, the window can be moved and stays open. */
  floating?: boolean;
  /** Schlüssel, unter dem die gewählte Größe gemerkt wird (Standard: der Titel). Fenster mit wechselndem Titel setzen ihn fest. */
  sizeKey?: string;
  /** Feste Fußleiste (z. B. Abbrechen/Speichern): Kopf und Fuß bleiben stehen, nur der Inhalt dazwischen scrollt (genau ein Scrollbereich). */
  footer?: React.ReactNode;
  /** Wie `footer`, aber als leerer Platz, in den der Inhalt per Portal rendert (wenn der Formularzustand unterhalb des Dialogs liegt). */
  footerRef?: (el: HTMLDivElement | null) => void;
  children: React.ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const t = useT();
  const titleId = useId();
  const floating = useMediaQuery("(min-width: 768px)") && canFloat;
  useModal(ref, open, onClose, dismissible, floating);
  const pos = useRef({ x: 0, y: 0 });
  const storeKey = `pw-dialog-size:${sizeKey ?? title}`;
  // Verschieben und Größe ändern gibt es nur auf großen Bildschirmen; unter 768 px ist der Dialog ein Bottom-Sheet.
  const desktop = () => typeof matchMedia === "function" && matchMedia("(min-width: 768px)").matches;

  // Beim Öffnen: Position immer zentriert (nicht gemerkt), Größe wie zuletzt gewählt (gemerkt, nur auf diesem Gerät).
  useEffect(() => {
    const d = ref.current;
    if (!open || !d) return;
    pos.current = { x: 0, y: 0 };
    d.style.translate = "";
    d.style.width = "";
    d.style.height = "";
    if (!desktop()) return;
    try {
      const v = JSON.parse(localStorage.getItem(storeKey) ?? "null") as { w?: number; h?: number } | null;
      if (v && Number.isFinite(v.w) && Number.isFinite(v.h)) {
        d.style.width = `${Math.min(Math.max(v.w!, 288), innerWidth * 0.95)}px`;
        d.style.height = `${Math.min(Math.max(v.h!, 192), innerHeight * 0.95)}px`;
      }
    } catch {
      /* Speicher nicht verfügbar: Standardgröße */
    }
  }, [open, storeKey]);

  // Größenänderung über die Ecke unten rechts (nativ per CSS `resize`): beim Loslassen die Größe merken.
  function onDialogPointerDown(e: React.PointerEvent<HTMLDialogElement>) {
    const d = ref.current;
    if (!d || e.target !== d || !desktop()) return;
    const r = d.getBoundingClientRect();
    if (e.clientX < r.right - 24 || e.clientY < r.bottom - 24) return;
    const up = () => {
      removeEventListener("pointerup", up);
      try {
        const n = d.getBoundingClientRect();
        localStorage.setItem(storeKey, JSON.stringify({ w: Math.round(n.width), h: Math.round(n.height) }));
      } catch {
        /* nicht gespeichert */
      }
    };
    addEventListener("pointerup", up);
  }

  function startDrag(e: React.PointerEvent<HTMLDivElement>) {
    const d = ref.current;
    if (!d || !desktop() || (e.target as Element).closest("button")) return;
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
  const cls = [
    "w-full",
    floating ? "md:w-[min(44rem,60vw)]" : wide ? "max-w-[64rem] md:w-[min(64rem,95vw)]" : "max-w-[40rem] md:w-[min(40rem,95vw)]",
    // Ab 768 px: Größe änderbar (Ecke unten rechts) und bis 95 % des Fensters erweiterbar.
    "md:max-h-[95dvh] md:min-h-48 md:min-w-72 md:max-w-[95vw] md:resize md:overflow-auto",
    tall ? "md:h-[min(44rem,90dvh)] open:flex flex-col md:overflow-hidden" : "",
    floating ? "pw-floating" : "",
    footer || footerRef ? "max-h-[calc(100dvh-2rem)] flex-col overflow-hidden open:flex" : "",
  ].join(" ");
  return (
    <dialog ref={ref} aria-labelledby={titleId} aria-modal={!floating} onPointerDown={onDialogPointerDown} className={cls}>
      <div onPointerDown={startDrag} className="mb-3 flex shrink-0 items-start justify-between gap-3 md:cursor-move md:touch-none md:select-none">
        <h2 id={titleId} className="text-lg font-semibold">
          {title}
        </h2>
        {/* X-Knopf nur, wo Schließen ohne Datenverlust möglich ist (nicht beim einmalig angezeigten Token/Passwort). */}
        {dismissible ? (
          <Button size="icon" aria-label={t("common.close")} title={t("common.close")} onClick={onClose} className="-mr-1 -mt-1">
            <NavIcon name="close" />
          </Button>
        ) : null}
      </div>
      {footer || footerRef ? (
        <>
          <div data-dialog-body className="-mx-1 min-h-0 flex-1 overflow-x-hidden overflow-y-auto px-1">
            {children}
          </div>
          <div ref={footerRef} className="mt-3 shrink-0 border-t border-line pt-3">
            {footer}
          </div>
        </>
      ) : tall ? (
        <div className="min-h-0 flex-1 overflow-auto">{children}</div>
      ) : (
        children
      )}
    </dialog>
  );
}
