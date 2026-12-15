"use client";

import { useEffect } from "react";

/**
 * Markierter Text, Links und Bilder lassen sich nicht anfassen und wegziehen (das blasse Geisterfenster mit dem Text
 * sieht wie ein Fehler aus). Markieren und Kopieren bleiben unberührt. Ausgenommen sind Eingabefelder, in denen das
 * Verschieben von Text zum normalen Bearbeiten gehört.
 */
export function NoDrag() {
  useEffect(() => {
    const block = (e: DragEvent) => {
      const t = e.target;
      const el = t instanceof Element ? t : t instanceof Node ? t.parentElement : null;
      if (!el?.closest("input, textarea")) e.preventDefault();
    };
    // Capture-Phase: gilt auch für Bereiche, die eigene Ereignisse abfangen.
    document.addEventListener("dragstart", block, true);
    return () => document.removeEventListener("dragstart", block, true);
  }, []);
  return null;
}
