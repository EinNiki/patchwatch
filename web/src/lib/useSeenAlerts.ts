import { useCallback, useSyncExternalStore } from "react";

const listeners = new Set<() => void>();
// Letzter gelesener Rohwert und daraus gebaute Menge: useSyncExternalStore braucht bei gleichem Inhalt dieselbe Referenz.
let cacheRaw: string | null = null;
let cacheSet: ReadonlySet<string> = new Set();
const EMPTY: ReadonlySet<string> = new Set();

function read(key: string): ReadonlySet<string> {
  let raw: string | null = null;
  try {
    raw = window.localStorage.getItem(key);
  } catch {
    return EMPTY;
  }
  if (raw === cacheRaw) return cacheSet;
  cacheRaw = raw;
  try {
    const list = raw ? (JSON.parse(raw) as unknown) : [];
    cacheSet = new Set(Array.isArray(list) ? list.filter((x): x is string => typeof x === "string") : []);
  } catch {
    cacheSet = new Set();
  }
  return cacheSet;
}

/**
 * Gelesene Meldungen (Komfortfunktion je Browser und Benutzer): gespeichert wird je Meldung eine Kennung samt Zustand,
 * z. B. „c12:2“. Ändert sich der Zustand, ist die Meldung wieder neu. Beim Markieren bleiben nur aktuelle Kennungen
 * gespeichert (die Liste wächst nicht). Ohne Speicher (privater Modus) ist nichts gelesen.
 */
export function useSeenAlerts(user: string): [ReadonlySet<string>, (current: string[]) => void] {
  const key = `pw-alerts-seen:${user}`;
  const seen = useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      window.addEventListener("storage", cb);
      return () => {
        listeners.delete(cb);
        window.removeEventListener("storage", cb);
      };
    },
    () => read(key),
    () => EMPTY,
  );
  const markAll = useCallback(
    (current: string[]) => {
      try {
        window.localStorage.setItem(key, JSON.stringify(current.slice(0, 500)));
      } catch {
        /* Speicher gesperrt: gilt dann nicht über das Neuladen hinaus */
      }
      listeners.forEach((l) => l());
    },
    [key],
  );
  return [seen, markAll];
}
