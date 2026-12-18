import { useCallback, useSyncExternalStore } from "react";

const listeners = new Set<() => void>();
// Je Schlüssel letzter Rohwert und daraus gebaute Menge: useSyncExternalStore braucht bei gleichem Inhalt dieselbe Referenz.
const cache = new Map<string, { raw: string | null; set: ReadonlySet<string> }>();
const EMPTY: ReadonlySet<string> = new Set();

function read(key: string): ReadonlySet<string> {
  let raw: string | null = null;
  try {
    raw = window.localStorage.getItem(key);
  } catch {
    return EMPTY;
  }
  const hit = cache.get(key);
  if (hit && hit.raw === raw) return hit.set;
  let set: ReadonlySet<string> = EMPTY;
  try {
    const list = raw ? (JSON.parse(raw) as unknown) : [];
    set = new Set(Array.isArray(list) ? list.filter((x): x is string => typeof x === "string") : []);
  } catch {
    /* kaputter Wert: leer */
  }
  cache.set(key, { raw, set });
  return set;
}

function write(key: string, list: string[]) {
  try {
    window.localStorage.setItem(key, JSON.stringify(list.slice(0, 500)));
  } catch {
    /* Speicher gesperrt: gilt dann nicht über das Neuladen hinaus */
  }
  listeners.forEach((l) => l());
}

function subscribe(cb: () => void) {
  listeners.add(cb);
  window.addEventListener("storage", cb);
  return () => {
    listeners.delete(cb);
    window.removeEventListener("storage", cb);
  };
}

/**
 * Gelesene und entfernte Meldungen (Komfortfunktion je Browser und Benutzer). Gespeichert wird je Meldung eine Kennung
 * samt Zustand, z. B. „c12:2“: Ändert sich der Zustand, ist die Meldung wieder neu und wieder sichtbar. Beim Schreiben
 * bleiben nur Kennungen aktueller Meldungen erhalten (die Listen wachsen nicht). Ohne Speicher gilt nichts als gelesen.
 */
export function useAlertMarks(user: string) {
  const seenKey = `pw-alerts-seen:${user}`;
  const hiddenKey = `pw-alerts-hidden:${user}`;
  const seen = useSyncExternalStore(subscribe, () => read(seenKey), () => EMPTY);
  const hidden = useSyncExternalStore(subscribe, () => read(hiddenKey), () => EMPTY);
  /** Alle aktuellen Meldungen als gelesen markieren. */
  const markAllRead = useCallback((current: string[]) => write(seenKey, current), [seenKey]);
  /** Meldungen ausblenden (gelten zugleich als gelesen); `current` begrenzt die gespeicherte Liste auf aktuelle Kennungen. */
  const hide = useCallback(
    (sigs: string[], current: string[]) => {
      const now = new Set(current);
      const keep = (s: ReadonlySet<string>) => [...s].filter((x) => now.has(x));
      write(hiddenKey, [...new Set([...keep(read(hiddenKey)), ...sigs])]);
      write(seenKey, [...new Set([...keep(read(seenKey)), ...sigs])]);
    },
    [hiddenKey, seenKey],
  );
  /** Ausgeblendete Meldungen wieder zeigen. */
  const unhideAll = useCallback(() => write(hiddenKey, []), [hiddenKey]);
  return { seen, hidden, markAllRead, hide, unhideAll };
}
