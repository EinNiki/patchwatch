/**
 * Liest Nagios-Objektdateien (`define service { ... }`) für den Import. Rein clientseitig: Es entstehen nur
 * Checks im Server; ausgeführt wird nichts (weder hier noch auf Hosts).
 */
export interface NagiosService {
  /** Name im patchwatch-Format (A–Z a–z 0–9 . _ -, höchstens 64 Zeichen). */
  name: string;
  /** Originaltext von `service_description`. */
  description: string;
  /** Erster Host aus `host_name` (Nagios erlaubt Listen), sonst leer. */
  host: string;
  command: string;
}

export const MAX_IMPORT_SERVICES = 200;
export const MAX_IMPORT_BYTES = 512 * 1024;

/** Nagios-Beschreibungen enthalten oft Leerzeichen und Umlaute; hier wird auf den erlaubten Zeichensatz abgebildet. */
export function toCheckName(s: string): string {
  return s
    .trim()
    .replace(/ä/g, "ae").replace(/ö/g, "oe").replace(/ü/g, "ue").replace(/Ä/g, "Ae").replace(/Ö/g, "Oe").replace(/Ü/g, "Ue").replace(/ß/g, "ss")
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
}

export function parseNagiosServices(text: string): NagiosService[] {
  const out: NagiosService[] = [];
  // Kommentarzeilen (# oder ;) entfernen, dann die Blöcke `define service { ... }` einzeln lesen.
  const clean = text.replace(/^\s*[#;].*$/gm, "");
  const re = /define\s+service\s*\{([^}]*)\}/gi;
  for (const m of clean.matchAll(re)) {
    const f: Record<string, string> = {};
    for (const line of m[1].split("\n")) {
      const t = line.replace(/\s;.*$/, "").trim();
      const i = t.search(/\s/);
      if (i > 0) f[t.slice(0, i).toLowerCase()] = t.slice(i).trim();
    }
    const description = f.service_description ?? "";
    const name = toCheckName(description);
    if (!name) continue;
    out.push({ name, description, host: (f.host_name ?? "").split(",")[0].trim(), command: (f.check_command ?? "").split("!")[0] });
  }
  return out;
}
