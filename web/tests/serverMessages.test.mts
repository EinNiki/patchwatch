import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { setActiveLang } from "../src/i18n/dict.ts";
import { translateServer } from "../src/i18n/serverMessages.ts";
import { SERVER_TEXTS } from "../src/i18n/serverTexts.ts";

// The server answers in German; the English UI translates its sentences. This reads the sentences from the server's sources,
// so a new one without an English version fails here instead of showing up as German text on an English page.
const SERVER = new URL("../../server/src/", import.meta.url);

/** Files whose texts never reach the UI. */
const NOT_SHOWN = [
  /^config\.rs$/, // start-up errors in the server log
  /^error\.rs$/, // the UI has its own texts for these status codes (`describeApiError`)
  /^status\.rs$/, // only in notifications
  /^main\.rs$/, // command line
  /^notify\/messages\.rs$/, // the notifications themselves, German by design
  /^notify\/crypto\.rs$/, // wrapped by the callers
  /^routes\/(report|grafana)\.rs$/, // answers to agents and to Grafana
  /^containers\/intake\.rs$/, // answers to agents
];

/** Single texts that never reach the UI, with the reason. */
const NOT_SHOWN_TEXTS = new Set<string>([
  // Labels of the notifications.
  "behoben", "gefixt installiert, Neustart nötig", "Fix angekündigt", "nicht betroffen",
  // Start-up configuration, in the log.
  "MONITOR_ALLOWED_TARGETS: ungültiges Netz {}", "MONITOR_ALLOWED_TARGETS: ungültige Präfixlänge in {}", "MONITOR_ALLOWED_TARGETS: ungültiger Eintrag {}",
  "PATCHWATCH_SBOM_SERVER_URL muss mit http:// oder https:// beginnen", "unbekannter Job-Typ {}",
  // Answers to the agent.
  "schema_version: nur 1", "höchstens {} Checks", "defined: ungültiger oder doppelter Name", "defined: interval_secs 30 bis 86400",
  "defined: category system, backup oder other", "defined: max_check_attempts 1 bis 10", "results: Name fehlt in defined oder ist doppelt",
  "results: Ausgabe zu lang", "results: exit_code 0 bis 255",
  // Ends an output of several KiB, which is shown as it is.
  "[Ausgabe gekürzt]",
]);

const GERMAN =
  /[äöüÄÖÜß]|\b(der|die|das|ist|sind|nicht|kein|keine|und|oder|wird|fehlt|fehlen|nur|mit|ohne|zu|bis|Zahl|Zeichen|bereits|noch|schon|Quelle|Laut|muss|ein|eine|[Uu]nbekannt\w*|erwartet|veraltet|betroffen|behoben|Fehler|Lauf|Seite|Seiten|lesen|setzen|ansehen|senden|einrichten|abrufen|importiert|Benutzer|Einstellungen|leer|Benachrichtigungen|[Kk]eine?[mnrs]?|Leere|Fehler\w*|[A-Z]\w*fehler|fehlgeschlagen|abgebrochen|abgelehnt|abgelaufen|gesperrte|unlesbar|Format|antwortet|nach|seit|in Tagen|in Stunden|in Minuten|gesamte|ab|Lege|Fertig|Das|Neue|Einen|Recht|verwalten|erneuern|voraus|voraussichtlich|angeben|Absender|Tage|Antworten)\b/;

/** All string literals of a Rust source without its test module: text with `{}` for every placeholder, and the code before it. */
function literals(source: string): { text: string; before: string }[] {
  const cut = source.search(/#\[cfg\(test\)\]\s*mod /);
  const code = cut < 0 ? source : source.slice(0, cut);
  const out = [];
  // Comments, raw strings and character literals first, so that their quotes do not count as the start of a string.
  for (const m of code.matchAll(/\/\/[^\n]*|\br(#*)"[\s\S]*?"\1|'(?:\\.|[^'\\])'|"((?:[^"\\]|\\[\s\S])*)"/g)) {
    if (m[2] === undefined) continue;
    const text = m[2]
      .replace(/\\\n\s*/g, "")
      .replace(/\\n/g, "\n")
      .replace(/\\(.)/g, "$1")
      .replace(/\{\{|\}\}|\{[^{}]*\}/g, (p) => (p === "{{" ? "{" : p === "}}" ? "}" : "{}"))
      // Performance data is cut off before an output is shown.
      .replace(/ \| \w+=.*$/, "");
    out.push({ text, before: code.slice(Math.max(0, m.index - 300), m.index).split(";").at(-1)! });
  }
  return out;
}

const files = existsSync(SERVER) ? (readdirSync(SERVER, { recursive: true }) as string[]).filter((f) => f.endsWith(".rs")).sort() : [];
const all = files.map((file) => ({ file, found: literals(readFileSync(new URL(file, SERVER), "utf8")) }));

/** Answers with these errors show a fixed text of the UI (see `describeApiError`); the others here go to the log or to serde. */
const ELSEWHERE = /(?:\b(?:info|warn|error|debug|trace)!\(|\.expect\(|Forbidden\(|TooMany\w*\(|Internal\(|write_str\(|\bquery\w*(?:::<[^(]*>)?\()[^;]*$/;
const SQL = /\b(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\b/;

test("jeder deutsche Servertext, den die Oberfläche zeigt, hat eine englische Fassung", () => {
  assert.ok(files.length > 50, "server sources not found");
  const keys = Object.keys(SERVER_TEXTS);
  setActiveLang("en");
  const missing = all
    .filter(({ file }) => !NOT_SHOWN.some((f) => f.test(file)))
    .flatMap(({ file, found }) =>
      found
        .filter(({ text, before }) => GERMAN.test(text) && !SQL.test(text) && !ELSEWHERE.test(before) && !NOT_SHOWN_TEXTS.has(text))
        // Parts of a sentence count when a longer entry contains them.
        .filter(({ text }) => !(text in SERVER_TEXTS) && !keys.some((k) => k.includes(text)))
        .map(({ text }) => `${file}: ${text}`)
        // Sentences that a statement writes itself.
        .concat(found.flatMap(({ text }) => [...text.matchAll(/\b(?:error|step) = '([^']+)'/g)].filter((m) => !(m[1]! in SERVER_TEXTS)).map((m) => `${file}: ${m[1]}`))),
    );
  setActiveLang("de");
  assert.deepEqual([...new Set(missing)], []);
});

test("keine Übersetzung für Servertexte, die es nicht mehr gibt", () => {
  const corpus = all.flatMap(({ found }) => found.map((l) => l.text)).join("\u0000");
  assert.deepEqual(Object.keys(SERVER_TEXTS).filter((k) => !k.split("{}").every((part) => corpus.includes(part.trim()))), []);
});

test("die englische Fassung behält alle eingesetzten Werte", () => {
  const holes = (s: string) => s.split("{}").length;
  assert.deepEqual(Object.entries(SERVER_TEXTS).filter(([de, en]) => holes(de) !== holes(en) || !en.trim()), []);
});

test("eingesetzte Werte bleiben stehen, zusammengesetzte Sätze werden ganz übersetzt", () => {
  const cases: [string, string][] = [
    ["Host nicht gefunden", "Host not found"],
    ["Passwort: mindestens 12 Zeichen", "Password: at least 12 characters"],
    ["Debian: behoben in 6.1.153-1; laufender Kernel 6.1.158-1 enthält den Fix.", "Debian: fixed in 6.1.153-1; the running kernel 6.1.158-1 contains the fix."],
    ["Laut Debian behoben ab 1.2-3 (installiert 1.2-4); nicht abschließend, weil die Paketliste veraltet ist.", "Debian says fixed in 1.2-3 (installed 1.2-4); not conclusive because the package list is outdated."],
    ["Quelle Ubuntu: für noble fehlen aktuelle Massendaten (noch nicht importiert)", "Source Ubuntu: current bulk data for noble missing (not imported yet)"],
    ["Ubuntu meldet 503, Lauf unterbrochen (bisherige Seiten bleiben gespeichert)", "Ubuntu reports 503, run interrupted (pages so far are kept)"],
    ["Erstabruf läuft: Seite 12 von etwa 90 (Schätzung); Horizont ab 2025-12-01; 3 Läufe seit Beginn, bis zu 100 Seiten pro Lauf", "Initial fetch running: page 12 of about 90 (estimate); going back to 2025-12-01; 3 runs since the start, up to 100 pages per run"],
    ["Quelle CISA KEV veraltet", "Source CISA KEV outdated"],
    ["Konfiguration ungültig: Server-URL: Host nicht auflösbar", "Invalid configuration: Server URL: host cannot be resolved"],
    ["Muster: muss genau einmal {username} enthalten, z. B. uid={username},ou=people,dc=firma,dc=de", "Pattern: must contain {username} exactly once, e.g. uid={username},ou=people,dc=company,dc=com"],
    ["Netzwerkfehler: timeout, nächster Versuch in 12 Minuten", "Network error: timeout, next attempt in 12 minutes"],
    ["TCP OK - 3 ms", "TCP OK - 3 ms"],
    ["constructor", "constructor"],
    ["Etwas ganz Neues", "Etwas ganz Neues"],
  ];
  setActiveLang("en");
  for (const [de, en] of cases) assert.equal(translateServer(de), en);
  setActiveLang("de");
  for (const [de] of cases) assert.equal(translateServer(de), de);
});
