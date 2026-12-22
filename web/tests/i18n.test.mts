import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { de } from "../src/i18n/de.ts";
import { en } from "../src/i18n/en.ts";

test("de und en haben dieselben Schlüssel, keine leeren Texte", () => {
  assert.deepEqual(Object.keys(en).sort(), Object.keys(de).sort());
  for (const [k, v] of [...Object.entries(de), ...Object.entries(en)]) assert.ok(String(v).trim(), k);
});

test("Platzhalter stimmen in beiden Sprachen überein", () => {
  const ph = (s: string) => (s.match(/\{\w+\}/g) ?? []).sort().join();
  for (const k of Object.keys(de) as (keyof typeof de)[]) assert.equal(ph(en[k]), ph(de[k]), k);
});

test("Jeder Text wird im Code verwendet", () => {
  const src = new URL("../src/", import.meta.url);
  const code = (readdirSync(src, { recursive: true }) as string[])
    .filter((f) => /\.tsx?$/.test(f) && !f.startsWith("i18n/locales/"))
    .map((f) => readFileSync(new URL(f, src), "utf8"))
    .join("\n");
  const named = new Set(code.match(/(?<=["'`])\w+(\.\w+)+(?=["'`])/g));
  // Zusammengesetzte Schlüssel: `bereich.art.${name}`.
  const prefixes = [...code.matchAll(/`(\w+\.[\w.]*)\$\{/g)].map((m) => m[1]!);
  assert.deepEqual(Object.keys(de).filter((k) => !named.has(k) && !prefixes.some((p) => k.startsWith(p))), []);
});

import { format, fromAcceptLanguage, parseLang } from "../src/i18n/lang.ts";

test("Sprachwahl: Cookie-Wert prüfen, Accept-Language auswerten, Rückfall Deutsch", () => {
  assert.equal(parseLang("en"), "en");
  assert.equal(parseLang("fr"), null);
  assert.equal(parseLang(undefined), null);
  assert.equal(fromAcceptLanguage("en-US,en;q=0.9,de;q=0.8"), "en");
  assert.equal(fromAcceptLanguage("fr-FR,de;q=0.5"), "de");
  assert.equal(fromAcceptLanguage("fr-FR"), "de");
  assert.equal(fromAcceptLanguage(null), "de");
});

test("format ersetzt bekannte Platzhalter und lässt unbekannte stehen", () => {
  assert.equal(format("Hallo {name}, {x}", { name: "Ada" }), "Hallo Ada, {x}");
});

import { setActiveLang } from "../src/i18n/dict.ts";
import { translateServer } from "../src/i18n/serverMessages.ts";

test("Servermeldungen: englisch nur bei englischer Oberfläche, Unbekanntes bleibt", () => {
  setActiveLang("de");
  assert.equal(translateServer("Host nicht gefunden"), "Host nicht gefunden");
  setActiveLang("en");
  assert.equal(translateServer("Host nicht gefunden"), "Host not found");
  assert.equal(translateServer("Etwas ganz Neues"), "Etwas ganz Neues");
  setActiveLang("de");
});

import { readdirSync, readFileSync, statSync } from "node:fs";

/** Alle .ts/.tsx unter src/ außer den Wörterbüchern. */
function sources(dir: URL, out: URL[] = []): URL[] {
  for (const name of readdirSync(dir)) {
    const u = new URL(name + (statSync(new URL(name, dir)).isDirectory() ? "/" : ""), dir);
    if (u.pathname.endsWith("/i18n/")) continue;
    if (name.endsWith("/")) continue;
    if (statSync(u).isDirectory()) sources(u, out);
    else if (/\.tsx?$/.test(name)) out.push(u);
  }
  return out;
}

test("keine deutschen Anzeigetexte mehr außerhalb der Wörterbücher (Umlaute in Zeichenketten und JSX-Text)", () => {
  // Erlaubt: Vergleiche mit Servertexten und Zeichenumwandlung für Nagios-Namen.
  const allowed = [/useAuth außerhalb/, /nächster Versuch/, /HUNG_ERRORS/, /\.replace\(\/ä\/g/, /startsWith\("SBOM wird importiert"/];
  const bad: string[] = [];
  for (const u of sources(new URL("../src/", import.meta.url))) {
    // Blockkommentare entfernen (Zeilen bleiben erhalten, damit die Nummern stimmen).
    const text = readFileSync(u, "utf8").replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ""));
    text.split("\n").forEach((line, i) => {
      const code = line.replace(/(^|\s)\/\/.*$/, "");
      if (!/[äöüÄÖÜß]/.test(code)) return;
      if (allowed.some((a) => a.test(code))) return;
      bad.push(`${u.pathname.split("/src/")[1]}:${i + 1}: ${line.trim().slice(0, 90)}`);
    });
  }
  assert.deepEqual(bad, []);
});
