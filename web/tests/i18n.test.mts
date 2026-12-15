import { test } from "node:test";
import assert from "node:assert/strict";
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
