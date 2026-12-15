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
