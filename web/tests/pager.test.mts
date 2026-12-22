// Seiten einer langen Liste: was der Pager zeigt und wohin „Zurück“ und „Weiter“ führen (src/lib/pager.ts).
import assert from "node:assert/strict";
import { test } from "node:test";
import { pageOf } from "../src/lib/pager.ts";

test("die erste, eine mittlere und die letzte Seite", () => {
  assert.deepEqual(pageOf(0, 50, 120), { offset: 0, from: 1, to: 50, previous: null, next: 50 });
  assert.deepEqual(pageOf(50, 50, 120), { offset: 50, from: 51, to: 100, previous: 0, next: 100 });
  assert.deepEqual(pageOf(100, 50, 120), { offset: 100, from: 101, to: 120, previous: 50, next: null });
});

test("eine genau volle letzte Seite hat keine leere Seite hinter sich", () => {
  assert.equal(pageOf(50, 50, 100).next, null);
  assert.equal(pageOf(0, 50, 50).next, null);
});

test("ist die Liste kürzer geworden, gilt ihre letzte Seite", () => {
  assert.deepEqual(pageOf(200, 50, 120), pageOf(100, 50, 120));
  assert.deepEqual(pageOf(100, 50, 100), pageOf(50, 50, 100));
  assert.equal(pageOf(50, 50, 0).offset, 0);
});

test("ein krummer Offset aus der Adresszeile führt nicht vor den Anfang", () => {
  assert.deepEqual(pageOf(30, 50, 120), { offset: 30, from: 31, to: 80, previous: 0, next: 80 });
  assert.equal(pageOf(-10, 50, 120).offset, 0);
});
