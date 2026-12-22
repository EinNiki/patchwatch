import { test } from "node:test";
import assert from "node:assert/strict";
import { listNotices } from "../src/lib/packages.ts";

const NOW = Date.parse("2026-11-17T12:00:00Z");
const host = { installed: 10, truncated: false, apt_lists_updated_at: "2026-11-17T01:00:00Z", updates_listed: true };

test("Vollständige, aktuelle Liste: kein Hinweis", () => {
  assert.deepEqual(listNotices(host, NOW), []);
  assert.deepEqual(listNotices({ ...host, apt_lists_updated_at: "2026-11-10T13:00:00Z" }, NOW), []);
});

test("Paketlisten ab 7 Tagen und ohne Zeitangabe: Updates sind womöglich nicht bekannt", () => {
  const [old] = listNotices({ ...host, apt_lists_updated_at: "2026-11-10T11:00:00Z" }, NOW);
  assert.match(old!, /seit 7 Tagen/);
  assert.match(old!, /apt update/);
  assert.match(listNotices({ ...host, apt_lists_updated_at: null }, NOW)[0]!, /unbekannt/);
});

test("Abgeschnittene und fehlende Liste", () => {
  assert.match(listNotices({ ...host, truncated: true, installed: 20000 }, NOW)[0]!, /20\.000 Pakete begrenzt/);
  // Ohne Update-Liste sagt das Alter der Paketlisten nichts: nur ein Hinweis.
  const none = listNotices({ ...host, updates_listed: false, apt_lists_updated_at: null }, NOW);
  assert.equal(none.length, 1);
  assert.match(none[0]!, /Update-Liste/);
});

test("Mehrere Lücken werden alle genannt", () => {
  assert.equal(listNotices({ ...host, truncated: true, apt_lists_updated_at: null }, NOW).length, 2);
});

test("Windows: die Hinweise nennen die Windows-Suche statt apt", () => {
  const old = listNotices({ ...host, apt_lists_updated_at: "2026-11-01T11:00:00Z" }, NOW, true);
  assert.equal(old.length, 1);
  assert.match(old[0]!, /Windows .*seit 16 Tagen/);
  const none = listNotices({ ...host, updates_listed: false, apt_lists_updated_at: null }, NOW, true);
  assert.equal(none.length, 1);
  assert.match(none[0]!, /Windows/);
  for (const text of [...old, ...none]) assert.doesNotMatch(text, /apt|install\.sh/);
  assert.deepEqual(listNotices(host, NOW, true), []);
});
