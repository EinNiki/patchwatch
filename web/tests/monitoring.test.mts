import { test } from "node:test";
import assert from "node:assert/strict";
import {
  axisTicks,
  formatDuration,
  formatValue,
  freshnessText,
  isProblem,
  niceTicks,
  parseRange,
  passiveCurl,
  stateInfo,
  thresholdLines,
  valueDomain,
  type Point,
} from "../src/lib/monitoring.ts";

test("Zustände tragen Icon, Text und Ton; unbekannt und ausstehend sind nie grün", () => {
  assert.deepEqual([0, 1, 2, 3, null].map((s) => stateInfo(s as 0).tone), ["ok", "warn", "crit", "unknown", "unknown"]);
  assert.equal(stateInfo(null).label, "Ausstehend");
  assert.equal(stateInfo(2).label, "Kritisch");
  assert.ok(stateInfo(2).rank < stateInfo(3).rank && stateInfo(3).rank < stateInfo(1).rank);
  assert.deepEqual([0, 1, 2, 3, null].map((s) => isProblem(s as 0)), [false, true, true, true, false]);
});

test("Werte in kanonischer Einheit werden lesbar", () => {
  assert.equal(formatValue(0, "B"), "0 B");
  assert.equal(formatValue(1536, "B"), "1,5 KiB");
  assert.equal(formatValue(12 * 1024 ** 3, "B"), "12 GiB");
  assert.equal(formatValue(0.0125, "s"), "13 ms");
  assert.equal(formatValue(0.0005, "s"), "500 µs");
  assert.equal(formatValue(345, "s"), "6 min");
  assert.equal(formatValue(93_600, "s"), "26 h");
  assert.equal(formatValue(42.4, "%"), "42 %");
  assert.equal(formatValue(0.42, ""), "0,42");
  assert.equal(formatValue(null, "B"), "–");
  assert.equal(formatValue(Number.NaN, ""), "–");
  assert.equal(formatDuration(259_200), "3 Tage");
});

test("Achsen: runde Striche, Bytes in Zweierpotenzen, Prozent 0–100", () => {
  assert.deepEqual(niceTicks(0, 10, 4), [0, 2.5, 5, 7.5, 10]);
  assert.deepEqual(niceTicks(0, 0.42, 4), [0, 0.2, 0.4, 0.6]);
  const t = niceTicks(5, 5);
  assert.ok(t.length >= 2 && t[0] < 5 && t[t.length - 1] > 5);
  const b = axisTicks(0, 3 * 1024 ** 3, "B");
  assert.ok(b.every((x) => Number.isInteger(x / 1024 ** 3 * 4)), String(b));
  const pts: Point[] = [[0, 40, 30, 50], [1, 45, 41, 60]];
  assert.deepEqual(valueDomain(pts, "%", []), [0, 100]);
  assert.deepEqual(valueDomain(pts, "", [80]), [30, 80]);
  assert.deepEqual(valueDomain([], "", []), [0, 1]);
  assert.deepEqual(valueDomain(pts, "s", []), [0, 60]);
  // Weit entfernte Schwellen (Last 0,4, Schwelle 12) stauchen die Kurve nicht.
  assert.deepEqual(valueDomain([[0, 0.3, 0.2, 0.4]], "", [6, 12]), [0.2, 0.4]);
  assert.deepEqual(valueDomain([[0, 0.3, 0.2, 0.4]], "", [1]), [0.2, 1]);
});

test("Schwellen werden zu Linien, unendliche Grenzen nicht", () => {
  assert.deepEqual(thresholdLines({ start: 0, end: 80, inside: false, raw: "80" }), [80]);
  assert.deepEqual(thresholdLines({ start: 10, end: null, inside: false, raw: "10:" }), [10]);
  assert.deepEqual(thresholdLines({ start: null, end: 5, inside: false, raw: "~:5" }), [5]);
  assert.deepEqual(thresholdLines(null), []);
});

test("Zeitraum aus der URL nur aus der festen Liste", () => {
  assert.equal(parseRange("7d"), "7d");
  assert.equal(parseRange("2h"), "24h");
  assert.equal(parseRange(null), "24h");
});

test("Beispielbefehl enthält den Token nie, nur die Variable", () => {
  const c = passiveCurl("https://pw.example.org", 2, "CRITICAL - it's broken");
  assert.match(c, /\$PW_CHECK_TOKEN/);
  assert.match(c, /https:\/\/pw\.example\.org\/api\/v1\/passive$/);
  assert.match(c, /it'\\''s broken/);
  assert.doesNotMatch(c, /pwp_/);
  assert.equal(freshnessText({ kind: "passive", freshness_secs: 93_600, stale_state: 2 }), "nach 26 h ohne Meldung kritisch");
  assert.equal(freshnessText({ kind: "external", freshness_secs: 0, stale_state: 3 }), "vom Server geprüft");
});
