// Sichtbare Begriffe: "Report" und "Check-in" tauchen in der Oberfläche nicht mehr auf (intern bleiben sie).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { terms } from "../src/lib/terms.ts";

const read = (p: string) => readFileSync(new URL(`../src/${p}`, import.meta.url), "utf8");

test("Beschriftungen und Erklärtexte", () => {
  assert.equal(terms.dataLabel, "Zuletzt gemeldet");
  assert.equal(terms.activeLabel, "Zuletzt erreichbar");
  assert.equal(terms.fetchAction, "Daten jetzt abrufen");
  assert.match(terms.dataTip, /^Wann der Agent zuletzt vollständige Daten geschickt hat \(Kernel, Pakete, Updates\)\.$/);
  assert.match(terms.activeTip, /^Wann sich der Agent zuletzt kurz gemeldet hat\. Dabei werden keine Daten übertragen\.$/);
});

test("Oberflächen-Quellen nutzen die alten Begriffe nicht mehr als sichtbaren Text", () => {
  const old = /Daten zuletzt|Agent zuletzt aktiv|Letzter Report|Letzter Check-in|Noch kein Report|Noch keine Reports|Jetzt aktualisieren|jetzt aktualisieren|Alle aktualisieren|Reports anfordern|Report-Historie/;
  for (const f of ["app/(app)/agents/page.tsx", "app/(app)/page.tsx", "app/(app)/hosts/[id]/page.tsx", "app/(app)/settings/page.tsx", "components/HostDetails.tsx", "lib/status.ts", "lib/hostCves.ts"]) {
    assert.doesNotMatch(read(f), old, f);
  }
});
