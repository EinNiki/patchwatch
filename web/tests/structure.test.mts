// Erzwingt einheitliche Seitenköpfe: jede Seite der App nutzt PageHeader, kein eigenes <h1> im Seitenkopf.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

/** All files below `dir` whose name matches. */
function files(dir: string, name: RegExp): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? files(p, name) : name.test(n) ? [p] : [];
  });
}

const ROOT = "src/app/(app)";
// Weiterleitungen ohne eigene Oberfläche dürfen keinen Kopf haben.
const NO_HEADER = new Set<string>(["src/app/(app)/packages/page.tsx"]);

test("jede Seite nutzt PageHeader und kein eigenes h1", () => {
  for (const p of files(ROOT, /^page\.tsx$/)) {
    if (NO_HEADER.has(p)) continue;
    const s = readFileSync(p, "utf8");
    assert.match(s, /<PageHeader[\s>]/, `${p}: PageHeader fehlt`);
    const own = [...s.matchAll(/<h1[^>]*>/g)].filter((m) => !m[0].includes("text-crit"));
    assert.equal(own.length, 0, `${p}: eigenes <h1> statt PageHeader`);
  }
});

test("PageHeader nimmt keine Knöpfe entgegen", () => {
  const s = readFileSync("src/components/PageHeader.tsx", "utf8");
  const sig = s.slice(s.indexOf("export function PageHeader"), s.indexOf("return", s.indexOf("export function PageHeader")));
  assert.doesNotMatch(sig, /children|actions/);
});

test("Entfernte Texte stehen nirgends mehr im Quelltext der Oberfläche", () => {
  for (const f of files("src", /\.(tsx?|css)$/)) {
    const s = readFileSync(f, "utf8");
    assert.doesNotMatch(s, /Gestrichelt:/, `${f}: Legende „Gestrichelt: …“`);
    // Geheimnisse kann niemand sehen (der Server liefert nie Klartext): kein Recht, keine Zeile, kein Text dazu.
    assert.doesNotMatch(s, /Kann Geheimnisse sehen|can_see_secrets/i, `${f}: „Kann Geheimnisse sehen“`);
    if (f.includes("users")) assert.doesNotMatch(s, /darf nicht/, `${f}: Text „darf nicht“ (Rechte sind Schalter)`);
  }
});

test("Rohe <button>: der Bestand darf nur schrumpfen (ESLint-Rahmen)", () => {
  const cfg = readFileSync("eslint.config.mjs", "utf8");
  const listed = [...cfg.matchAll(/^\s+"(src\/[^"]+)",$/gm)].map((m) => m[1]);
  for (const f of listed) assert.match(readFileSync(f, "utf8"), /<button/, `${f}: steht in der Liste, enthält aber keinen rohen <button> mehr (aus der Liste entfernen)`);
});

test("Links gibt es nur über den gemeinsamen Baustein Link (ohne automatisches Vorausladen)", () => {
  const direct = files("src", /\.tsx?$/).filter((f) => !f.endsWith("components/Link.tsx") && /["']next\/link["']/.test(readFileSync(f, "utf8")));
  assert.deepEqual(direct, []);
  assert.match(readFileSync("src/components/Link.tsx", "utf8"), /prefetch=\{false\}/);
});

test("Tabellenzellen kürzen nie selbst: `truncate` wirkt dort nur mit fester Breite und verbreitert sonst die Seite", () => {
  for (const f of files("src", /\.tsx$/)) assert.doesNotMatch(readFileSync(f, "utf8"), /<td[^>]*className="[^"]*\btruncate\b/, `${f}: truncate gehört auf ein Element in der Zelle`);
});

test("Reiter gibt es nur über den gemeinsamen Baustein Tabs", () => {
  for (const f of files("src", /\.tsx$/)) {
    if (f.endsWith("components/Tabs.tsx")) continue;
    assert.doesNotMatch(readFileSync(f, "utf8"), /role="tablist"/, `${f}: eigene Reiter statt <Tabs>`);
  }
});

test("Container-Oberfläche ist nur Anzeige: gemeinsame Bausteine, Befehl nur zum Kopieren, einzige Schreibaktion ist der Prüf-Anstoß", () => {
  for (const f of ["src/components/HostContainers.tsx", "src/components/ContainerVerdict.tsx", "src/app/(app)/containers/page.tsx"]) {
    const s = readFileSync(f, "utf8");
    assert.doesNotMatch(s, /<button[\s>]/, `${f}: rohes <button> statt Button`);
    assert.doesNotMatch(s, /dangerouslySetInnerHTML/, `${f}: kein ungeprüftes HTML`);
    const writes = [...s.matchAll(/api\.(post|put|patch|del|delWithBody)\(\s*([`"'][^`"']*)/g)].map((m) => `${m[1]} ${m[2]}`);
    for (const w of writes) assert.equal(w, "post \"/containers/check", `${f}: unerwartete Schreibaktion ${w}`);
  }
  assert.match(readFileSync("src/components/ContainerVerdict.tsx", "utf8"), /<CodeField/, "Befehl wird über CodeField angezeigt (kopieren, nie ausführen)");
});

test("Monitoring-Oberfläche: gemeinsame Bausteine, kein ungeprüftes HTML, Schreibaktionen nur an die Monitoring-API", () => {
  const parts = [
    "src/components/MetricChart.tsx",
    "src/components/ChecksTable.tsx",
    "src/components/ChecksSummary.tsx",
    "src/components/CheckDialogs.tsx",
    "src/components/HostChecks.tsx",
    "src/components/MonitoringSettingsForm.tsx",
    "src/app/(app)/checks/page.tsx",
    "src/app/(app)/checks/[id]/page.tsx",
  ];
  for (const f of parts) {
    const s = readFileSync(f, "utf8");
    assert.doesNotMatch(s, /<button[\s>]/, `${f}: rohes <button> statt Button`);
    assert.doesNotMatch(s, /dangerouslySetInnerHTML|innerHTML/, `${f}: Ausgaben der Plugins nie als HTML`);
    assert.doesNotMatch(s, /<select[\s>]/, `${f}: Auswahl nur über Select`);
    const writes = [...s.matchAll(/api\.(post|put|patch|del|delWithBody)\(\s*([`"'][^`"']*)/g)].map((m) => m[2].slice(1));
    for (const w of writes) assert.match(w, /^\/monitoring\//, `${f}: unerwartete Schreibaktion ${w}`);
  }
  // Der Token eines passiven Checks erscheint nur im Einmal-Dialog (CodeField), nie in einem Beispielbefehl.
  const dialogs = readFileSync("src/components/CheckDialogs.tsx", "utf8");
  assert.match(dialogs, /<CodeField className="mb-4" text=\{token\}/);
  assert.match(dialogs, /PW_CHECK_TOKEN=\$\(cat /);
});
