import { readFile } from "node:fs/promises";
import ts from "typescript";

/** Transpiliert TypeScript-Dateien beim Laden (nur Typen entfernen, keine Prüfung; die Prüfung macht `npm run typecheck`). */
export async function load(url, context, nextLoad) {
  if (/\.m?ts$/.test(url)) {
    const source = await readFile(new URL(url), "utf8");
    const out = ts.transpileModule(source, {
      compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
      fileName: url,
    });
    return { format: "module", source: out.outputText, shortCircuit: true };
  }
  return nextLoad(url, context);
}

/** Auflösung wie in der App: "@/…" zeigt auf src/, Importe ohne Endung finden die .ts-Datei (Tests laden lib/-Module direkt). */
export async function resolve(specifier, context, nextResolve) {
  try {
    return await nextResolve(specifier, context);
  } catch (err) {
    const base = specifier.startsWith("@/")
      ? new URL(`../src/${specifier.slice(2)}`, import.meta.url)
      : specifier.startsWith(".") && context.parentURL
        ? new URL(specifier, context.parentURL)
        : null;
    if (base) {
      for (const ext of [".ts", "/index.ts"]) {
        try {
          return await nextResolve(base.href + ext, context);
        } catch {
          /* nächste Endung */
        }
      }
    }
    throw err;
  }
}
