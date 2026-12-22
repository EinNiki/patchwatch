import { activeLang } from "./dict";
import { SERVER_TEXTS } from "./serverTexts";

/** Longer texts are outputs of programs, not sentences of the server. */
const MAX_LENGTH = 1000;

type Template = { pattern: RegExp; parts: string[] };
let templates: Template[] | undefined;

/** The texts with inserted values as patterns, the most specific (longest) first. */
function compile(): Template[] {
  return Object.entries(SERVER_TEXTS)
    .filter(([de]) => de.includes("{}"))
    .sort(([a], [b]) => b.replaceAll("{}", "").length - a.replaceAll("{}", "").length)
    .map(([de, en]) => ({
      pattern: new RegExp(`^${de.split("{}").map((p) => p.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&")).join("(.*?)")}$`, "s"),
      parts: en.split("{}"),
    }));
}

function english(msg: string): string {
  if (Object.hasOwn(SERVER_TEXTS, msg)) return SERVER_TEXTS[msg]!;
  if (msg.length > MAX_LENGTH) return msg;
  for (const { pattern, parts } of (templates ??= compile())) {
    const values = pattern.exec(msg)?.slice(1);
    // Inserted values are often sentences themselves ("{}; nicht abschließend, weil {}."). They are shorter, so this ends.
    if (values) return parts.map((part, i) => part + (i < values.length ? english(values[i]!) : "")).join("");
  }
  return msg;
}

/**
 * Meldungen des Servers (feste deutsche Sätze) bei englischer Oberfläche in englischer Fassung; sonst und bei unbekanntem Text
 * der Originaltext (nie raten).
 */
export function translateServer(msg: string): string {
  return activeLang() === "en" ? english(msg) : msg;
}
