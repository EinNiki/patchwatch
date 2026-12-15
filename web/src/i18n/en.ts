import type { Key } from "./de";
import { core } from "./locales/en/core.ts";
import { auth } from "./locales/en/auth.ts";
import { hosts } from "./locales/en/hosts.ts";
import { cves } from "./locales/en/cves.ts";
import { containers } from "./locales/en/containers.ts";
import { monitoring } from "./locales/en/monitoring.ts";

/** Englische Texte; der Typ erzwingt dieselben Schlüssel wie Deutsch. */
export const en: Record<Key, string> = { ...core, ...auth, ...hosts, ...cves, ...containers, ...monitoring };
