/** Deutsche Texte (Quelle der Schlüssel), nach Bereichen in locales/de. Die englische Seite muss dieselben Schlüssel haben (Typ + Test). */
import { core } from "./locales/de/core.ts";
import { auth } from "./locales/de/auth.ts";
import { hosts } from "./locales/de/hosts.ts";
import { cves } from "./locales/de/cves.ts";
import { containers } from "./locales/de/containers.ts";
import { monitoring } from "./locales/de/monitoring.ts";

export const de = { ...core, ...auth, ...hosts, ...cves, ...containers, ...monitoring } as const;

export type Key = keyof typeof de;
