import { useApi } from "./useApi";

export interface Areas {
  software: boolean;
  cves: boolean;
  monitoring: boolean;
}

/** Solange die Einstellung lädt (oder fehlschlägt), gilt alles als eingeschaltet: nichts verschwindet kurz. */
export const ALL_AREAS: Areas = { software: true, cves: true, monitoring: true };

export function useAreas() {
  const r = useApi<Areas>("/settings/areas", 300_000);
  return { areas: r.data ?? ALL_AREAS, reload: r.reload, loaded: !!r.data };
}
