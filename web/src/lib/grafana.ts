// Anbindung an Grafana: Modus (aus, mitgeliefert, eigener Server) und die Links zu den Dashboards.
import { useApi } from "@/lib/useApi";
import type { Key } from "@/i18n/de";

export type GrafanaMode = "off" | "builtin" | "external";

export interface GrafanaSetting {
  mode: GrafanaMode;
  url: string;
  builtin_available: boolean;
  datasource_path: string;
}

/** Wörterbuchschlüssel der Betriebsarten; aufgelöst wird beim Rendern mit t(). */
export const MODE_LABEL: Record<GrafanaMode, Key> = {
  off: "monitoring.grafana.mode.off",
  builtin: "monitoring.grafana.mode.builtin",
  external: "monitoring.grafana.mode.external",
};

/** Basisadresse der Grafana-Oberfläche; `null`, wenn Grafana ausgeschaltet oder (noch) unbekannt ist. */
export function grafanaBase(g: GrafanaSetting | undefined): string | null {
  if (!g) return null;
  if (g.mode === "builtin") return "/grafana";
  if (g.mode === "external" && g.url) return g.url;
  return null;
}

/** Host-Dashboard „Host“ mit gewähltem Host und Check (Host `-` = Check ohne Host). */
export function grafanaCheckUrl(base: string, host: string | null, check: string): string {
  return `${base}/d/pw-host/host?orgId=1&var-host=${encodeURIComponent(host ?? "-")}&var-check=${encodeURIComponent(check)}`;
}

export function useGrafana() {
  return useApi<GrafanaSetting>("/monitoring/grafana", 300_000);
}
