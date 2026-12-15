/** Deutsche Texte (Quelle der Schlüssel). Die englische Datei muss genau dieselben Schlüssel haben (Test). */
export const de = {
  "common.skip": "Zum Inhalt springen",
  "common.language": "Sprache",
  "common.theme": "Farbschema",
  "theme.system": "System",
  "theme.light": "Hell",
  "theme.dark": "Dunkel",
  "nav.hosts": "Hosts",
  "nav.cves": "CVEs",
  "nav.software": "Software",
  "nav.containers": "Container",
  "nav.checks": "Checks",
  "nav.grafana": "Grafana",
  "nav.agents": "Agents",
  "nav.users": "Benutzer",
  "nav.notifications": "Benachrichtigungen",
  "nav.settings": "Einstellungen",
  "nav.group.security": "Sicherheit",
  "nav.group.monitoring": "Monitoring",
  "nav.group.admin": "Verwaltung",
  "live.live": "Live",
  "live.connecting": "Verbinde …",
  "live.lost": "Getrennt, verbinde neu …",
  "feeds.title": "Zustand der CVE-Feeds anzeigen",
} as const;

export type Key = keyof typeof de;
