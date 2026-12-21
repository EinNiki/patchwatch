import { activeLang } from "./dict";

/**
 * Meldungen des Servers (deutscher Text) in englischer Fassung. Der Server liefert bewusst feste deutsche Sätze; hier werden
 * die für Benutzer sichtbaren bei englischer Oberfläche ersetzt. Unbekannte Texte bleiben unverändert (nie raten).
 */
const EN: Record<string, string> = {
  "Wie oft der Agent beim Server nachfragt, ob ein Bericht gewünscht ist, steht in dessen agent.toml (Standard: alle 15 Minuten).": "How often the agent asks the server whether a report is wanted is set in its agent.toml (default: every 15 minutes).",
  "Aktiviere zuerst eine OSV-Quelle unter CVEs → Quellen.": "Enable an OSV source first under CVEs → Sources.",
  "Aktuelles Passwort ist falsch": "The current password is wrong",
  "Benutzername ungültig.": "Invalid username.",
  "Client-ID und Client-Secret sind nötig": "Client ID and client secret are required",
  "CSRF-Token fehlt oder ist ungültig": "CSRF token is missing or invalid",
  "Dafür fehlt dir die Berechtigung": "You do not have permission for this",
  "Das Gerät hat den Passkey nicht bestätigt": "The device did not confirm the passkey",
  "Der Auftrag läuft nicht (mehr).": "The job is not running (any more).",
  "Der Code stimmt nicht": "The code is not correct",
  "Die Quelle ist abgeschaltet": "The source is disabled",
  "Dieses Inventar wird bereits geprüft.": "This inventory is already being checked.",
  "Du kannst dich nicht selbst löschen": "You cannot delete yourself",
  "Du kannst dich nicht selbst sperren": "You cannot lock yourself",
  "Ein Feed-Abruf läuft bereits": "A feed fetch is already running",
  "Eingebautes Grafana: PATCHWATCH_GRAFANA_TOKEN fehlt in der Konfiguration": "Built-in Grafana: PATCHWATCH_GRAFANA_TOKEN is missing in the configuration",
  "E-Mail: ungültige Adresse": "Email: invalid address",
  "Ende muss nach dem Beginn und in der Zukunft liegen": "The end must be after the start and in the future",
  "Entweder Host oder Check, nicht beides": "Either a host or a check, not both",
  "Es laufen bereits zwei Softwareprüfungen.": "Two software checks are already running.",
  "Frist: 1 Minute bis 365 Tage": "Deadline: 1 minute to 365 days",
  "Geheimnis: 1–2048 Zeichen ohne Steuerzeichen": "Secret: 1–2048 characters without control characters",
  "Client-Secret: 1–2048 Zeichen ohne Steuerzeichen": "Client secret: 1–2048 characters without control characters",
  "Höchstens 30 Gruppenzuordnungen": "At most 30 group mappings",
  "Höchstens 5000 unterschiedliche Paketversionen pro Prüfung. Teile größere Inventare auf.": "At most 5000 distinct package versions per check. Split larger inventories.",
  "Host nicht gefunden": "Host not found",
  "Intervall: 60 bis 86400 Sekunden": "Interval: 60 to 86400 seconds",
  "Intervall: Zahl": "Interval: number",
  "Issuer muss eine gültige https://-Adresse sein": "Issuer must be a valid https:// address",
  "Kein Problem zu bestätigen": "No problem to acknowledge",
  "Muster: muss genau einmal {username} enthalten, z. B. uid={username},ou=people,dc=firma,dc=de": "Pattern: must contain {username} exactly once, e.g. uid={username},ou=people,dc=company,dc=com",
  "Name: 1–64 Zeichen aus A–Z, a–z, 0–9, '.', '_', '-'": "Name: 1–64 characters from A–Z, a–z, 0–9, '.', '_', '-'",
  "Name bereits vergeben": "Name already taken",
  "Neue Konten: ausstehend, Nur Lesen oder ablehnen": "New accounts: pending, read-only or reject",
  "Nur OSV kennt ein Ökosystem": "Only OSV has an ecosystem",
  "OIDC ist nicht eingerichtet": "OIDC is not set up",
  "Origin nicht erlaubt": "Origin not allowed",
  "Passwort ist falsch": "The password is wrong",
  "Passwort oder Token ungültig.": "Invalid password or token.",
  "PATCHWATCH_SECRET_KEY ist nicht gesetzt: das Client-Secret kann nicht gespeichert werden": "PATCHWATCH_SECRET_KEY is not set: the client secret cannot be stored",
  "PATCHWATCH_SECRET_KEY ist nicht gesetzt, Zugangsdaten können nicht gespeichert werden.": "PATCHWATCH_SECRET_KEY is not set, credentials cannot be stored.",
  "Server: Host oder Host:Port, ohne ldap://": "Server: host or host:port, without ldap://",
  "Suche: höchstens 200 Zeichen": "Search: at most 200 characters",
  "Timeout: 1 bis 10 Sekunden": "Timeout: 1 to 10 seconds",
  "Timeout: Zahl": "Timeout: number",
  "Uhrzeit muss HH:MM sein": "Time must be HH:MM",
  "Unbekannte Feed-Quelle": "Unknown feed source",
  "Unbekannte Inventarart.": "Unknown inventory kind.",
  "Unbekannte Rolle": "Unknown role",
  "unbekannte Zeitzone": "Unknown time zone",
  "ungültige CVE-ID": "Invalid CVE ID",
  "ungültige Eingabe": "Invalid input",
  "Ungültiger SBOM-Import.": "Invalid SBOM import.",
  "ungültige Zeichen in den Einstellungen": "Invalid characters in the settings",
  "Verschlüsselung fehlgeschlagen.": "Encryption failed.",
  "Zeitraum: 1h, 6h, 24h, 7d, 30d, 90d oder 365d": "Range: 1h, 6h, 24h, 7d, 30d, 90d or 365d",
  "Ziel: Hostname oder IP-Adresse": "Target: hostname or IP address",
  "Registry-Adresse ungültig (Beispiel: registry.example.org oder 10.0.0.5:5000, ohne https:// und ohne Pfad).": "Invalid registry address (example: registry.example.org or 10.0.0.5:5000, without https:// and without a path).",
  "Für diese Registry gibt es schon Zugangsdaten. Erst löschen, dann neu anlegen.": "Credentials for this registry already exist. Delete them first, then add again.",
  "Die Image-Angabe ist nicht lesbar.": "The image reference cannot be read.",
  "Nur Images von Docker Hub, ghcr.io, quay.io und eingetragenen privaten Registries sind möglich.": "Only images from Docker Hub, ghcr.io, quay.io and registered private registries are supported.",
  "Lokal ist kein Registry-Digest bekannt (selbst gebaut oder nie gezogen).": "No registry digest is known locally (built locally or never pulled).",
  "Die Plattform des Containers ist nicht bekannt oder kein Linux.": "The container platform is unknown or not Linux.",
  "Anmeldeart: lokal oder OIDC": "Sign-in type: local or OIDC",
  "Bei Ausbleiben: critical oder unknown": "On missing report: critical or unknown",
  "Benutzername nicht als Kopfzeile darstellbar": "Username cannot be shown as a header",
  "config muss ein Objekt sein": "config must be an object",
  "dir: asc oder desc": "dir: asc or desc",
  "exit_code: 0 bis 255": "exit_code: 0 to 255",
  "Fehlversuche: 1 bis 10": "Failed attempts: 1 to 10",
  "host_id: Zahl oder null": "host_id: number or null",
  "hosts: kommagetrennte Zahlen erwartet": "hosts: comma-separated numbers expected",
  "HTTP: der Port gehört in die URL": "HTTP: the port belongs in the URL",
  "Kategorie: system, reachability oder other": "Category: system, reachability or other",
  "kein gültiges JSON": "Not valid JSON",
  "Modus: off, builtin oder external": "Mode: off, builtin or external",
  "Notiz: ungültige Zeichen": "Note: invalid characters",
  "OSV-Client nicht verfügbar.": "OSV client not available.",
  "output: höchstens 16 KiB": "output: at most 16 KiB",
  "PATCHWATCH_PUBLIC_URL ist ungültig": "PATCHWATCH_PUBLIC_URL is invalid",
  "PATCHWATCH_PUBLIC_URL ohne Host": "PATCHWATCH_PUBLIC_URL has no host",
  "Ping hat keinen Port": "Ping has no port",
  "Port: Zahl": "Port: number",
  "q: ungültige Zeichen": "q: invalid characters",
  "secret und clear_secret schließen sich aus": "secret and clear_secret are mutually exclusive",
  "split: ungültiger Wert": "split: invalid value",
  "TCP: Port 1 bis 65535": "TCP: port 1 to 65535",
  "Typ: ping, tcp oder http": "Type: ping, tcp or http",
  "Unbekannter Status.": "Unknown status.",
  "Unbekannter Update-Filter.": "Unknown update filter.",
  "Ungültige Gruppe": "Invalid group",
  "Ungültige Gruppenart": "Invalid group type",
  "Ungültige Richtung": "Invalid direction",
  "ungültiger Software-Filter": "Invalid software filter",
  "Ungültiger Status": "Invalid status",
  "Ungültige Sortierung": "Invalid sort order",
};

function staleWhat(de: string): string {
  return de === "die Paketliste" ? "the package list is" : de === "die Sicherheitsquelle" ? "the security source is" : "package list and security source are";
}

/** Servermeldungen mit eingesetzten Namen (Quelle, Release): Muster statt fester Sätze. */
const EN_PATTERNS: [RegExp, (m: RegExpMatchArray) => string][] = [
  [/^Laut (.+) behoben ab (.+) \(installiert (.+)\); nicht abschließend, weil (die Paketliste|die Sicherheitsquelle|Paketliste und Sicherheitsquelle) veraltet (?:ist|sind)\.$/, (m) => `${m[1]} says fixed in ${m[2]} (installed ${m[3]}); not conclusive because ${staleWhat(m[4]!)} outdated.`],
  [/^Laut (.+) behoben; nicht abschließend, weil (die Paketliste|die Sicherheitsquelle|Paketliste und Sicherheitsquelle) veraltet (?:ist|sind)\.$/, (m) => `${m[1]} says fixed; not conclusive because ${staleWhat(m[2]!)} outdated.`],
  [/^Laut (.+) nicht betroffen; nicht abschließend, weil (die Paketliste|die Sicherheitsquelle|Paketliste und Sicherheitsquelle) veraltet (?:ist|sind)\.$/, (m) => `${m[1]} says not affected; not conclusive because ${staleWhat(m[2]!)} outdated.`],
  [/^Quelle (.+) veraltet$/, (m) => `Source ${m[1]} outdated`],
  [/^Quelle (.+) unvollständig \(Abruf wird noch aufgebaut\)$/, (m) => `Source ${m[1]} incomplete (initial fetch still in progress)`],
  [/^Quelle (.+) noch nie erfolgreich abgerufen$/, (m) => `Source ${m[1]} never fetched successfully`],
  [/^Quelle (.+) fehlerhaft \(wiederholt Fehlschläge\)$/, (m) => `Source ${m[1]} failing (repeated errors)`],
  [/^Quelle (.+): für (.+) fehlen aktuelle Massendaten \(Import fehlgeschlagen oder veraltet\)$/, (m) => `Source ${m[1]}: current bulk data for ${m[2]} missing (import failed or outdated)`],
  [/^Quelle (.+): für (.+) fehlen aktuelle Massendaten \(noch nicht importiert\)$/, (m) => `Source ${m[1]}: current bulk data for ${m[2]} missing (not imported yet)`],
];

/** Englische Fassung einer Servermeldung bei englischer Oberfläche; sonst und bei unbekanntem Text der Originaltext. */
export function translateServer(msg: string): string {
  if (activeLang() !== "en") return msg;
  const exact = EN[msg];
  if (exact) return exact;
  for (const [re, fn] of EN_PATTERNS) {
    const m = msg.match(re);
    if (m) return fn(m);
  }
  return msg;
}
