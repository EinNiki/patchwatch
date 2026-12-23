# Monitoring mit Nagios-Plugins

patchwatch überwacht Backups, CPU/Last, RAM, Festplatten und Erreichbarkeit mit dem Format der Nagios-Plugins. Vorhandene
Plugins (`monitoring-plugins`, eigene Skripte) laufen unverändert. Es gibt drei Arten von Checks:

| Art | Wer führt aus | Wo steht die Definition | Typisch für |
|---|---|---|---|
| **Agent** | der Agent auf dem Host, als Benutzer `patchwatch` | `/etc/patchwatch/checks.d/*.toml` auf dem Host | Last, RAM, Platte, Dienste |
| **Passiv** | ein Skript ohne Agent, meldet per HTTPS | in patchwatch („Check hinzufügen“), mit eigenem Token | Backups, NAS, Cronjobs |
| **Extern** | der Server | in patchwatch („Check hinzufügen“) | Ping, TCP-Port, HTTP(S) von außen |

## Das Format (Nagios-Plugin-API)

- **Exit-Code:** `0` OK, `1` WARNING, `2` CRITICAL, `3` UNKNOWN; jeder andere Code (und ein Abbruch durch ein Signal) gilt als UNKNOWN.
- **Erste Zeile:** Statustext. Weitere Zeilen: Langtext (optional).
- **Messwerte** nach `|`: `'label'=wert[UOM];warn;crit;min;max`, mehrere durch Leerzeichen getrennt. Labels mit Leerzeichen in
  einfachen Anführungszeichen, ein Anführungszeichen im Label wird verdoppelt (`'it''s'`). Leere Felder sind erlaubt (`a=1;;;0;100`),
  `U` steht für „nicht bestimmbar“. Weitere Messwerte dürfen ab der ersten Langtext-Zeile mit `|` folgen und gehen bis zum Ende.
- **Einheiten:** `s`, `ms`, `us`, `%`, `B`, `KB`, `MB`, `GB`, `TB`, `c`. Gespeichert wird in Sekunden bzw. Bytes (1 KB = 1024 B, wie
  `check_disk`); andere Einheiten werden verworfen, nicht geraten.
- **Schwellen:** `10` (Alarm außerhalb 0–10), `10:` (unter 10), `~:10` (über 10), `10:20` (außerhalb), `@10:20` (innerhalb). Sie
  erscheinen als gestrichelte Linien im Graphen.

```text
DISK WARNING - / 85 % belegt | '/'=85GB;80;90;0;100 '/ used'=85%;80;90;0;100
/var 40 % belegt
```

Der Parser (`crates/nagios-plugin`) ist für feindliche Eingaben gebaut: höchstens 16 KiB Ausgabe, Statustext 1024 und Langtext
8192 Zeichen, höchstens 64 Messwerte, Labels bis 128 Zeichen, nur endliche Zahlen (kein `NaN`, kein `inf`, kein `1e309`),
Steuer- und Bidi-Zeichen werden entfernt, ungültiges UTF-8 wird ersetzt.

## Agent-Checks einrichten

Der Agent bringt einen eigenen Timer mit (`patchwatch-agent-checks.timer`, minütlich); welche Checks fällig sind, steht in
`interval_secs`. Ohne aktive Definition endet der Lauf sofort, ohne Verbindung zum Server. `install.sh` legt Beispiel-Plugins nach
`/usr/local/lib/patchwatch/plugins/` (POSIX-sh, nur `/proc`, `df`, `stat`) und Beispiel-Definitionen als `*.toml.example` nach
`/etc/patchwatch/checks.d/`. Aktiv ist nur, was auf `.toml` endet:

```sh
sudo cp /etc/patchwatch/checks.d/load.toml.example /etc/patchwatch/checks.d/load.toml
sudo cp /etc/patchwatch/checks.d/mem.toml.example /etc/patchwatch/checks.d/mem.toml
sudo cp /etc/patchwatch/checks.d/disk-root.toml.example /etc/patchwatch/checks.d/disk-root.toml
patchwatch-agent checks --dry-run        # alle ausführen, Ergebnis anzeigen, nichts senden
```

```toml
# /etc/patchwatch/checks.d/disk-root.toml  (root:root, 0644)
name = "disk-root"                        # 1–64 Zeichen aus A–Z a–z 0–9 . _ -
command = ["/usr/lib/nagios/plugins/check_disk", "-w", "20%", "-c", "10%", "-p", "/"]
interval_secs = 300                       # 30 bis 86400
timeout_secs = 20                         # 1 bis 120; danach TERM an die Prozessgruppe, nach 1 s KILL
category = "system"                       # system, backup oder other
# max_check_attempts = 3                  # Fehlversuche bis zum Alarm (sonst Einstellung des Servers)
```

Regeln, die der Agent durchsetzt (jede verletzte Regel heißt: **nicht ausführen**):

- Datei, Plugin und jedes Verzeichnis auf dem Weg gehören root und sind weder für die Gruppe noch für andere beschreibbar
  (Verzeichnisse mit Sticky-Bit wie `/tmp` ausgenommen). Symlinks als Definition werden nicht gelesen. Der Pfad zum Plugin ist
  absolut, ohne `..`; ausgeführt wird die aufgelöste Datei.
- Keine Shell: jedes Element von `command` ist genau ein Argument. `;`, `$(…)`, `*` bleiben Text.
- Leere Umgebung (nur `PATH` und `LC_ALL=C`), Arbeitsverzeichnis `/`, keine Standardeingabe, eigene Prozessgruppe.
- Ausgabe höchstens 16 KiB (der Rest wird gelesen und verworfen, damit das Plugin nicht hängt). Nach dem Ende bekommt die ganze
  Prozessgruppe `SIGKILL`, damit kein Hintergrundprozess weiterläuft.
- Ungültige Definitionen mit gültigem Namen erscheinen in der Oberfläche als UNKNOWN mit dem Grund; ausgeführt werden sie nie.

Plugins laufen mit den Rechten des Dienstes (Benutzer `patchwatch`, `NoNewPrivileges`, Dateisystem schreibgeschützt,
`ProtectHome`, `MemoryDenyWriteExecute`). Was root-Rechte braucht, geht so nicht; dafür eignet sich ein passiver Check, den ein
root-Cronjob meldet. Ein Plugin kann den Host-Token des Agents lesen (gleicher Benutzer): nur vertrauenswürdige Plugins eintragen.

## Passive Checks (Skripte ohne Agent)

„Check hinzufügen“ → *Passiv* legt einen Check mit eigenem Token an (nur einmal sichtbar, gespeichert wird der SHA-256). Der Token
kann **nur** Ergebnisse für genau diesen Check melden. Bleibt die Meldung länger als die **Frist** aus, wird der Check sofort
CRITICAL (Standard bei Backups) oder UNKNOWN, auch wenn er noch nie gemeldet hat („Noch nie gemeldet“).

```sh
PW_CHECK_TOKEN=$(cat /etc/backup/pw-check.token)
curl -fsS -X POST -H "Authorization: Bearer $PW_CHECK_TOKEN" -H 'content-type: application/json' \
  -d '{"exit_code":0,"output":"OK - Backup fertig | size=12GB duration=345s"}' https://patchwatch.example.org/api/v1/passive
```

Antwort: `{"accepted":true,"state":"OK"}`. Grenzen: 16 KiB Ausgabe, 12 Meldungen je Minute und Check, 120 je Minute und IP.

### Beispiel: restic

```sh
#!/bin/sh
# /usr/local/sbin/backup-restic.sh, als Cronjob (root). Token-Datei: root, 0600.
set -u
start=$(date +%s)
if out=$(restic backup /home /etc --json 2>&1 | tail -n 1); then
  added=$(printf '%s' "$out" | sed -n 's/.*"data_added":\([0-9]*\).*/\1/p')
  rc=0; text="OK - restic fertig"
else
  added=0; rc=2; text="CRITICAL - restic fehlgeschlagen"
fi
dur=$(( $(date +%s) - start ))
body=$(printf '{"exit_code":%d,"output":"%s | duration=%ds added=%sB"}' "$rc" "$text" "$dur" "${added:-0}")
curl -fsS -m 20 -X POST -H "Authorization: Bearer $(cat /etc/backup/pw-check.token)" \
  -H 'content-type: application/json' -d "$body" https://patchwatch.example.org/api/v1/passive
```

### Beispiel: borg

```sh
#!/bin/sh
set -u
start=$(date +%s)
borg create --stats "ssh://backup@nas/./repo::{hostname}-{now}" /home /etc > /tmp/borg.log 2>&1
rc=$?                                   # borg: 0 ok, 1 Warnung, 2 Fehler (passt zum Nagios-Format)
[ "$rc" -gt 2 ] && rc=2
size=$(awk '/This archive:/ { print $7, $8 }' /tmp/borg.log | sed 's/ //; s/kB$/KB/')
dur=$(( $(date +%s) - start ))
text=$(case $rc in 0) echo "OK - borg fertig";; 1) echo "WARNING - borg mit Warnungen";; *) echo "CRITICAL - borg fehlgeschlagen";; esac)
curl -fsS -m 20 -X POST -H "Authorization: Bearer $(cat /etc/backup/pw-check.token)" -H 'content-type: application/json' \
  -d "{\"exit_code\":$rc,\"output\":\"$text | duration=${dur}s size=${size:-0B}\"}" https://patchwatch.example.org/api/v1/passive
```

### Beispiel: rsync

```sh
#!/bin/sh
set -u
start=$(date +%s)
rsync -a --delete --stats /srv/daten/ nas:/backup/daten/ > /tmp/rsync.log 2>&1
rc=$?
bytes=$(awk -F': ' '/Total transferred file size/ { gsub(/[^0-9]/, "", $2); print $2 }' /tmp/rsync.log)
dur=$(( $(date +%s) - start ))
if [ "$rc" -eq 0 ]; then code=0; text="OK - rsync fertig"; else code=2; text="CRITICAL - rsync Fehler $rc"; fi
curl -fsS -m 20 -X POST -H "Authorization: Bearer $(cat /etc/backup/pw-check.token)" -H 'content-type: application/json' \
  -d "{\"exit_code\":$code,\"output\":\"$text | duration=${dur}s size=${bytes:-0}B\"}" https://patchwatch.example.org/api/v1/passive
```

Die Seite **Backups** zeigt letzten Erfolg, Dauer und Größe (aus Messwerten mit Einheit `s` bzw. `B`, bevorzugt Labels wie
`duration`/`size`), die letzten 30 Ergebnisse und bis wann die nächste Meldung erwartet wird. Alternative mit Agent: das Skript legt
nach Erfolg eine Marke an (`touch /var/lib/backup/last-success`), der Agent prüft ihr Alter (`backup-stamp.toml.example`).

## Externe Checks (Server prüft)

Ping (ICMP-Echo, 3 Pakete), TCP (Verbindung zum Port) oder HTTP(S) (Status: 2xx/3xx OK, 4xx WARNING, sonst CRITICAL; der Inhalt
wird nie gelesen, Weiterleitungen werden nie befolgt). Intervall 60 s bis 1 Tag, Timeout 1 bis 10 s, höchstens 100 externe Checks
und 8 gleichzeitig.

**Ziele im internen Netz** sind nur erlaubt, wenn Name, Adresse oder Netz in `PATCHWATCH_MONITOR_ALLOWED_TARGETS` steht
(kommagetrennt, z. B. `nas.lan,192.168.1.0/24,fd00::/8`). Loopback, Link-Local (inkl. `169.254.169.254`), Multicast und `0.0.0.0`
bleiben auch dann gesperrt. Der Name wird bei jedem Lauf aufgelöst, jede Adresse geprüft und die Verbindung auf genau diese Adressen
festgelegt (Schutz vor DNS-Rebinding). Ein Ziel, das nicht geprüft werden darf, wird UNKNOWN mit Grund; es wird keine Verbindung
aufgebaut. Ping braucht ICMP-Datagramm-Sockets ohne Root (`net.ipv4.ping_group_range`, in Docker und aktuellen Distributionen
Standard); sonst meldet der Check UNKNOWN.

## Bewertung: Zustandsmaschine

- **Soft/Hard:** Ein Problem wird erst nach `max_check_attempts` Fehlversuchen in Folge „hart“ (Standard 3, passiv 1); nur harte
  Zustände lösen Meldungen aus. Ein ausgebliebenes Ergebnis ist sofort hart. Ein Wechsel zwischen WARNING, CRITICAL und UNKNOWN ist ein
  neuer harter Zustand.
- **Flattern:** gewichteter Anteil der Wechsel in den letzten 21 Ergebnissen (neuere zählen mehr); über 20 % beginnt, unter 5 % endet
  das Flattern (Werte wie Nagios). Dazwischen gibt es nur je eine Meldung für Beginn und Ende.
- **Bestätigen** (Recht `monitoring.operate`): keine Wiederholungen mehr bis zum nächsten harten Wechsel.
- **Wartung** für einen Check, einen Host oder alle: Zustände werden erfasst, Meldungen nicht versendet; was in der Zeit passiert,
  wird mit dem nächsten Ergebnis danach gemeldet. Höchstens 30 Tage.
- **Wiederholung** desselben Problems nach 240 Minuten (Einstellung, 0 = aus); **Entwarnung** nur, wenn vorher gemeldet wurde.

Meldungen gehen über die vorhandenen Kanäle (ntfy, Matrix, Gotify, Discord, Browser, E-Mail) mit der Ereignisart
**„Checks: Alarm und Entwarnung“** (`service_state`), mit Wiederholung bei Zustellfehlern wie bisher; die Tageszusammenfassung nennt
Checks und Backups mit Problem. Neue Kanäle haben die Ereignisart eingeschaltet; **bei bestehenden Kanälen muss sie einmal in der
Ereignisauswahl eingeschaltet werden** (patchwatch ändert gespeicherte Kanäle nicht von selbst).

## Messwerte und Aufbewahrung

Jeder Messwert wird als Reihe gespeichert (Rohwerte), alle 5 Minuten zu Stundenwerten und diese zu Tageswerten (UTC) verdichtet;
Minimum, Maximum, Summe und Anzahl bleiben erhalten, die Neuberechnung ist idempotent. Gelöscht wird nur, was älter als die
Aufbewahrung und bereits verdichtet ist. Standard (Einstellungen → Checks): Rohwerte 48 h, Stundenwerte 90 Tage, Tageswerte
730 Tage, Ergebnisverlauf 30 Tage. Graphen bis 48 h zeigen Rohwerte, bis 90 Tage Stundenwerte, darüber Tageswerte, jeweils
höchstens 240 Punkte (Mittel als Linie, Spanne als Fläche).

## Rechte und Protokoll

| Recht | erlaubt |
|---|---|
| `monitoring.read` | Checks, Graphen, Verlauf, Backups, Wartungsfenster ansehen |
| `monitoring.operate` | Probleme bestätigen, Wartungsfenster anlegen und beenden |
| `monitoring.write` | passive und externe Checks anlegen, ändern, löschen, Tokens erneuern, Bewertung einstellen |

Vorlagen: *Nur Lesen* hat `monitoring.read`, *Betreiber* und *Administrator* alle drei. Aufbewahrung und Standardwerte stehen unter
`settings.read`/`settings.write`. Anlegen, Ändern, Löschen, Token erneuern, Bestätigen, Wartung und Einstellungen stehen im
Aktivitätsprotokoll (`monitoring.*`), ohne Tokens.

## Sicherheitsmodell

1. **Der Server schickt dem Agent nie Befehle.** Die Antwort auf `POST /api/v1/agent/checks` ist nur `{"accepted": n}`; der Agent
   liest sie nicht einmal aus. Was ausgeführt wird, steht ausschließlich in root-eigenen Dateien auf dem Host. Ein kompromittierter
   Server kann also keine Plugins starten, keine Argumente ändern und keine neuen Checks anlegen.
   (Paketaufträge gibt es nur auf Hosts mit dem Write-Agent, siehe README „Software und Updates installieren“.)
2. **Der Agent bleibt, wie er war:** kein offener Port, kein Root, Host-Token, signierte Updates. Der Check-Modus nutzt denselben
   Token und dieselbe Härtung.
3. **Passive Tokens** sind je Check getrennt (`pwp_…`, nur der Hash liegt in der Datenbank) und können nur diesen einen Check melden,
   weder lesen noch etwas anderes ändern.
4. **Externe Checks** prüfen die Zieladresse bei jedem Lauf; interne Netze nur nach ausdrücklicher Freigabe, Loopback und
   Metadaten nie, keine Weiterleitungen, kein Umgebungs-Proxy, Inhalt wird nicht gelesen.
5. **Ausgaben sind Daten:** Plugin-Ausgaben werden bereinigt gespeichert und in der Oberfläche nur als Text angezeigt (nie als HTML).

## API (Kurzfassung)

| Methode und Pfad | Recht | Zweck |
|---|---|---|
| `POST /api/v1/agent/checks` | Host-Token | Definitionen und Ergebnisse des Agents |
| `POST /api/v1/passive` | Token des Checks | ein Ergebnis `{exit_code, output}` |
| `GET /api/v1/monitoring/services` | `monitoring.read` | Liste (`host_id`, `problems=1`, `category`, `q`) |
| `GET /api/v1/monitoring/services/{id}` | `monitoring.read` | Detail mit Messreihen und Wartungsfenstern |
| `GET /api/v1/monitoring/services/{id}/results` | `monitoring.read` | Verlauf (`limit`, `before`) |
| `GET /api/v1/monitoring/metrics/{id}/series?range=24h` | `monitoring.read` | Punkte (`1h` … `365d`) |
| `GET /api/v1/monitoring/backups` | `monitoring.read` | Backup-Übersicht |
| `POST/PATCH/DELETE /api/v1/monitoring/services[/{id}]` | `monitoring.write` | passiv/extern anlegen, Bewertung ändern, löschen |
| `POST /api/v1/monitoring/services/{id}/token` | `monitoring.write` | neuer Token (passiv) |
| `POST/DELETE /api/v1/monitoring/services/{id}/ack` | `monitoring.operate` | bestätigen / aufheben |
| `GET/POST /api/v1/monitoring/maintenance`, `DELETE …/{id}` | `read` / `operate` | Wartungsfenster |
| `GET/PUT /api/v1/monitoring/settings` | `settings.read` / `settings.write` | Bewertung und Aufbewahrung |
