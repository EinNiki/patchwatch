<div align="center">

# patchwatch

**Kernel- und Patch-Stand aller Linux-Server auf einen Blick, mit CVE-Abgleich.**<br>
Für Ubuntu, Debian und Proxmox VE. Ein kleiner Agent pro Host, ein Server, eine Web-Oberfläche.

[![CI](https://github.com/EinNiki/patchwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/EinNiki/patchwatch/actions/workflows/ci.yml)
[![Release](https://github.com/EinNiki/patchwatch/actions/workflows/release.yml/badge.svg)](https://github.com/EinNiki/patchwatch/actions/workflows/release.yml)

<a href="docs/media/hosts-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/hosts-dark.png"><img src="docs/media/hosts-light.png" alt="patchwatch: Übersicht aller Hosts"></picture></a>

<sub>Die Bilder passen sich deinem Farbschema an (hell oder dunkel). Anklicken für 4K.</sub>

[Schnellstart](#schnellstart) · [Bilder](#bilder) · [Agent](#agent) · [Monitoring](#monitoring-checks-und-backups) · [Server](#server) · [CVE-Abgleich](#cve-abgleich) · [Web-UI](#web-ui) · [Benutzer](#benutzer-und-rechte) · [Sicherheit](#sicherheitshinweise)

</div>

## Das kann patchwatch

- **Sehen, was veraltet ist:** laufender und neuester installierter Kernel, offene Updates, nötige Neustarts, je Host.
- **Software inventarisieren:** alle gemeldeten dpkg-Pakete durchsuchen, Hosts filtern, Update-Kandidaten und zugeordnete Sicherheitsmeldungen prüfen. Aktivierung und Grenzen: [Software-Inventar](docs/software-inventory.md).
- **Anwendungen und Container erfassen:** CycloneDX-/SPDX-Stücklisten importieren, mehrere Versionen getrennt anzeigen und passende Komponenten bei OSV prüfen; auch aus Build-Pipelines mit Host-Token.
- **CVEs zuordnen:** Abgleich mit den Debian- und Ubuntu-Quellen; Proxmox-Kernel ohne belastbare Quelle werden als „manuell prüfen“ markiert.
- **Leicht und sicher:** statisches Agent-Binary (ca. 2 MB), kein offener Port am Host, Token statt Passwort, signierte Updates.
- **Zugang absichern:** Rollen und Einzelrechte, Zwei-Faktor-Code (TOTP), Passkeys, OIDC, LDAP, aktive Geräte einsehen und abmelden.
- **Pakete und Docker-Container sehen:** installierte Pakete, offene Updates (Sicherheit gekennzeichnet) und die Image-Versionen der Container je Host und über alle Hosts, nur zur Anzeige.
- **Überwachen wie mit Nagios:** eigene Skripte und vorhandene Nagios-Plugins für Backups, Last, RAM, Platte und Erreichbarkeit,
  mit Zustand, Graphen, Backup-Übersicht und Alarm. Was ein Check ausführt, steht nur auf dem Host; der Server schickt nie Befehle.
- **Benachrichtigt werden:** ntfy, Matrix und Browser-Meldungen bei Statuswechseln und als Tageszusammenfassung.

## Schnellstart

1. **Server starten** (Docker, PostgreSQL inklusive). Beim ersten Start steht das einmalige Admin-Passwort im Log.

   ```sh
   cp .env.example .env            # Felder mit "EINTRAGEN" ausfüllen (Passwort, Schlüssel, Adresse)
   docker compose up -d
   docker compose logs server
   ```

2. **Agent hinzufügen:** in der Web-UI *Agents → Agent hinzufügen*, den angezeigten Befehl auf dem Host ausführen.
   Schritt für Schritt mit Beispielen für [Debian, Ubuntu und Proxmox](#agent-einrichten-schritt-für-schritt-und-beispiele).
3. **Fertig:** Nach der ersten Datenmeldung erscheint der Host in der Übersicht.

> **Netzwerk:** patchwatch gehört nur ins Heimnetz oder hinter ein VPN, nicht ins offene Internet.
> Details im Abschnitt [Server](#server).

Status: im Aufbau. Aufbau: `agent/`, `server/`, `web/`, gemeinsame Crates in `crates/`.
Einrichtung des GitHub-Repos: [docs/github-setup.md](docs/github-setup.md).

## Bilder

Demo-Daten, 3840 × 2160.

<table>
<tr>
<td width="50%"><a href="docs/media/host-ubuntu-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/host-ubuntu-dark.png"><img src="docs/media/host-ubuntu-light.png" alt="Ubuntu-Host: Kernel, Updates, CVE-Bewertung"></picture></a><br><sub>Ubuntu-Host: Kernel, Updates, CVE-Bewertung</sub></td>
<td width="50%"><a href="docs/media/host-proxmox-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/host-proxmox-dark.png"><img src="docs/media/host-proxmox-light.png" alt="Proxmox VE: Kernel ohne belastbare CVE-Quelle"></picture></a><br><sub>Proxmox VE: Kernel ohne belastbare CVE-Quelle</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/media/cves-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/cves-dark.png"><img src="docs/media/cves-light.png" alt="CVEs mit Quellen und Filtern"></picture></a><br><sub>CVEs mit Quellen und Filtern</sub></td>
<td width="50%"><a href="docs/media/agents-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/agents-dark.png"><img src="docs/media/agents-light.png" alt="Agents verwalten"></picture></a><br><sub>Agents verwalten</sub></td>
</tr>
</table>

<details>
<summary><b>Mehr Bilder</b> (Debian, CVE-Detail, Benachrichtigungen, Benutzer, Einstellungen)</summary>

<table>
<tr>
<td width="50%"><a href="docs/media/host-debian-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/host-debian-dark.png"><img src="docs/media/host-debian-light.png" alt="Debian-Host"></picture></a><br><sub>Debian-Host</sub></td>
<td width="50%"><a href="docs/media/cve-detail-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/cve-detail-dark.png"><img src="docs/media/cve-detail-light.png" alt="CVE-Detail mit betroffenen Hosts"></picture></a><br><sub>CVE-Detail mit betroffenen Hosts</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/media/notifications-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/notifications-dark.png"><img src="docs/media/notifications-light.png" alt="Benachrichtigungen"></picture></a><br><sub>Benachrichtigungen</sub></td>
<td width="50%"><a href="docs/media/users-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/users-dark.png"><img src="docs/media/users-light.png" alt="Benutzer und Rechte"></picture></a><br><sub>Benutzer und Rechte</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/media/settings-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/settings-dark.png"><img src="docs/media/settings-light.png" alt="Einstellungen"></picture></a><br><sub>Einstellungen</sub></td>
<td width="50%"><a href="docs/media/settings-security-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/settings-security-dark.png"><img src="docs/media/settings-security-light.png" alt="Zwei-Faktor und aktive Anmeldungen"></picture></a><br><sub>Zwei-Faktor und aktive Anmeldungen</sub></td>
</tr>
</table>

</details>

<details>
<summary><b>Anmeldung und Zwei-Faktor</b> (Bilder und Videos)</summary>

Die Anmeldeseite, optional mit Zwei-Faktor-Code (TOTP, Wiederherstellungscodes), Passkey, OIDC oder LDAP. In den
Einstellungen siehst du alle aktiven Anmeldungen (Gerät, IP, Anmeldeart), meldest einzelne oder alle Geräte ab und
stellst die Gültigkeit einer Anmeldung in Stunden ein.

<table>
<tr>
<td width="50%"><a href="docs/media/login-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/login-dark.png"><img src="docs/media/login-light.png" alt="Anmeldung"></picture></a><br><sub>Anmeldung</sub></td>
<td width="50%"><a href="docs/media/login-2fa-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/login-2fa-dark.png"><img src="docs/media/login-2fa-light.png" alt="Zwei-Faktor-Code"></picture></a><br><sub>Zwei-Faktor-Code</sub></td>
</tr>
</table>

Videos (WebM, 1920 × 1080, 60 Bilder/s):
[Anmeldung bis Dashboard](docs/media/login.webm) ·
[Anmeldung mit Zwei-Faktor-Code](docs/media/login-2fa.webm) ·
[Agent hinzufügen](docs/media/agent-hinzufuegen.webm)

</details>

## Agent

Statisches musl-Binary (~2 MB), läuft einmal pro Aufruf (systemd-Timer, täglich 12:00
mit `RandomizedDelaySec=30min`), ohne Root-Rechte und ohne offenen Port. Sendet per
HTTPS POST an `/api/v1/report` mit Bearer-Token.

Installation (als root, Token kommt aus dem Server, siehe Betrieb):

```sh
PATCHWATCH_TOKEN=… sh install.sh --server-url https://patchwatch.example.org
```

**Agent aktualisieren:** `sudo patchwatch-agent-update` lädt **nur das Binary** (nie ein Skript) der festgelegten
Hauptversion, prüft SHA256-Summe und Signatur, sichert die alte Datei (`patchwatch-agent.prev`), testet die neue vor dem
Austausch und fällt bei einem Fehler auf die alte zurück. Server-URL und Token bleiben. Eine neue Hauptversion wird nie
automatisch geladen; dafür bewusst `install.sh --version vX.Y.Z` ausführen (das setzt auch die Hauptversion neu). **Automatische Updates sind standardmäßig aus.** Einschalten: `install.sh --auto-update` (setzt
`auto_update=yes` in `/etc/patchwatch/update.conf` und aktiviert den wöchentlichen Timer; `--no-auto-update` schaltet
ab).

**Prüfung beim Installieren und Aktualisieren:** `install.sh` berechnet den SHA256 der heruntergeladenen Datei selbst und
vergleicht ihn mit dem Eintrag in der `.sha256`-Datei für genau diesen Dateinamen (fehlt er oder ist er nicht eindeutig,
Abbruch; kein `sha256sum -c`). Zusätzlich muss die minisign-Signatur (`.minisig`) zu dem im Skript eingetragenen
öffentlichen Schlüssel passen. Dafür wird das Paket `minisign` benötigt (`apt install minisign`). Fehlt der Schlüssel
oder minisign, wird **nichts installiert**.

### Den Server-Rechner selbst überwachen

Der Rechner, auf dem patchwatch läuft, wird wie jeder andere Host überwacht: Installiere dort den normalen Agent
(`sh install.sh --server-url http://127.0.0.1:8080`) und lege den Host in der Oberfläche unter *Agents* an. Einen Agent im
Server-Container gibt es bewusst nicht: Ein Container sieht die Paketdatenbank, die Updates und die Docker-Container des
Hosts nicht, und sie hineinzureichen würde dem Server mehr Zugriff geben als nötig. Der Agent läuft getrennt, nur lesend
und mit eigenem Token.

### Read-Agent und Write-Agent: zwei getrennte Programme

| | Read-Agent | Write-Agent (nur, wenn du ihn willst) |
|---|---|---|
| Programm | `patchwatch-agent`, ohne besondere Rechte | `patchwatch-agent-write`, mit vollen Rechten (Linux: root, Windows: System) |
| Aufgabe | meldet Pakete, Updates, Container, Checks | installiert Updates und Software, wenn du es in der Oberfläche anforderst |
| Führt etwas vom Server aus | nie | nur fünf feste Aktionen, nie Befehle, Pfade oder Skripte |

**Wechseln** geht jederzeit mit einem Befehl auf dem Host:

```sh
sudo patchwatch-switch write    # Write-Agent dazu einrichten (nochmal ausführen: aktualisieren)
sudo patchwatch-switch read     # Write-Agent wieder entfernen
```

Unter Windows in einer PowerShell „Als Administrator“: `& "$env:ProgramFiles\patchwatch\switch.cmd" write` (oder `read`).

Der Read-Agent bleibt dabei immer derselbe und kann selbst nie etwas installieren; Token, Verlauf und Einstellungen bleiben.
Fehlt der Befehl (Agent aus einem älteren Release), einmal `switch.sh` aus dem Release laden: `sudo sh switch.sh write`.

**Patchmanagement** (Host-Seite → Reiter *Patchmanagement*; Debian und Ubuntu mit apt, [Windows](#windows) mit winget): Paketlisten aktualisieren,
Sicherheitsupdates oder alle Updates installieren, Software installieren oder entfernen. Nötig sind das Recht
„Patchen“ (`hosts.patch`, von Haus aus nur Administratoren) und zur Bestätigung ein Passkey, der 2FA-Code oder das eigene Passwort; jeder Auftrag steht im Protokoll.
Der Agent holt Aufträge selbst ab (kein offener Port am Host) und meldet Ergebnis und Ausgabe zurück.

- **Der Host entscheidet:** `/etc/patchwatch/write.toml` nennt die erlaubten Aktionen (`allow`; Entfernen ist von Haus aus aus) und auf
  Wunsch die erlaubten Pakete (`packages`). Der Server kann die Datei nicht ändern und den Write-Agent nicht einschalten.
- **Risiko:** Wer den Server übernimmt, kann auf Write-Hosts jedes Paket aus deren eingerichteten Paketquellen installieren. Eine
  `packages`-Liste begrenzt das. Für Hosts, auf denen das nicht vertretbar ist, den Write-Agent nicht einrichten.
- **Neustarts:** Updates können Dienste neu starten, Docker-Pakete auch Container. Den Host selbst startet patchwatch nie neu.
- Zieht das Entfernen andere Pakete mit, wird der Auftrag abgelehnt. Nicht abgeholte Aufträge verfallen nach einem Tag.

### Windows

Für 64-Bit-Windows ab Windows 10 / Server 2016. Unter **Agents → Agent hinzufügen** das System *Windows* wählen und den
angezeigten Befehl in einer PowerShell „Als Administrator“ ausführen; er lädt `install.ps1` und fragt den Token ohne Anzeige ab.

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1 -ServerUrl https://patchwatch.example.org
powershell -ExecutionPolicy Bypass -File install.ps1              # aktualisieren (dafür das neue install.ps1 laden)
powershell -ExecutionPolicy Bypass -File install.ps1 -NewToken    # nach „Token erneuern“
powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall
```

- **Meldet:** Windows-Version und Build, installierte Software (für alle Benutzer), offene Updates, ausstehender Neustart. Er
  öffnet keinen Port, und der Read-Agent ändert nichts.
- **Rechte (Read-Agent):** zwei geplante Aufgaben unter dem Konto „Lokaler Dienst“, ohne Administratorrechte. Alles liegt in
  `C:\Program Files\patchwatch`; den Token lesen nur System, Administratoren und dieses Konto.
- **Updates:** Der Agent fragt nur den Zwischenstand der letzten Windows-Suche ab und löst selbst keine Suche aus. Hat Windows
  noch nie gesucht, gelten die Updates als unbekannt, nicht als „keine“.
- **Keine CVE-Bewertung:** Für Windows gibt es noch keine Datenquelle. Der Host steht deshalb auf „Nicht bewertbar“, nie auf „sicher“.
- **Echtheit:** `install.ps1` enthält die SHA-256-Summe des dazugehörigen Programms und bricht bei Abweichung ab. Die
  minisign-Signatur (`.minisig`) liegt für eine Prüfung von Hand im Release.
- **Fehlersuche:** `C:\Program Files\patchwatch\state\last-report.txt` und `last-checkin.txt` nennen das letzte Ergebnis.
- **Write-Agent:** `switch.cmd write` richtet ihn ein, `switch.cmd read` entfernt ihn. Er ist eine geplante Aufgabe unter dem
  Systemkonto. Erlaubt ist, was in
  `C:\Program Files\patchwatch\write.toml` steht; Entfernen ist auch hier von Haus aus aus.
  - **Software** kommt aus der Quelle von `winget`, mit der genauen ID (`7zip.7zip`; `winget search 7zip` zeigt sie), immer für alle
    Benutzer. Ist sie schon da, wird sie aktualisiert. Programme, die es nur je Benutzer gibt, lehnt der Agent ab.
  - `winget` ist bei Windows 10 (ab 1809), Windows 11 und Server 2025 dabei. Auf älteren Servern gehen nur Windows-Updates.
  - **Windows-Updates:** Sicherheitsupdates oder alle. Eine neue Windows-Version und Updates mit Rückfragen lässt er aus.
  - Neu gestartet wird nie; braucht ein Update einen Neustart, steht das beim Auftrag.
- Container und eigene Checks gibt es unter Windows noch nicht.

### Agent einrichten: Schritt für Schritt und Beispiele

[▶ Video: Agent in der Oberfläche hinzufügen](docs/media/agent-hinzufuegen.webm) (1920 × 1080, 60 Bilder/s)

1. In der Web-UI **Agents → Agent hinzufügen**, den Namen des Hosts eingeben (z. B. `web-03`).
2. Den angezeigten **Token** kopieren. Er erscheint nur jetzt; der Server speichert nur einen Hash.
3. Den angezeigten **Installationsbefehl** auf dem Host ausführen (Server-URL ist schon eingetragen). Der Installer fragt den Token ab, die Eingabe wird nicht angezeigt.
4. Prüfen: `patchwatch-agent status`, danach erscheint der Host nach spätestens einer Datenmeldung in der Liste.

<table><tr>
<td width="50%"><a href="docs/media/agents-add-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/agents-add-dark.png"><img src="docs/media/agents-add-light.png" alt="Agent hinzufügen"></picture></a></td>
<td width="50%"><a href="docs/media/agents-token-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/agents-token-dark.png"><img src="docs/media/agents-token-light.png" alt="Token und Installationsbefehl"></picture></a></td>
</tr></table>

Der Befehl ist auf allen unterstützten Systemen derselbe. Voraussetzung sind `curl` und `minisign` (Signaturprüfung, siehe unten) sowie Root-Rechte.

**Debian 13 (trixie)**, als root angemeldet (kein `sudo` nötig):

```sh
apt update && apt install -y curl minisign
curl -fsSL -o install.sh https://github.com/EinNiki/patchwatch/releases/latest/download/install.sh
sh install.sh --server-url https://patchwatch.example.org      # Token wird abgefragt
patchwatch-agent status
```

**Ubuntu 24.04 LTS**, normaler Benutzer mit `sudo`:

```sh
sudo apt update && sudo apt install -y curl minisign
curl -fsSL -o install.sh https://github.com/EinNiki/patchwatch/releases/latest/download/install.sh
sudo sh install.sh --server-url https://patchwatch.example.org
sudo patchwatch-agent status
```

**Proxmox VE 9** (auf dem PVE-Host selbst, nicht in den Gästen). Der Proxmox-Kernel hat keine belastbare CVE-Quelle; patchwatch zeigt die Version von Proxmox VE und markiert solche CVEs als „manuell prüfen“:

```sh
apt update && apt install -y curl minisign
curl -fsSL -o install.sh https://github.com/EinNiki/patchwatch/releases/latest/download/install.sh
sh install.sh --server-url https://patchwatch.example.org
```

**Viele Server automatisch** (Token liegt in einer Datei, keine Eingabe nötig; Datei danach löschen):

```sh
install -m 600 /dev/null /root/pw.token && printf '%s\n' 'pw_…' > /root/pw.token
sh install.sh --server-url https://patchwatch.example.org --token-file /root/pw.token --auto-update
shred -u /root/pw.token
```

Nach der Installation liegt die Konfiguration in `/etc/patchwatch/agent.toml` (Beispiel unten) und der Token in `/etc/patchwatch/token`:

```toml
# /etc/patchwatch/agent.toml
server_url = "https://patchwatch.example.org"
include_packages = true           # Paketliste mitsenden (Software-Ansicht und CVE-Bewertung der Pakete); Standard: an
checkin_enabled = true            # "Daten jetzt abrufen" aus der Web-UI erreicht den Agent binnen Sekunden
checkin_wait_secs = 40
```

Ohne Veröffentlichung eines signierten Releases (siehe „Release-Signatur einrichten“) bricht der Installer absichtlich ab. Die Beispiele zeigen den vorgesehenen Ablauf; auf echten Debian-, Ubuntu- und Proxmox-Systemen habe ich sie hier nicht ausgeführt.

<details>
<summary><b>Release-Signatur einrichten (einmalig, Voraussetzung)</b></summary>


Warum minisign: ein einzelner kleiner öffentlicher Schlüssel (eine Zeile), im Skript fest eingetragen, ohne Online-Dienst
oder Transparenzlog (cosign „keyless“ bräuchte Sigstore zur Prüfzeit und ein größeres Werkzeug auf jedem Host); das Paket
ist in Debian und Ubuntu enthalten.

Bis das erledigt ist, **scheitern Installation und Update des Agents absichtlich** (Platzhalter `PW_PUBKEY`), und der
Release-Workflow überspringt Agent-Binaries und GitHub Release mit einer Warnung (die Docker-Images werden trotzdem gebaut). Der Schlüssel wurde nicht erzeugt; der private Teil darf nie in das Repository.

1. Schlüsselpaar auf einem vertrauenswürdigen Rechner erzeugen (ohne Passwort, damit die CI ihn nutzen kann):
   `minisign -G -W -p patchwatch.pub -s patchwatch.key`
2. Inhalt von `patchwatch.key` als Repository-Geheimnis `MINISIGN_SECRET_KEY` hinterlegen (GitHub: Settings → Secrets and
   variables → Actions), danach die Datei sicher löschen oder offline aufbewahren.
3. Die **zweite Zeile** von `patchwatch.pub` (beginnt mit `RW`) in `agent/dist/install.sh` bei `PW_PUBKEY=` eintragen,
   dasselbe Skript nach `install.sh` im Wurzelverzeichnis kopieren (`cp agent/dist/install.sh install.sh`) und committen.
4. Release-Tag erzeugen. Der Workflow signiert `patchwatch-agent-*-linux` und veröffentlicht die `.minisig`-Dateien.
5. Bereits installierte Agents tragen den Schlüssel in `/usr/local/lib/patchwatch/verify.sh`: einmal `install.sh` neu
   ausführen, damit sie ihn bekommen.

Tests: `sh agent/tests/install_test.sh` (läuft in der CI; ohne Root und Netz, minisign wird durch eine Attrappe ersetzt).

`install.sh` lädt das Binary aus dem GitHub Release. Der Token liegt in `/etc/patchwatch/token` (`root:root 0600`) und wird per
systemd-`LoadCredential` an den Dienst `patchwatch` (kein `DynamicUser`) gereicht.
Konfiguration: `/etc/patchwatch/agent.toml`, Beispiel in `agent/dist/agent.toml.example`.


</details>

<details>
<summary><b>Kurzer Kontakt (Check-in) und „Daten jetzt abrufen“</b></summary>


**Begriffe in der Oberfläche:** „Zuletzt gemeldet“ ist der Zeitpunkt der letzten vollständigen Meldung des Agents (intern „Report“:
Kernel, Pakete, Updates; täglich und auf Anforderung). „Zuletzt erreichbar“ ist der Zeitpunkt des letzten kurzen Kontakts
(intern „Check-in“: der Agent fragt nur, ob neue Daten gewünscht sind, und überträgt keine Daten; alle paar Minuten).
„Daten jetzt abrufen“ (früher „Jetzt aktualisieren“) fordert eine Meldung an. API, Felder, Routen und Logs behalten die
Wörter „report“ und „checkin“; nur die sichtbaren Texte ändern sich. Auf Touchgeräten steht die Erklärung hinter dem
Info-Symbol neben der Beschriftung (aufklappbar, auch per Tastatur).

Ein zweiter systemd-Timer (`patchwatch-agent-checkin.timer`, minütlich) startet `patchwatch-agent checkin`. Der Agent
wartet per Long-Poll (`checkin_wait_secs`, Standard 40): „Daten jetzt abrufen“ erreicht den Agent so binnen Sekunden. Mit `checkin_wait_secs = 0` gilt stattdessen das Intervall aus `agent.toml` (`checkin_interval_secs`, Standard 300, 60–86400; `checkin_enabled = false`
schaltet ihn ab) und fragt `POST /api/v1/agent/checkin`. Die Antwort ist ausschließlich `{"report_requested": true|false}`:
**keine Befehle, Pfade oder Skripte vom Server, kein offener Port am Host.** Nur bei `true` sendet der Agent einen Report.
(Paketaufträge holt nur das getrennte Programm des Write-Agents, siehe „Read-Agent und Write-Agent“.)
In der UI (Seite „Agents“) fordert „Daten jetzt abrufen“ bzw. „Alle Daten abrufen“ vollständige Daten an; ein „Ja“ wird pro
Anforderung genau einmal ausgegeben (Wiederholung nach 10 Minuten ohne Report), pro Host höchstens eine Anforderung je Minute.

Exit-Codes: `1` Konfiguration, `2` Erfassung, `3` Server nicht erreichbar, `4` Server lehnt ab.
Fehlermeldungen (ohne Token) landen im journald: `journalctl -u patchwatch-agent`.
`patchwatch-agent --dry-run` gibt den Report als JSON aus, ohne zu senden.


</details>

## Systempakete und Updates

Der Agent liest installierte Pakete (`dpkg-query`, nur Zeilen mit Status `ii`: Name, Architektur, Version, Quellpaket) und
simuliert die Updates mit `apt-get -s dist-upgrade` (ohne Root, ohne Sperre, ohne `apt update`). Daraus entstehen je Eintrag
**Art** (Update, neu, entfernen), installierte und verfügbare Version, Herkunft und das Merkmal **Sicherheit** (die Suite
enthält „security“, auch `-infra-security` und ESM). Zusätzlich meldet er das **Alter der Paketlisten** (neueste
Änderungszeit unter `/var/lib/apt/lists`). Von selbst führt patchwatch nie ein Update und nie `apt update` aus: Sind die Listen auf dem
Host alt (Warnung ab 7 Tagen), erscheinen neue Updates erst nach `apt update` auf dem Host. Mit dem Write-Agent lässt sich
beides in der Oberfläche anfordern.

- **Pakete senden:** `install.sh` schreibt für neue Konfigurationen `include_packages = true`. Fehlt der Schlüssel in der `agent.toml`, gilt `true`;
  `include_packages = false` schaltet das Senden der Paketliste ab (die Update-Zähler und
  die Update-Liste kommen weiterhin).
- **Volllisten nur bei Änderung:** Der Agent merkt sich den SHA-256 der zuletzt vom Server angenommenen Liste (nur nach HTTP 2xx,
  im `StateDirectory`) und sendet sonst nur `packages_hash`. Fehlt dem Server die Liste (z. B. Datenbank wiederhergestellt),
  fordert er sie über den vorhandenen Weg „Bericht anfordern“ an. Ist der Zustand nicht beschreibbar, wird die Liste immer
  gesendet. Berichte sind **Schema 2** (Schema 1 bleibt gültig, alle neuen Felder sind optional).
- **Grenzen:** Agent höchstens 20.000 Pakete (`packages_truncated`, in der Oberfläche sichtbar) und 1000 Update-Einträge (die
  Zähler zeigen immer die wahre Zahl); Server: Body ≤ 8 MiB, Pakete ≤ 30.000.
- **Oberfläche:** Host-Seite → Reiter **Pakete** (Suche, Filter „Nur mit Update“ / „Nur Sicherheit“ / „Alle“, Sortierung,
  Seiten; Deep-Link `?tab=pakete&filter=updates`), Menüpunkt **Pakete** (alle Hosts: auf wie vielen Hosts installiert, mit Update,
  mit Sicherheitsupdate, Streuung der Versionen), Hostliste mit „n offen, davon m Sicherheit“. Recht: `hosts.read`.
- **Ereignis „Neue Sicherheitsupdates auf einem Host“** (je Bericht gebündelt, höchstens fünf Namen): in der Kanalauswahl
  **standardmäßig aus**.
- **Bewertungsregeln:** Pakete und Updates beeinflussen **keine** CVE-Bewertung und keinen Host-Status außer dem bestehenden
  Hinweis „Sicherheitsupdates offen“ (Zähler aus dem Agent). Migration 0027 ist rein additiv; `hosts.updates_list` bleibt
  unberührt liegen und wird nicht mehr gelesen.
- **Reihenfolge beim Update:** zuerst den **Server** aktualisieren, dann die Agents (ein alter Server nimmt Schema 2 nicht an).

## Docker-Container und Image-Versionen

Optional und **standardmäßig aus**. Der Agent liest ausschließlich `GET /containers/json` und `GET /images/<id>/json` (feste
Positivliste, alles andere wird abgelehnt) und kopiert nur schmale Felder: Name, Container-ID (12 Zeichen), Zustand,
Erstellzeit, bereinigter Statustext, Image wie angegeben, Image-ID, `RepoDigests`, Plattform und aus den Labels **nur**
`com.docker.compose.project` und `.service`. **Nie** gelesen oder gesendet werden Umgebungsvariablen, Mounts, Befehle,
übrige Labels und Netzwerke. Zur Startzeit: `/containers/json` liefert nur `Created`; `StartedAt` gäbe es nur über
`/containers/<id>/json` (enthält Env und Mounts) und wird bewusst nicht abgerufen.

**Einschalten** (`install.sh` fragt auf einem Terminal bei der Erstinstallation „Docker-Container erfassen? [j/N]“; ohne
Terminal nur mit `--docker=proxy|socket`):

```toml
# /etc/patchwatch/agent.toml
docker_enabled = true
docker_endpoint = "http://127.0.0.1:2375"   # empfohlen: Socket-Proxy, nur lesend, nur Loopback
# docker_endpoint = "unix:///var/run/docker.sock"   # direkter Socket
```

Empfohlen ist ein Socket-Proxy (z. B. `tecnativa/docker-socket-proxy` mit `CONTAINERS=1`, `IMAGES=1`, Port nur an
`127.0.0.1`). Der direkte Socket erfordert die Gruppe `docker`, und die ist **faktisch Root** auf dem Host; `install.sh` nennt
den Befehl `usermod -aG docker patchwatch` und führt ihn nur nach ausdrücklichem „ja“ aus. Ist Docker aus oder nicht
erreichbar, zeigt die Oberfläche einen Hinweis mit Grund (Socket fehlt, keine Berechtigung, Zeitüberschreitung, unerwartete
Antwort). Details und Annahmen: [docs/containers-security.md](docs/containers-security.md).

**Agent selbst in einem Container:** Empfohlen ist die normale Installation mit `install.sh`; im Container meldet der Agent
Distribution, Pakete und Updates **des Containers**, nicht des Hosts. Damit wenigstens Name und IP-Adresse vom Host stammen
(statt Container-ID und Docker-IP), diese beiden Pfade nur lesend einhängen:

```yaml
volumes:
  - /etc/hostname:/host/hostname:ro
  - /proc/1/net:/host/net:ro
```

**Image-Versionen** prüft der **Server** bei den Registries `docker.io`, `ghcr.io` und `quay.io` (anonym, nur https; alles
andere ist „nicht prüfbar, Registry nicht unterstützt“). Ein Abruf gilt für alle Hosts (Zwischenspeicher je Registry,
Repository und Tag), höchstens eine Anfrage gleichzeitig je Registry, Wartezeit nach Fehlern, `Retry-After` wird beachtet.
Standard alle 6 Stunden, einstellbar von 1 bis 168 Stunden unter *Einstellungen → Docker-Images prüfen*; „Jetzt prüfen“ stößt
die Prüfung früher an (je Image frühestens alle 5 Minuten).

| Fall | Aussage |
|---|---|
| Mit `@sha256:` festgelegt | „Gepinnt“ (nur Information, kein Vergleich) |
| Gleitender Tag (`latest`, `1.27`, `1`): `HEAD` auf das Manifest, Digest gleich einem lokalen `RepoDigest` | „Aktuell“ |
| Digest weicht ab, Ergebnis ist ein Index: Manifest der Host-Plattform (OS, Architektur, Variante) gelesen, Konfigurations-Digest gleich der lokalen Image-ID | „Aktuell“ (nur eine andere Plattform wurde neu gebaut) |
| … sonst | „Neueres Image für diesen Tag“ |
| Plattform nicht bestimmbar | „Neueres Image“ mit dem Zusatz „für die Plattform des Hosts nicht bestätigt“ |
| Feste Version (mindestens drei Zahlenglieder, z. B. `1.27.3`, `v2.4.1-alpine`) | Tag-Liste (`n=1000`, höchstens 5 Seiten): neueste Patch-, Minor- und Major-Version getrennt; gleiches Präfix und gleiche Variante, Vorabversionen (`rc`, `beta`, `alpha`, `dev`, `pre`, `snapshot`, `nightly`) ausgeschlossen |
| Tag-Liste unvollständig | „nicht prüfbar“, nie ein falsches „aktuell“ |
| Datum, Hash, nicht lesbarer Tag | „nicht prüfbar (nicht vergleichbar)“ |
| Lokal kein Registry-Digest (selbst gebaut) | „nicht prüfbar“ |
| Registry antwortet nicht, drosselt, Antwort zu groß | „Fehler“ mit Klartext, ohne Antwortinhalt |

**Docker Hub und Abruflimit:** Laut docs.docker.com/docker-hub/usage/pulls gelten für anonyme Abrufe **100 Pulls je 6 Stunden**
und IPv4-Adresse bzw. IPv6-/64. Dort steht: „Using GET emulates a real pull and counts towards the limit. Using HEAD won't.“
Darum nutzt die Standardprüfung nur `HEAD`; `GET` (Index, Manifest, Tag-Liste, Token) nur im Abweichungsfall. Zu `tags/list`
und zum Token-Abruf steht dort nichts, sie werden vorsichtshalber als zählend behandelt. patchwatch verbraucht höchstens
**60** zählende Abrufe je 6 Stunden (aus den gespeicherten Zählern berechnet, also auch nach einem Neustart); darüber heißt es
„später geprüft“. Für `ghcr.io` und `quay.io` gibt es keine eigene Zählung, aber denselben Schutz gegen Gleichzeitigkeit und
Drosselung; Aussagen zu deren Grenzen werden nicht gemacht.

- **Rechte:** `containers.read` (ansehen) und `containers.check` (Prüfung anstoßen, setzt `containers.read` voraus); Vorlagen:
  Nur Lesen = ansehen, Betreiber = ansehen und prüfen, Administrator = alles.
- **Oberfläche:** Host-Seite → Reiter **Container**, Menüpunkt **Container** (alle Container mit Zustand, Version und CVEs; Filter laufend, mit Update, mit CVEs), in der
  Hostliste die Zeile „Container: n veraltet“ (nur bei aktiver Erfassung). Zum Aktualisieren zeigt die Oberfläche **nur Text**
  zum Kopieren: `docker compose pull <Dienst> && docker compose up -d <Dienst>` (Dienstname gegen `^[A-Za-z0-9._-]{1,64}$`
  geprüft). patchwatch startet, stoppt oder ändert nie einen Container. Ein Image wird nur gelesen, wenn jemand ausdrücklich **„SBOM erzeugen“** wählt (siehe unten).
- **CVEs zu Containern:** Die Docker-Schnittstelle liefert nur Namen und Versionen, nicht die Pakete im Image; patchwatch
  liest keine Pakete aus Images. Eine CVE-Aussage gibt es deshalb für Container, zu denen ein **SBOM importiert** ist
  (Software → SBOM importieren, Art „Docker-Image“, Image-Angabe wie `nginx:1.27`; die Zuordnung geht über Host und
  Image-Angabe). Die Liste zeigt die Funde der OSV-Prüfung; Komponenten, die OSV so nicht prüfen kann (z. B. Betriebssystempakete),
  stehen als „nicht prüfbar“, nie als „sauber“. Ohne SBOM steht „Kein SBOM“. Images, die lokal gebaut wurden (ohne Registry-Digest),
  werden nicht bei der Registry angefragt und als „Lokal gebaut“ gezeigt.
- **SBOM erzeugen (optional, nur auf Knopfdruck):** In der Spalte „Sicherheit“ (und im Container-Fenster) steht bei Containern ohne SBOM
  **SBOM erzeugen**. Vorher erscheint eine Warnung mit allem, was passiert: Ein getrennter **SBOM-Worker** liest das Image bei der
  Registry (die Schichten werden geladen, beim Docker Hub zählt das gegen das anonyme Abruflimit), erzeugt mit [syft](https://github.com/anchore/syft)
  eine Stückliste und gibt sie an den Server zurück; der importiert sie als Inventar des Hosts und prüft sie bei OSV (Paketnamen und
  Versionen gehen an osv.dev). Danach öffnet sich ein Fenster mit dem laufenden Stand und am Ende dem Ergebnis. Das Image wird nur
  gelesen, nie ausgeführt. Es geht nur für Images mit Registry-Digest von Docker Hub, ghcr.io und quay.io (öffentlich) und Linux;
  Selbstgebautes und Privates zeigt den Grund. OSV kann Alpine-, Debian- und Sprachpakete prüfen (Ubuntu und andere nicht).
  Einrichtung: `PATCHWATCH_SBOM_WORKER_TOKEN` (mind. 32 Zeichen, `openssl rand -hex 32`) in der `.env` setzen, dann
  `docker compose --profile sbom up -d`. Ohne Token ist die Funktion aus. Rechte: `containers.check` **und** `hosts.write`; höchstens
  30 Aufträge je Stunde und 20 wartende, einer zur Zeit. Der Worker ist ein eigener Container ohne Datenbank, ohne `.env`, ohne
  Schreibrechte am eigenen System (nur `/tmp` und ein Arbeitsordner auf der Platte, in den syft das Image entpackt; er wird nach
  jedem Auftrag geleert, höchstens 10 GiB), er bekommt nur die Server-Adresse und das Token.
- **Ereignis „Neues Image verfügbar“:** einmal je Image und neuem Stand, **standardmäßig aus**.
- **Bewertungsregeln:** Container-Aussagen sind Hinweise und ändern **keinen** Host-Status und keine CVE-Bewertung. Docker-Daten
  sind sichtbar, solange der Host sie in den letzten 7 Tagen gemeldet hat; nichts wird gelöscht (Migration 0028 ist additiv).

## Monitoring (Checks und Backups)

Checks im Format der Nagios-Plugins (Exit-Code 0–3, erste Zeile Statustext, Messwerte nach `|`). Ausführliche Beschreibung mit
Format, Beispielen für restic, borg und rsync und dem Sicherheitsmodell: [docs/monitoring.md](docs/monitoring.md).

- **Agent-Checks:** Definitionen liegen auf dem Host in `/etc/patchwatch/checks.d/*.toml` (root-eigen, nicht für andere
  beschreibbar). Der Agent führt nur diese Plugins aus: ohne Shell, mit leerer Umgebung, harter Zeitgrenze (die ganze Prozessgruppe
  wird beendet) und höchstens 16 KiB Ausgabe. Eigener Timer `patchwatch-agent-checks.timer` (minütlich, fällig nach `interval_secs`);
  der tägliche Report bleibt unverändert. Beispiele für Last, RAM, Platte und eine Backup-Marke installiert `install.sh` als `*.example`.
  Testen ohne Senden: `patchwatch-agent checks --dry-run`.
- **Passive Checks** für Skripte ohne Agent (Backups, NAS): eigener Token je Check, `POST /api/v1/passive` mit
  `{"exit_code": 0, "output": "OK - fertig | size=12GB duration=345s"}`. Bleibt die Meldung über die Frist aus, wird der Check
  CRITICAL („Noch nie gemeldet“ bzw. „Keine Meldung seit …“) und meldet sich über die Kanäle.
- **Externe Checks** des Servers: Ping, TCP-Port, HTTP(S). Interne Ziele nur, wenn sie in `PATCHWATCH_MONITOR_ALLOWED_TARGETS`
  stehen (Namen, IPs oder Netze wie `192.168.1.0/24`); Loopback und Metadaten-Adressen nie, keine Weiterleitungen.
- **Bewertung** wie bei Nagios: Soft/Hard nach n Fehlversuchen, Flattern, Bestätigen, Wartungsfenster, Wiederholung und Entwarnung.
  Ereignisart „Checks: Alarm und Entwarnung“ in der Kanalauswahl (bei bestehenden Kanälen einmal einschalten).
- **Oberfläche:** Reiter *Checks* je Host, Seiten *Checks* (mit Filter „Nur Probleme“) und *Backups* (letzter Erfolg, Dauer, Größe,
  Verlauf), Graphen je Messwert mit wählbarem Zeitraum. Rohwerte werden zu Stunden- und Tageswerten verdichtet; Aufbewahrung unter
  *Einstellungen → Checks*.
- **Rechte:** `monitoring.read`, `monitoring.operate` (bestätigen, Wartung), `monitoring.write` (einrichten); Änderungen stehen im
  Aktivitätsprotokoll.

```toml
# /etc/patchwatch/checks.d/disk-root.toml
name = "disk-root"
command = ["/usr/lib/nagios/plugins/check_disk", "-w", "20%", "-c", "10%", "-p", "/"]
interval_secs = 300
timeout_secs = 20
category = "system"
```

## Server

Rust (axum, tokio, sqlx) mit PostgreSQL. Migrationen laufen beim Start (`server/migrations`).

```sh
cp .env.example .env            # Felder mit "EINTRAGEN" ausfüllen (Passwort, Schlüssel, Adresse)
docker compose up -d
docker compose logs server      # beim ersten Start: einmaliges Start-Passwort für "admin"
```

Die Compose-Datei startet Postgres, Server (Port 8080) und Web-Oberfläche (Port 3000), liest alle Einstellungen aus der
`.env` und enthält keinen Reverse-Proxy: Du brauchst einen eigenen, der `/api/*` an Port 8080 und den Rest an Port 3000
schickt (Beispiel unten unter [Betrieb mit TLS](#betrieb-mit-tls)).

> **Netzwerk: patchwatch gehört nur ins Heimnetz oder hinter ein VPN.** Es ist ein Verwaltungswerkzeug mit
> Admin-Oberfläche und kein öffentlicher Dienst. Die Ports 8080 und 3000 sind in der Compose-Datei auf allen
> Schnittstellen offen; mit einer Adresse davor (`"192.168.1.10:8080:8080"`) werden sie auf eine LAN- oder
> VPN-Adresse begrenzt. Nicht ohne weiteren Schutz (VPN, IP-Filter, Zugangsschutz am Proxy) ins Internet stellen.

**Erster Start und Admin-Passwort:** Es gibt kein festes Standardpasswort. Existiert noch kein Admin, legt der
Server `admin` an: entweder mit `PATCHWATCH_ADMIN_PASSWORD` (mind. 12 Zeichen, der frühere Standardwert wird
abgelehnt) oder, wenn nichts gesetzt ist, mit einem Zufallspasswort (32 Zeichen, CSPRNG), das **genau einmal auf
stderr** erscheint (`docker compose logs server`) und nie gespeichert wird. Ein erzeugtes Passwort muss beim ersten
Login geändert werden; bis dahin sind nur Passwortwechsel und Abmelden möglich. Bestehende Installationen, deren
Admin noch das frühere Standardpasswort hat, werden beim Start erkannt und müssen es beim nächsten Login ändern.
Anmeldeversuche sind je IP und je Konto auf 10 pro 10 Minuten begrenzt (danach `429` mit `Retry-After`). Bei IPv6 hat ein
Anschluss nicht eine Adresse, sondern ein ganzes Netz; dort gilt jede Grenze je IP zusätzlich je Netz (/64 das Zehnfache,
/48 das Hundertfache). Weitere
Konten oder ein neues Passwort per Kommandozeile:
`docker compose exec -T -e PATCHWATCH_ADMIN_PASSWORD='…mind. 12 Zeichen…' server patchwatch-server create-admin ops`.

Host und Agent-Token anlegen (Web-UI folgt; bis dahin per API, Token wird nur einmal angezeigt
und serverseitig nur als SHA-256-Hash gespeichert):

```sh
curl -c jar -H 'content-type: application/json' -d '{"username":"admin","password":"…"}' https://patchwatch.example.org/api/v1/auth/login
curl -b jar -H "x-csrf-token: <csrf_token aus der Antwort>" -H 'content-type: application/json' \
     -d '{"name":"web1"}' https://patchwatch.example.org/api/v1/hosts
```

<details>
<summary><b>Aus dem Quellcode starten</b></summary>


`docker-compose.yml` enthält nur `image:`-Zeilen (kein `build:`) und zieht fertige Images aus GHCR
(`ghcr.io/einniki/patchwatch-server` und `…-web`, gebaut von `.github/workflows/images.yml` und `release.yml`). Es gibt
keine zweite Compose-Datei für Quellcode-Builds. Um den Stand dieses Checkouts zu betreiben, wird lokal mit den
Dockerfiles gebaut (Build-Kontext ist das Repo-Root) und mit **genau dem Namen und Tag** versehen, den die Compose-Datei
verwendet; die Compose-Datei bleibt unverändert:

```sh
# Server (Rust, ca. 3 Minuten beim ersten Mal) und Web-Oberfläche bauen
docker build -f server/Dockerfile -t ghcr.io/einniki/patchwatch-server:${PATCHWATCH_VERSION:-latest} .
docker build -f web/Dockerfile    -t ghcr.io/einniki/patchwatch-web:${PATCHWATCH_VERSION:-latest} .

# Neu starten, ohne die lokalen Images durch GHCR-Images zu ersetzen (--pull never); Postgres und seine Daten bleiben unberührt
docker compose up -d --no-deps --pull never server web

# Prüfen
docker compose ps                    # server und web "healthy"
docker compose logs --tail 50 server # Migrationen, "listening"; beim ersten Start das einmalige Admin-Passwort
docker compose logs --tail 20 web
```

Nur der Server geändert (z. B. ein Serverfix)? Dann reichen der erste `docker build` und
`docker compose up -d --no-deps --pull never server`. `docker compose pull` (oder `up` ohne `--pull never` mit fehlendem
Image) holt wieder das GHCR-Image und überschreibt den lokal gebauten Tag.


</details>

<details>
<summary><b>Betrieb ohne Docker (systemd)</b></summary>


Server und Web-Oberfläche laufen auch als normale systemd-Dienste (`patchwatch-server`, `patchwatch-web`, zusammengefasst im
`patchwatch.target`). Voraussetzungen: systemd, Node.js 22 oder neuer (nur für die Oberfläche), PostgreSQL 15+, ein Reverse-Proxy mit TLS.

```bash
cargo build --release --locked -p patchwatch-server       # als normaler Benutzer im Repository
(cd web && npm ci && npm run build)
sudo deploy/systemd/install.sh                             # legt Benutzer patchwatch an, installiert nach /opt/patchwatch
sudoedit /etc/patchwatch/patchwatch.env                    # Datenbank, PATCHWATCH_PUBLIC_URL, optional Admin-Passwort
sudo systemctl start patchwatch.target                     # Status: systemctl status patchwatch-server patchwatch-web
```

- Die Dienste laufen als Systembenutzer `patchwatch` ohne Rechte, mit Härtung (`ProtectSystem=strict`, eigene `/tmp`, Syscall-Filter);
  `systemd-analyze security` bewertet beide mit „OK“. Server: `127.0.0.1:8080`, Oberfläche: `127.0.0.1:3000`
  (anderen Port in `/etc/patchwatch/web.env` mit `PORT=…`). Abstürze starten sie automatisch neu, das Target startet beim Booten.
- Reverse-Proxy: `deploy/systemd/Caddyfile.example` (Caddy aus dem Paketmanager). `/api` geht an den Server, alles andere an die Oberfläche.
- Erstes Admin-Passwort ohne Vorgabe: `journalctl -u patchwatch-server | grep -i passwort`. Logs allgemein: `journalctl -u patchwatch-server -u patchwatch-web`.
- Update: neu bauen und `sudo deploy/systemd/install.sh --start` (Konfiguration in `/etc/patchwatch` bleibt). Entfernen: `--uninstall`.
- Getestet: Installation, Start, Login im Browser über Caddy, Neustart nach `SIGKILL`, sauberes Stoppen und Entfernen (Ubuntu mit systemd 259,
  Datenbank in einem Wegwerf-Container).


</details>

<details>
<summary><b>Agent-Token ändern und prüfen</b></summary>


Der Token steht nie in einem Befehlsargument (sichtbar in `ps` und der Shell-History); `--token <wert>` wird abgelehnt.

```sh
sudo patchwatch-agent set-token                      # Eingabe ohne Echo
sudo patchwatch-agent set-token --stdin < datei      # aus Standardeingabe (nur eine Zeile)
sudo patchwatch-agent set-token --token-file /pfad   # aus Datei (kein Symlink)
sudo patchwatch-agent set-token --no-test            # ohne Test-Report
sudo patchwatch-agent set-token --migrate            # Token aus agent.toml nach /etc/patchwatch/token verschieben
patchwatch-agent status                              # Version, Konfiguration, Token-Herkunft, Fingerabdruck, Rechte, letzter Lauf
```

`set-token` prüft das Format (`pw_…`, 16–128 Zeichen aus `A-Za-z0-9_-`), schreibt atomar mit `0600 root:root` und sendet
danach einen Test-Report: „Token akzeptiert (Host: …)“, „Token abgelehnt (401)“ oder „Server nicht erreichbar“. Der Dienst
wird nicht neu gestartet; danach `sudo systemctl start patchwatch-agent`. Steht ein Token in `agent.toml`, meldet der Befehl das
und bietet `--migrate` an (Sicherung der Konfiguration ohne Token). `status` zeigt nur die ersten 8 Hex-Zeichen des SHA-256 als Fingerabdruck.
Lehnt der Server den Token ab, beendet sich der Agent mit Exit-Code 4 und einer Zeile im Journal. `install.sh` und
`patchwatch-agent-update` ändern weder Token noch Konfiguration; der Test-Lauf danach unterscheidet „Update ok, Report ok“,
„Update ok, Token abgelehnt“ und „Update fehlgeschlagen“.

Konfiguration per Datei (`/etc/patchwatch/server.toml`, Pfad über `PATCHWATCH_CONFIG`) oder
Umgebungsvariablen `PATCHWATCH_*` (siehe `docker-compose.yml`). Wichtige Werte:
`stale_after_hours` (26), `report_retention_days` (180), `timezone`, `daily_summary_time`,
`ntfy.url`/`ntfy.topic`/`ntfy.token`, `trust_proxy`, `cookie_secure`. Secrets erscheinen nicht in Logs.

Verhalten: Ein Host gilt als **stale**, wenn er sich länger als 26 h nicht gemeldet hat. Jeder
Statuswechsel erzeugt ein Event und (bei konfiguriertem ntfy) sofort eine Benachrichtigung; zusätzlich
gibt es eine Tageszusammenfassung zur konfigurierten Uhrzeit. Der Verlauf der Datenmeldungen wird nach
`report_retention_days` per täglichem Cleanup-Job gelöscht.


</details>

<details>
<summary><b>Warum kein Redis?</b></summary>


Es gibt keinen nachweisbaren Bedarf: Die Job-Queue (Benachrichtigungen mit Retry/Backoff,
Cleanup, Tageszusammenfassung) nutzt `FOR UPDATE SKIP LOCKED`, Events und Wakeups laufen über
`LISTEN/NOTIFY`. Das Datenaufkommen (ein Report je Host und Tag) braucht keinen Cache. Redis wird
daher weder benötigt noch eingesetzt; das spart einen Dienst im Betrieb.


</details>

### Sicherheit

Admin-Login mit argon2id, Session-Cookie (`HttpOnly`, `Secure`, `SameSite=Strict`, nur als Hash
gespeichert), CSRF-Token für alle verändernden Aufrufe, Rate-Limits (Login je IP und Benutzer,
Reports, allgemeine API), strikte Eingabevalidierung. Eine Anfrage darf 64 KiB groß sein (Berichte und SBOM-Dateien 8 MiB,
Prüfergebnisse des Agents 4 MiB) und höchstens 5 Minuten dauern; Endpunkte der Agents prüfen das Token, bevor sie den
Inhalt lesen. Server nur über VPN/WireGuard oder hinter einem TLS-Reverse-Proxy erreichbar machen; `trust_proxy=true` nur
setzen, wenn ein vertrauenswürdiger Proxy davorsteht und den echten Client in `X-Forwarded-For` anhängt.

**Ausgehende Proxys:** `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` werden für Benachrichtigungskanäle und Quellen-Spiegel
(alles, was die SSRF-Prüfung durchläuft) bewusst **ignoriert**: Ein Proxy würde die geprüfte, gepinnte Adresse umgehen.
Die Feeds der festen Standardquellen (Ubuntu, Debian, OSV, NVD, KEV) laufen über den allgemeinen Client und
folgen den Proxy-Variablen (OIDC dagegen nutzt die SSRF-Prüfung und ignoriert sie); deren Ziele kommen nicht aus Benutzereingaben. Eine eigene, ebenfalls geprüfte
Proxy-Einstellung gibt es nicht; sie wäre nur mit Prüfung der Proxy-Adresse selbst sinnvoll.

**Gespeicherte Schlüssel gehören zu ihrer Adresse.** Schlüssel und Adresse einer Quelle (NVD) oder eines Kanals (Gotify, ntfy,
Webhook mit Bearer-Token, Matrix, SMTP) werden getrennt gespeichert. Ändert ein Admin Adresse, Host oder Port, wird der
gespeicherte Schlüssel **verworfen** und muss neu eingegeben werden (die Oberfläche weist darauf hin: „Mit einer neuen
Adresse wird der gespeicherte Schlüssel entfernt. Bitte neu eingeben.“; ein Kanal, der einen Schlüssel braucht, lässt sich
dann nur mit neuem Schlüssel speichern). So lässt sich ein Schlüssel nicht durch bloßes Umstellen der Adresse an einen
fremden Server schicken. Gleiches Ziel in anderer Schreibweise (Groß-/Kleinschreibung des Hosts, `:443`, anderer Pfad)
behält den Schlüssel; ein anderer Host oder Port nicht. Einzige Ausnahme: Die neue Adresse ist exakt der offizielle Host
des Typs (NVD: `services.nvd.nist.gov`, ntfy: `ntfy.sh`) per `https://`. Ein Schlüssel wird nie über `http://` gespeichert oder
gesendet, außer der Host steht ausdrücklich in `PATCHWATCH_NOTIFY_ALLOWED_HOSTS`. Weiterleitungen werden nie befolgt.
Schlüssel erscheinen nie in API-Antworten, Logs oder Fehlermeldungen. Die Regel steht an einer Stelle
(`server/src/notify/secret_target.rs`) und gilt für CVE-Quellen und alle Kanäle.

### Profilbild

In der Seitenleiste steht vor dem Namen ein rundes Profilbild (28 px; eingeklappt nur das Bild, der Name als Tooltip).
Standard ist ein Kreis mit **Initialen**, lokal erzeugt: Farbe aus sechs festen Tokens (`--av-1` … `--av-6`, Kontrast
≥ 4,5:1 in Hell und Dunkel), deterministisch aus dem Benutzernamen. Es gibt keinen Gravatar, keinen externen Dienst und keine
frei wählbare Bild-URL.

Unter Einstellungen → Konto lässt sich ein eigenes Bild setzen („Profilbild ändern“, „Entfernen“):

- **Im Browser:** nur PNG, JPEG, WebP (Typ an den Bytes erkannt, nicht an der Endung; kein SVG, kein GIF), höchstens 2 MB,
  Zuschnitt auf 128 × 128 (Zoom und Verschieben), Neukodierung als WebP bzw. PNG, höchstens 64 KB.
- **Auf dem Server** (`PUT /api/v1/auth/avatar`, CSRF-Token, 10 Versuche je 10 Minuten): Es gibt **keine Bildbibliothek**
  (keine neue Angriffsfläche). Stattdessen wird nur das im Browser neu kodierte Bild streng geprüft: Signatur, Länge ≤ 64 KB,
  exakt 128 × 128, `Content-Type` passt zum Inhalt, bei PNG alle Chunk-Prüfsummen und nur Bild-Chunks, bei WebP nur
  `VP8`/`VP8L`/`VP8X`/`ALPH`; Text, EXIF, XMP, Animation und Anhängsel werden abgelehnt. Ein kleines Farbprofil (ICC, ≤ 4 KB)
  ist erlaubt, weil Chrome es an WebP anhängt. Der Server dekodiert nichts und kodiert nicht neu; wer die API direkt
  anspricht, kann also nur ein Bild speichern, das diese Prüfung besteht.
- **Speicherung:** in der Datenbank (`admin_users.avatar`, `bytea`, Migration `0018`). Auslieferung nur über
  `GET /api/v1/auth/avatar` für angemeldete Admins mit festem `Content-Type`, `X-Content-Type-Options: nosniff`,
  `Cache-Control: private`, `Content-Security-Policy: default-src 'none'`. Das Bild wird nie in die Seite eingebettet.

### Benachrichtigungskanäle

ntfy, Matrix, Gotify, Discord-Webhook und „Live im Browser“ werden in der UI eingerichtet und in der Datenbank
gespeichert. Je Kanal: an/aus, Zugangsdaten, Testnachricht und Ereignisse (Host-Status, Agent still, neue CVE auf
der Watchlist, Fix verfügbar, Feed-Fehler, Tageszusammenfassung mit Uhrzeit/Zeitzone). Die `PATCHWATCH_NTFY_*`-Variablen
bleiben als Voreinstellung; Werte aus der UI haben Vorrang.

- **`PATCHWATCH_SECRET_KEY`** (32 Byte, base64; `openssl rand -base64 32`) verschlüsselt Tokens und Webhook-URLs
  (XChaCha20-Poly1305, der Kanalname ist authentifizierte Zusatzinformation). **Sichere den Schlüssel getrennt von
  der Datenbank** – geht er verloren, sind gespeicherte Geheimnisse unlesbar und müssen neu eingegeben werden.
  Ohne Schlüssel lässt sich kein Geheimnis speichern. Geheimnisse sind write-only: die API liefert nur „gesetzt“.
- **SSRF-Schutz**: Ziele müssen öffentlich erreichbar sein (kein Loopback, privat, link-local, CGNAT …), es gibt keine
  Redirects, Timeouts sind kurz, die Antwort der Gegenseite wird nie gelesen. Testnachrichten melden nur
  `ok`, `nicht erreichbar` oder `HTTP <Code>`.
- **`PATCHWATCH_NOTIFY_ALLOWED_HOSTS`** erlaubt interne Ziele (z. B. `gotify.lan,10.0.0.5`) – nur exakte Hosts/IPs,
  keine Wildcards. Loopback und `169.254.0.0/16` (inkl. Metadaten-IP) bleiben immer gesperrt.

### Live-Updates (WebSocket)

`GET /api/v1/live` schiebt kleine Ereignisse (`report_received`, `host_status`, `host_cve_status`, `report_requested`,
`checkin`, `notification`, `resync`) an die UI; die UI lädt Daten danach über die REST-API nach. Der Endpunkt ist
nur mit gültiger Session erreichbar (sonst 401), die `Origin` muss zum `Host`-Header passen oder in
`PATCHWATCH_ALLOWED_ORIGINS` stehen (sonst 403), eingehende Nachrichten werden ignoriert, die Session wird
minütlich neu geprüft, maximal 64 gleichzeitige Verbindungen. Ein Reverse Proxy muss WebSocket-Upgrades für `/api/*` durchreichen (Caddy tut das).

## CVE-Abgleich

Ein Hintergrund-Scheduler im Server ruft alle 60 Minuten (konfigurierbar, mit bis zu 10 % Jitter) die Feeds ab.
Jede Quelle ist ein Adapter hinter dem Trait `CveSource` (`server/src/cve/`); weitere Quellen wie Red Hat
oder Alpine kommen als eigener Adapter dazu. Debian und die Ubuntu-API importieren auch Anwendungspakete;
die Ubuntu-OVAL-Massendaten bleiben auf Kernel beschränkt. Der Host-Gesamtstatus bewertet weiterhin den
laufenden Kernel. Zusätzliche Paketbewertungen stehen im [Software-Inventar](docs/software-inventory.md).

| Quelle | Abruf | Besonderheit (an echten Antworten geprüft) |
|---|---|---|
| Ubuntu `cves.json` | inkrementell | **Standard ist der Hybridmodus** (`PATCHWATCH_CVE_UBUNTU_MODE=hybrid`, Begründung und Messwerte in [docs/ubuntu-source.md](docs/ubuntu-source.md)): **täglich** je relevantem Release (Releases der Ubuntu-Hosts plus `PATCHWATCH_CVE_UBUNTU_BULK_RELEASES`) die Canonical-OVAL-Datei als bedingte Anfrage (`ETag`/`If-Modified-Since`, 304 = nichts zu tun), gestreamt entpackt und geparst (nie ganz im Speicher; Grenzen `PATCHWATCH_CVE_UBUNTU_OVAL_MAX_BYTES`, `..._OVAL_MAX_XML_BYTES`, `..._OVAL_TIMEOUT_SECS`; Weiterleitungen nur auf denselben Host). Übernommen werden nur **behobene Kernel-Einträge** mit Fixversion; fehlende oder nur „Kernel läuft“-Einträge bleiben „unbekannt“ (nie behoben oder nicht betroffen). **Stündlich** die ersten Seiten der API für offene Fälle: Seitengröße 20, bei Fehlern 10, dann 5 (nie darunter), nach fehlerfreien Läufen wieder größer, bei 422 wird das Maximum gelernt, `Retry-After` gilt (höchstens 15 Minuten), eine Anfrage gleichzeitig, `PATCHWATCH_CVE_UBUNTU_PAGE_PAUSE_MS` Pause (Standard 2000), Zeitlimit `PATCHWATCH_CVE_UBUNTU_PAGE_TIMEOUT_SECS` (Standard 90). Ein Ausfall der API ist kein Totalausfall: die Massendaten gelten weiter, aber nur innerhalb ihrer Frische, `max(3 × Intervall, 36 Stunden)`; danach zeigen die Hosts dieses Releases „CVE-Lage unbekannt“ (Rot bleibt Rot). Die Quelle ist erst **vollständig**, wenn für jedes relevante Release der letzte Import gelungen und frisch ist. Die Intervalle (täglicher Import, stündlicher Abruf, je mindestens 15 Minuten) stehen in den Einstellungen. Ein vorhandener Rückstandsabbau wird nicht gelöscht, sondern ruht (`feed_state.backfill_parked`) und läuft im Modus `api` weiter. **Es folgt die Beschreibung des Rückfallmodus `api`.** Die API hat **keinen** „updated since“-Filter. Es wird absteigend nach `updated` paginiert (20 CVEs, ca. 3,7 MB je Seite) und am gespeicherten Cursor gestoppt. Erstabruf: alles, was innerhalb des **Horizonts** (`PATCHWATCH_CVE_UBUNTU_HORIZON_DAYS`, Standard 365 Tage nach `updated`, `0` = ganze Liste) geändert wurde, verteilt auf mehrere Läufe; Watchlist-CVEs außerhalb davon werden einzeln nachgeladen. Pro Lauf höchstens `PATCHWATCH_CVE_UBUNTU_MAX_PAGES` Seiten (Standard 100). Der Fortschritt wird gespeichert, der nächste Lauf setzt per Offset dort fort (eine Seite Überlappung). Die Quelle gilt erst als vollständig, wenn der Horizont erreicht ist (bzw. bei späteren Rückständen der alte Cursor); bis dahin zeigt die Feed-Tabelle „Erstabruf läuft: Seite N von etwa M (Schätzung)“ bzw. „Rückstand wird abgebaut“, nie „Aktuell“, und Hosts werden nicht grün (siehe „Bewertungsregeln“). Wird eine Quelle gelöscht und neu angelegt, beginnt der Erstabruf von vorn. Eine Seite ist ca. 3,7 MB groß (169 Kernel-Pakete je CVE), auf dem Netz aber nur ca. 90 KB (gzip).  **Bei Drosselung oder Ausfall (429, 5xx, Timeout, Verbindungsabbruch):** je Seite 3 Versuche mit exponentiellem Backoff und Jitter, `Retry-After` (Sekunden oder Datum, höchstens 15 Minuten) hat Vorrang; danach endet der Lauf sauber, geladene Seiten bleiben gespeichert und der nächste Lauf setzt dort fort. Nach einem Fehllauf wartet der Scheduler 2, 5, 10, 30 Minuten (danach wieder das normale Intervall; ein Erfolg setzt zurück). Zwischen zwei Seiten liegt eine Pause (`PATCHWATCH_CVE_UBUNTU_PAGE_PAUSE_MS`, Standard 500), es läuft höchstens eine Anfrage gleichzeitig; der User-Agent nennt das Projekt. Ein Lauf ohne Fortschritt über `PATCHWATCH_CVE_STALL_TIMEOUT_SECS` (Standard 1800) wird abgebrochen und freigegeben. |
| Debian Security Tracker | bedingt | Es gibt **keinen ETag**, aber `Last-Modified`: `If-Modified-Since` ergibt bei Unverändertem 304 und es passiert nichts. 87 MB entpackt, daher streamendes Parsen (alle Quellpakete) und hartes Größenlimit. |
| OSV.dev (optional, `PATCHWATCH_CVE_SOURCES=ubuntu,debian,osv`) | je CVE, nur bei Lücken | Ergänzend; Distributions-Tracker haben Vorrang. Gefragt wird nur nach CVEs, zu denen Debian und Ubuntu für den Kernel eines Hosts nichts liefern (Watchlist und noch offene Bewertungen), höchstens 50 je Lauf, der Rest folgt in den nächsten Läufen. Antworten enthalten fremde Ökosysteme (werden gefiltert). Kennt OSV die CVE nicht, bleibt sie „unbekannt“. |

**Bewertung** (`fixed`, `vulnerable`, `fix pending`, `not affected`, `UNKNOWN`) erfolgt pro Host und CVE für den
**laufenden** Kernel, mit dpkg-Versionsvergleich (Crate `debversion`). Zusätzlich gibt es **„gefixt installiert,
Neustart nötig“**: Der Fix steckt in einem installierten, aber noch nicht gebooteten Kernel. Jede Bewertung
speichert eine Begründung und die zugrunde liegenden Quelleneinträge (Klick in der Matrix).

**Änderungserkennung:** Je (CVE, Quelle, Release, Paket) wird der normalisierte Status gespeichert. Eine neue CVE
oder ein geänderter Status (z. B. `vulnerable` → `fixed in 6.8.0-35.35`) erzeugt sofort ein Event, betroffene Hosts
werden neu bewertet, und ein Wechsel des Host-Status löst die Benachrichtigung aus. Der erste Import einer Quelle
erzeugt bewusst keine Event-Flut. Watchlist-CVEs werden im UI hervorgehoben und bei Änderungen gemeldet.

**Fehlerrobustheit:** Ist ein Feed nicht erreichbar oder hat sich sein Format geändert, bleibt der alte Stand
erhalten, der Fehler wird gespeichert und unter `GET /api/v1/feeds` als „veraltet seit …“ ausgewiesen (auch wenn
der Scheduler hängt). Nie wird eine Quelle stillschweigend als gesund gewertet. Abrufe haben Timeouts,
Größenlimits und Retry mit Backoff; nach 3 Fehlschlägen in Folge gibt es genau eine Benachrichtigung.

<details>
<summary><b>Bewertungsregeln</b></summary>


Pro Host und CVE wird aus den Daten der Quellen (`cve_source_status`) und dem laufenden Kernel ein Status gebildet
(`server/src/cve/eval.rs`; die Regeln sind getestet):

| Quellenstand für Release und Kernelpaket | Ergebnis |
|---|---|
| Behoben in Version V, der laufende Kernel ist ≥ V | behoben (nicht gespeichert) |
| Behoben in V, der laufende Kernel ist älter, ein installierter neuerer Kernel ist ≥ V | Neustart nötig |
| Behoben in V, weder laufender noch installierter Kernel erreicht V | **verwundbar** |
| Behoben, aber ohne gültige Fix-Version | unbekannt |
| Offen (`needed`, `ignored`, `deferred`) | **verwundbar** |
| **Fix angekündigt, aber nicht veröffentlicht (Ubuntu `pending`)** | **verwundbar**, Begründung „verwundbar, Fix in Arbeit (voraussichtlich in V), noch nicht veröffentlicht“ |
| Nicht betroffen | nicht betroffen (nicht gespeichert) |
| Unklar, kein Eintrag, ungültige Version, Proxmox-Kernel | unbekannt, nie „behoben“ |

Die Regel zu „Fix angekündigt“ gilt seit Commit `fd5ed39`: Solange der Fix nicht veröffentlicht ist, ist der Host
verwundbar (wie auf ubuntu.com „Vulnerable“). Deshalb erscheint ein angekündigter Fix in Host-Status, Host-Liste,
CVE-Liste und Benachrichtigungen als **verwundbar**; der Zähler „Fix angekündigt“ bleibt in der Oberfläche vorhanden, wird
für neue Bewertungen aber nicht mehr erzeugt. Der Fix-Filter „offen“ der CVE-Liste umfasst verwundbar und angekündigt,
„behoben“ nur veröffentlichte Fixes. Zeilen abgeschalteter oder gelöschter Quellen werden bei der Bewertung ignoriert
(seit `0cd2c5e`, `reeval.rs`).

**Anzeige – Spalte „CVE“ der Hostliste.** Die Einträge stehen zu zweit nebeneinander (2 × 2 feste Spalten), nach Wichtigkeit
sortiert: offen, Fix angekündigt, Neustart nötig, unbekannt, gefixt. Einträge mit dem Wert 0 entfallen. Jeder Eintrag zeigt
Symbol, Zahl und Wort (nie nur Farbe) und führt zur Host-Seite mit passendem Filter. Es sind höchstens vier Plätze sichtbar;
gibt es mehr als vier Einträge, steht auf dem vierten Platz „+N“ (N = Zahl der nicht gezeigten Einträge) mit Tooltip und
einem Popover, das alle auflistet. Bei den heutigen vier Zuständen (plus „Fix angekündigt“ nur selten) entfällt „+N“ meist.

**Anzeige im CVE-Fenster („Fix im Archiv“ und „Fix in Arbeit“).** Beide Angaben stammen aus verschiedenen Quellen und
dürfen sich nicht widersprechen: „Fix im Archiv“ zählt nur **veröffentlichte** Fixes (Quellenstatus ungleich `fix_pending`;
Server: `open_with_fix` in `routes/hosts.rs`), „Fix in Arbeit“ ist der angekündigte, noch nicht veröffentlichte Fix.
Ein angekündigter Fix wird nie als bestätigter Fix gezeigt: Die Zeile trägt den Zusatz „(angekündigt)“, und der
Tooltip „Fix im Archiv“ erscheint nur bei veröffentlichten Fixes. Das Detail unterscheidet den Stand des Trackers (Quelle)
vom apt-Kandidaten des Hosts (`/hosts/{id}/updates`): Der Kandidat belegt, dass ein Paketupdate bereitsteht, ersetzt aber
nicht die Fix-Version des Trackers. `eval.rs` bleibt unverändert.

**Debian: Archiv und Security.** Der Debian Security Tracker führt je Release EINEN Status und EINE Fix-Version und je Suite
(`trixie`, `trixie-security`) die Version des Quellpakets. Der Adapter legt je Suite Version und Status ab
(`cve_source_status.suites`): Suite-Version ≥ Fix-Version = gefixt, darunter verwundbar. Die Bewertung eines Hosts bleibt
dieselbe Regel wie oben (Vergleich des laufenden Kernels mit der Fix-Version, `eval.rs` unverändert): Ein Host, dessen Kernel
unter der Fix-Version liegt, ist **verwundbar**, auch wenn die Security-Suite den Fix schon enthält; die Host-Ansicht
zeigt dann „Fix verfügbar über Security-Updates“, bis der Host die Version installiert hat. Ob ein Host das Security-Archiv
aktiviert hat, ist nicht bekannt.

**Doppelte Paketnamen im Bericht (Multiarch).** Meldet ein Host denselben Paketnamen mehrfach (z. B. `libc6:amd64` und
`libc6:i386` ohne Architekturangabe im Bericht), bleibt **die niedrigere Version** (Debian-Regeln aus dem Crate
`debversion`, nicht Textvergleich: `1:2.0` > `2.0`, `1.0~rc1` < `1.0`). Eine verwundbare Version verschwindet so nie hinter einer
gefixten; die Reihenfolge im Bericht spielt keine Rolle, bei Gleichstand entscheidet ein fester Vergleich der Quellfelder.
Eine nicht lesbare (oder leere) Version wird nie von einer lesbaren verdeckt; sie bleibt stehen.
**Grenze:** Der Bericht enthält keine Architektur und der Schlüssel der Tabelle `host_packages` ist (Host, Name); ohne
Migration lassen sich beide Architekturen daher nicht getrennt speichern. Der Kernel wird nicht über diese Tabelle bewertet:
der laufende Kernel kommt aus dem `kernel`-Block des Berichts und wird mit seiner eigenen Version geprüft (getestet).

Grün (kein offener CVE-Befund) zeigt ein Host nur, wenn alle zuständigen Quellen nutzbar sind (siehe nächster
Abschnitt); sonst „Nicht bewertbar“ (neutraler Chip, nie grün) mit Begründung.


</details>

<details>
<summary><b>Filter</b></summary>


Die CVE-Seite filtert je Distribution (Debian, Ubuntu) nach „gefixt“, „offen“ oder „egal“. Filter und Anzeige benutzen
**dieselbe Definition der Chips** (`chips_sql` in `server/src/routes/cves.rs`): ein Chip je (Quelle, Release), sein Status ist der
ungünstigste aller Pakete (verwundbar, dann Fix angekündigt, unbekannt, gefixt); bei Releases, die auf einem Host laufen, zählen
nur die Pakete, auf die sich die Bewertung der Hosts stützt.

- **gefixt** = mindestens ein Release der Distribution auf einem deiner Hosts hat einen Chip „gefixt“. Bei Debian gilt ein
  Release als gefixt, wenn die Security-Suite **oder** das Archiv die Fix-Version enthält; eine CVE, die nur im Archiv offen,
  aber in Security gefixt ist, zählt als „gefixt“.
- **offen** = mindestens ein Release auf einem deiner Hosts hat einen Chip „verwundbar“ oder „Fix angekündigt“. Bei Debian:
  weder Security noch Archiv enthält die Fix-Version (z. B. nur in einem Zwischenarchiv).
- Chips anderer Releases (Release läuft auf keinem deiner Hosts) sind gestrichelt und gedämpft; eine Legende
  dazu gibt es nicht (die Erklärung steht im Tooltip).
- **egal** = keine Bedingung. Debian und Ubuntu sind mit **UND** verknüpft.
- **Fester Bezug auf deine Hosts** (kein Auswahlfeld mehr): Die Filter „Debian/Ubuntu gefixt/offen“ und „Betrifft meine Hosts“
  beziehen sich ausschließlich auf Releases, die auf mindestens einem Host laufen. In der Spalte „Distributionen“ stehen zuerst
  die Chips dieser Releases; alle anderen stehen eingeklappt unter „+ N weitere Releases“ (gestrichelt, gedämpft, Tooltip „Läuft
  auf keinem deiner Hosts“), ohne Einfluss auf Filter und Sortierung; Aufklappen bleibt möglich. Die Legende über der Tabelle
  sagt: „Filter berücksichtigen nur Releases deiner Hosts.“ Der alte URL-Parameter `releases=` wird von der Oberfläche ignoriert.
  Eine CVE, die nur in einem Release ohne eigenen Host gefixt ist, wird deshalb nicht als „gefixt“ gefunden. Findet ein Filter
  nichts, nennt die Seite die aktiven Filter und bietet „Filter zurücksetzen“ an. Die API behält `releases=all` unverändert für
  andere Clients und Tests (unbekannte Werte gelten als `mine`, kein Fehler).
- **Betrifft** (Auswahlfeld in der Filterzeile, `?affects=all` in der URL, Standard „Meine Hosts“, Alternative „Alle“): „Meine Hosts“ zeigt nur CVEs, bei
  denen **mindestens ein Host** den Zustand *verwundbar*, *Fix angekündigt* oder *Neustart nötig* hat. *Unbekannt* (z. B.
  Proxmox), *gefixt* und *nicht betroffen* zählen nicht; unbekannte Hosts werden in der Spalte „Hosts“ trotzdem genannt.
  Beobachtete CVEs (Watchlist) und die gezielte Suche zeigen unabhängig davon alles. Über der Tabelle steht „N CVEs betreffen
  deine Hosts“ als reiner Text (die Zahl gilt für die übrigen Filter). Ist die Liste im Standard
  leer, steht „Keine CVE betrifft deine Hosts“ mit dem Textlink „Alle CVEs anzeigen“, der das Feld auf „Alle“ stellt.
- **Sortierung** (`?sort=`, serverseitig, feste Liste): Standard `hosts` = zuerst die CVEs mit den meisten betroffenen Hosts, dann
  Level (hoch zuerst), dann die neuere Veröffentlichung; die Spalte „Hosts“ sortiert danach (Pfeil kehrt um). Daneben `latest`
  (Veröffentlichung), `level` und `updated`. Beobachtete CVEs stehen immer oben. „Weitere laden“ holt die nächste Seite aus
  derselben festen Reihenfolge (Tiebreak: CVE-ID), nichts springt.
- **Aktualisiert** (Spalte, Sortierung `updated`) ist die **letzte Änderung laut Quelle**, bei mehreren Quellen die neueste
  (`cves.source_updated_at`). Liefert keine Quelle ein Datum, steht „unbekannt“, nie der Importzeitpunkt. Daten liefern die Ubuntu-API
  (`updated_at`), NVD (`lastModified`) und OSV (`modified`); die Ubuntu-OVAL-Massendaten und der Debian Security Tracker enthalten kein
  Änderungsdatum. Der Importzeitpunkt steht getrennt als „Zuletzt abgeglichen“ (`cves.last_synced_at`, Tooltip und CVE-Detail).
  Ein erneuter Import ändert „Aktualisiert“ nicht. Bestehende Zeilen behalten ihre Daten (Migration 0016 ist additiv); ein Quelldatum
  lässt sich aus den gespeicherten Rohdaten nicht rekonstruieren und wird beim nächsten Import der Quelle nachgefüllt, sofern sie eines liefert.
- **Zeiten** erscheinen in der Oberfläche in **Europe/Berlin** (absolut im Tooltip), unabhängig von Server (UTC) und Browser; „vor n Tagen“
  zählt Berliner Kalendertage, auch über den Sommerzeitwechsel. Die **Uptime** der Hosts wird aus der Bootzeit berechnet
  (Reportzeit minus vom Agenten gemeldete Uptime) und läuft zwischen den Reports weiter; die Host-Seite nennt die Bootzeit („gestartet 06.11. 22:27“).
- **Zusammenspiel**: *Debian/Ubuntu* filtern über die Chips der Releases deiner Hosts. *Betrifft* filtert über die Hosts und ist
  davon unabhängig; beide sind mit **UND** verknüpft.
- Der Filter hängt am **Typ** der Quelle (`debian`, `ubuntu`), nicht an ihrer stabilen ID; abgeschaltete oder gelöschte Quellen
  behalten ihre Daten, die weiter angezeigt und gefiltert werden.


</details>

<details>
<summary><b>Abruf-Läufe der CVE-Quellen</b></summary>


Jeder Abruf (Zeitplan, „Jetzt abrufen“ je Quelle, „Alle abrufen“) ist ein **Lauf** in der Tabelle `feed_runs`
(Migration `0017`, nur additiv). Ein Lauf durchläuft die Phasen *Verbinden → Herunterladen → Auswerten → Speichern →
Hosts prüfen → Fertig*; Dauer je Phase, Bytes, Einträge und Hosts werden mitgeschrieben, nie Antwortinhalte oder Schlüssel.
Je Quelle bleiben die letzten 50 beendeten Läufe.

| Endpunkt | Wirkung |
| --- | --- |
| `POST /api/v1/feeds/{id}/run` (`{confirm?}`) | `202 {run}`; `409 {code:"running", run_id}` hängt sich an den laufenden Lauf an; `428 {code:"backoff"}` verlangt Bestätigung (`confirm:true`); `429 {code:"too_soon"\|"backoff_limited", retry_after}` |
| `POST /api/v1/feeds/refresh` | alle aktiven Quellen nacheinander: `202 {runs, running, skipped}` oder `409` |
| `GET /api/v1/feeds/runs?active=true` | laufende und vor <30 s beendete Läufe; mit `?source=&limit=` der Verlauf |

Regeln: mindestens **60 s** zwischen zwei Abrufen derselben Quelle; in der Wartezeit nach Fehlern (Backoff) braucht ein
manueller Abruf eine Bestätigung und ist auf **einen Versuch je 5 Minuten** begrenzt. Pro Quelle läuft höchstens ein Lauf
(eindeutiger Teilindex); die Läufe mehrerer Quellen laufen nacheinander.
Fortschritt kommt als Live-Ereignis `feed_run` (höchstens 2 je Sekunde), die Oberfläche fragt zusätzlich alle 3 s nach,
solange ein Lauf aktiv ist.

**Ursache von „Ein Abruf läuft bereits“:** Der alte Abruf hielt eine globale Sperre für *alle* Quellen, solange irgendeine
Quelle lud, speicherte oder Hosts bewertete. Nur das Laden hatte einen Fortschrittswächter; Speichern und Bewerten hatten
keine Obergrenze, und der Knopf lieferte in dieser Zeit nur den 409-Fehler ohne Hinweis, was läuft. Jetzt gilt: Herzschlag
je Lauf, eine harte Obergrenze (4 × `CVE_STALL_TIMEOUT_SECS`), beim Start werden verwaiste Läufe als „unterbrochen“
markiert (`sweep_stale`), und ein zweiter Klick zeigt den laufenden Lauf an, statt einen Fehler.


</details>

<details>
<summary><b>Grenzen der CVE-Bewertung</b></summary>


- **Proxmox-Kernel (`-pve`) haben keine belastbare CVE-Quelle.** Sie werden immer als **UNKNOWN** bewertet („manuell
  prüfen“, Link zu den [Proxmox Security Advisories](https://forum.proxmox.com/forums/security-advisories.26/)),
  nie als „grün“, und lösen **keinen** ntfy-Alarm aus. Im UI lässt sich „geprüft am …“ setzen; die Markierung
  verfällt, sobald sich der laufende Kernel ändert.
- UNKNOWN gilt auch bei fehlender Datenlage (kein Eintrag im Tracker, Quellpaket nicht zuordenbar, unbekannter
  Status, ungültige Version), nie „behoben“.
- Ubuntu-Status `ignored` und `deferred` zählen als verwundbar (der Hersteller behebt nicht). Ubuntu `DNE` wird ignoriert.
- Eine CVE-Quelle ist nur nutzbar, wenn sie eingeschaltet ist, mindestens einen **vollständigen** Abruf hatte (kein offener Erstabruf/Rückstand), der letzte Erfolg nicht älter ist als max(3 × Intervall, 6 h) und kein Dauerfehler (3 Fehlschläge in Folge) vorliegt. Ohne nutzbare Quelle der Distribution (oder wenn eine eingeschaltete Quelle nicht nutzbar ist) zeigt der Host „CVE-Lage unbekannt“ mit Begründung („Quelle X unvollständig / veraltet / fehlerhaft“), nie grün. Bereits bekannte verwundbare CVEs bleiben sichtbar („Rot bleibt rot“).
- Es werden nur CVEs bewertet, die in den geladenen Feeddaten vorkommen: bei Ubuntu die zuletzt aktualisierten und
  die Watchlist, bei Debian alle Kernel-CVEs. Gespeichert werden nur Ergebnisse mit Handlungsbezug (verwundbar,
  Fix angekündigt, Neustart nötig, unbekannt) und alle Watchlist-Einträge; die Matrix berechnet weitere Zellen live.
- Hosts, die einen Kernel aus einem Repository ohne passende Tracker-Daten nutzen (z. B. Backports), werden UNKNOWN.


</details>

## Web-UI

Next.js (App Router, TypeScript, Tailwind) in `web/`. Die UI hat **kein eigenes Backend**: Sie spricht nur mit der
Rust-API unter `/api/v1` (Sitzungs-Cookie + CSRF-Token). Seiten: Host-Übersicht (sortier- und filterbar, URL-Zustand),
Host-Detail (Kernel, Neustart, Updates, CVE-Bewertung mit Begründung, Verlauf), CVE-Liste mit Watchlist und
Feed-Zustand je Quelle („veraltet seit …“).

**UI v2** (Seitenleiste: Hosts · CVEs · Agents · Benachrichtigungen · Einstellungen):

- **Tabellen**: In der Hostliste und der CVE-Liste (Ziel `/cves/<ID>`) ist die ganze Zeile klickbar (Maus, Touch; Hostname bzw. CVE-ID bleibt der echte Link, Strg/Cmd/Shift und
  Mittelklick öffnen einen neuen Tab, markierter Text und Bedienelemente in der Zeile (Stern, Hostlinks, „+N“-Popover) lösen nichts aus; die CVE-Zelle der
  Hostliste öffnet die Host-Seite gefiltert). Agents und CVE-Quellen haben kein Detailziel, ihre Zeilen sind bewusst nicht klickbar. Die Tabellen (Hosts, Agents, CVEs, CVE-Quellen) füllen die ganze Inhaltsbreite bis 2560 px:
  jede Spalte hat einen prozentualen Anteil und eine Mindestbreite, die letzte Spalte endet am rechten Inhaltsrand, freier
  Platz geht an die Textspalten (Host, Beschreibung, Hostname). Text steht linksbündig, Zahlenspalten (Updates, Uptime)
  rechtsbündig samt Kopf; der Zellabstand ist links und rechts gleich (12 px ab 768, 16 px ab 1280, 24 px ab 1600), alle
  Zellen stehen vertikal mittig. Schmalere Fenster blenden Spalten aus (Hosts: Agent unter 1600 px, Uptime unter 1440 px,
  „Zuletzt gemeldet“ und Updates unter 1280 px), unter 768 px werden Zeilen gestapelt, bei vergrößerter Schrift auch
  breiter, sobald der Behälter der Tabelle schmaler als 40 rem ist; die Seite scrollt nie waagerecht.
  In der CVE-Liste zeigt die Spalte „Hosts“ die Zusammenfassung und darunter die Hostnamen als Links (höchstens 3, der Rest
  hinter „+N“).

- **CVE-Quellen** (oben auf der CVE-Seite): Die Kopfzeile zeigt links den Titel „CVE-Quellen“, rechts „Alle abrufen“ und „Quelle hinzufügen“
  (einziger Primärknopf; 32 px hoch, wie alle gleichrangigen Knöpfe; mobil 44 px); unter 1100 px sind es Symbolknöpfe mit Tooltip und `aria-label`,
  unter 640 px eine eigene Reihe in gleicher Breite (44 px). Der Zustandschip zeigt nur das Wort, das Datum („seit …“)
  steht klein darunter. Unter 1280 px entfällt die Spalte „Intervall“ (steht in den Details), unter 1024 px werden die
  Quellen zu Karten. Die Aktionen je Quelle stehen ohne Menü nebeneinander: „Jetzt abrufen“ (Akzentrand), „Abschalten“
  bzw. „Einschalten“, „Bearbeiten“ und „Löschen“ (Fehlerfarbe, 16 px Abstand). Ist die Spalte schmaler als 28 rem
  (Container-Query), werden die letzten drei zu Symbolen (16 px) mit Tooltip. „Löschen“ fragt nach und warnt bei laufendem
  Abruf, „Abschalten“ zeigt einen Hinweis mit „Rückgängig“.
- **CVEs**: Spalte „Distributionen“ mit einem Chip je Quelle und Release (Icon + Text + Fix-Version). Standard sind nur
  Releases, die auf deinen Hosts laufen („+ n weitere Releases“ blendet den Rest ein). Filter:
  Distribution sowie „Debian gefixt, Ubuntu offen“ und umgekehrt. `/cves/<ID>` zeigt Quellen-Links, letzte Änderung und
  betroffene Hosts.
- **Host-Detail, CVE-Lage**: ein Satz als Entscheidungshilfe („Nach dem Neustart auf 7.0.0-42.42 sind noch 81 CVEs
  offen, 2894 werden behoben.“; ohne nötigen Neustart „81 CVEs offen, kein Fix installiert.“; ohne offene „Keine
  offenen CVEs.“), ein gestapelter Balken und vier gleich große Kacheln (ab 1280 px in einer Reihe neben der Spalte „Host-Details“, die bei großer Schrift erst ab 60 rem Inhaltsbreite erscheint; 640–1279 px 2×2, darunter eine Spalte): **Offen** (kein Fix installiert; darunter, wie viele einen Fix im
  Archiv haben), **Neustart nötig** (Fix installiert, läuft erst nach dem Neustart), **Gefixt**; nur bei Proxmox-Kernel zusätzlich **Manuell prüfen**. Ein Zähler „unbekannt“ wird auf Host-Seiten nicht angezeigt (die API liefert ihn weiter; die CVE-Liste zeigt ihn unter „Alle“). „Nicht betroffen“ wird in der Host-Ansicht nicht angezeigt (die API liefert die Zahl weiter; eine alte
  URL mit `?cve=not_affected` öffnet die Standardansicht). Jede Kachel zeigt Zahl, Wort, Icon und eine Zeile, die aktive ist per Rahmen und Haken markiert. Es
  steht immer nur **eine** Liste da (Standard „Offen“): nach Level (hoch zuerst), dann Alter sortiert; „Neustart nötig“ und
  „Gefixt“ sind nach Fix-Version gruppiert (neueste zuerst, „Gefixt“ eingeklappt, „Alle anzeigen“ klappt alles auf).
  Suche (CVE-ID und Text) und Level-Filter gelten für die aktive Liste. Die Kernel-Zeile zeigt laufenden und neuesten
  installierten Kernel. Beim Scrollen
  bleibt eine verkürzte Leiste mit den Zählern stehen. Ein Eintrag ohne Fix-Version zählt nie als „Fix installiert“.
  Ist die zuständige Quelle eingeschränkt, steht über der Liste ein Hinweis (z. B. „Ubuntu: Offene Fälle nicht vollständig
  geladen (API überlastet, seit 22:08) …“), die Kachel „Offen“ trägt ein Warnsymbol und „kann unvollständig sein“; nie
  „alles gut“. Proxmox-Hosts bleiben „nicht bewertbar, manuell prüfen“ (nie grün).
- **Agents**: Tabelle mit Name, Hostname laut Agent, Distribution, „Zuletzt gemeldet“, „Zuletzt erreichbar“, Aktionen und Agent-Version (ab 1024 px alle sieben Spalten ohne waagerechten Überlauf, darunter gestapelte Karten); „Daten jetzt abrufen“,
  „Token erneuern“, Löschen mit Bestätigung. „Agent hinzufügen“ zeigt den Token einmalig und einen Installationsbefehl
  **ohne** Token (`install.sh` fragt ihn ohne Echo ab).
- **Benachrichtigungen**: ntfy, Matrix, Gotify, Discord und „Live im Browser“, je mit Zugangsdaten (write-only),
  Ereignisauswahl und Testnachricht.
- **Einstellungen**: Passwort ändern, Farbschema, Aufbewahrung des Verlaufs der Datenmeldungen (7–3650 Tage).
- Änderungen erscheinen live (WebSocket, siehe oben) ohne Neuladen; Meldungen des Browser-Kanals und Ergebnisse von Aktionen als Toast (oben rechts).

Die Matrix über Hosts und CVEs kommt später als Umschalter „Liste | Matrix“ auf der CVE-Seite.

Design und Barrierefreiheit sind in [`web/DESIGN.md`](web/DESIGN.md) festgelegt (Palette mit gemessenen Kontrasten,
Schriften, Statusdarstellung: immer Icon + Text + Farbe, nie „grün“ bei fehlender Datenlage). Hell/Dunkel folgt dem System.
Mit axe-core gegen Hell, Dunkel und Mobil geprüft: keine Verstöße.

### Betrieb mit TLS

`docker compose up -d` startet Postgres, Server und Web-Oberfläche. Ein Reverse-Proxy gehört nicht dazu: Er leitet
`/api/*` an den Server (Port 8080) und alles andere an die Web-Oberfläche (Port 3000) und setzt `X-Forwarded-For`.
In der `.env` müssen `PATCHWATCH_PUBLIC_URL` (die Adresse im Browser), `PATCHWATCH_TRUST_PROXY=true` und bei HTTPS
`PATCHWATCH_COOKIE_SECURE=true` stehen. Nur bei Betrieb per `http://IP` ohne HTTPS gilt `PATCHWATCH_COOKIE_SECURE=false`;
Passkeys und OIDC brauchen HTTPS und eine Domain.

<details>
<summary><b>Beispiel: Caddy als Reverse-Proxy</b></summary>

Mit Caddy aus dem Paketmanager (`/etc/caddy/Caddyfile`); Server und Oberfläche laufen auf demselben Host:

```
patchwatch.example.org {
	handle /api/* {
		reverse_proxy 127.0.0.1:8080
	}
	handle {
		reverse_proxy 127.0.0.1:3000
	}
}
```

Eine Vorlage mit Sicherheits-Headern liegt in `deploy/systemd/Caddyfile.example`. Ein Proxy in einem anderen Container
oder auf einem anderen Host nimmt statt `127.0.0.1` die Adresse des Docker-Hosts.
`PATCHWATCH_SECRET_KEY` getrennt von der Datenbank sichern, sonst sind gespeicherte Geheimnisse (z. B. Kanal-Token,
2FA) nicht lesbar.

</details>

<details>
<summary><b>UI als Produktionsbuild starten (schnell)</b></summary>


`npm run dev` (`next dev`) ist für die Entwicklung gedacht und deutlich träger: ungebündelte Module (~800 KB statt ~175 KB
JavaScript je Seite), Kompilierung beim ersten Aufruf, Entwicklungs-Overlay. Zum Ausprobieren und Messen der echten
Geschwindigkeit die UI als Produktionsbuild starten:

```sh
cd web
npm run build
npm run start:prod        # http://0.0.0.0:3100, leitet /api (inkl. WebSocket) an PATCHWATCH_API_URL (Standard http://127.0.0.1:8080)
PORT=3200 PATCHWATCH_API_URL=http://127.0.0.1:8080 npm run start:prod
```

`start:prod` ersetzt lokal den Reverse-Proxy (komprimiert Text, reicht `/api` und den Live-WebSocket durch); im Betrieb
übernimmt das Caddy (`encode zstd gzip`) bzw. das Docker-Image. Messwerte und Messskripte: [`docs/perf.md`](docs/perf.md).


</details>

<details>
<summary><b>Entwicklung</b></summary>


```sh
docker run -d --name pw-pg -e POSTGRES_USER=patchwatch -e POSTGRES_PASSWORD=dev -e POSTGRES_DB=patchwatch -p 127.0.0.1:5432:5432 postgres:17-alpine
export PATCHWATCH_DATABASE_URL=postgres://patchwatch:dev@127.0.0.1:5432/patchwatch PATCHWATCH_COOKIE_SECURE=false
cargo run -p patchwatch-server -- create-admin admin      # Passwort per stdin oder PATCHWATCH_ADMIN_PASSWORD
cargo run -p patchwatch-server                             # API auf :8080
python3 scripts/dev-seed.py http://127.0.0.1:8080 admin    # Beispielhosts und -reports
cd web && npm ci && npm run dev                            # UI auf :3000, /api wird an :8080 weitergereicht
```

Der Live-WebSocket läuft in der Entwicklung direkt gegen die API (Next.js leitet keine Upgrades weiter):
`NEXT_PUBLIC_PATCHWATCH_LIVE_PORT=8080 npm run dev` und dem Server die UI-Origin erlauben, z. B.
`PATCHWATCH_ALLOWED_ORIGINS=http://localhost:3000`. In Produktion läuft alles über dieselbe Origin (Caddy).

Tests: `cargo test --workspace` (Integrationstests brauchen `DATABASE_URL` auf eine Postgres-Instanz), im Web
`npm run lint && npm run typecheck && npm run build`.


</details>

## Qualitätsprüfung

<details>
<summary><b>Prüfungen und Skripte anzeigen</b></summary>

`scripts/layout-check.mjs` und `scripts/a11y.mjs` brauchen einen Stack mit Demo-Hosts **und** CVE-Daten, sonst fehlen auf den
Host-Seiten die CVE-Listen. `scripts/dev-stack.sh` baut den reproduzierbar auf, ohne Anfragen an echte Feed-Quellen:

```sh
scripts/dev-stack.sh up                # Postgres (pw-night-pg, 127.0.0.1:55440), Server :8091, Mock-Feeds :8190, Seed, ein Feed-Abruf, Web :3300
scripts/dev-stack.sh status            # was läuft (nie das Passwort)
scripts/dev-stack.sh restart-server    # setzt das In-Memory-Login-Limit zurück
scripts/dev-stack.sh restart-web       # startet nur die Web-UI neu (nach npm --prefix web run build)
scripts/dev-stack.sh down              # stoppt nur die eigenen Prozesse und entfernt den eigenen Container

export PW_MODULE=/pfad/zu/node_modules/playwright PW_CHROME=/pfad/zu/chrome PW_BASE=http://127.0.0.1:3300 \
       PW_PWFILE=$PW_STACK_DIR/admin.pw AXE_JS=web/node_modules/axe-core/axe.min.js
node scripts/layout-check.mjs && node scripts/a11y.mjs     # nacheinander, nie zwei Browser gleichzeitig
```

Zwei weitere Prüfungen, gleiche Umgebung (`scripts/dev-stack.sh restart-server` davor setzt das Login-Limit zurück):

```sh
# Responsiv: alle Seiten und Zustände x 12 Breiten (320 bis 2560), Querformat, Zoom 200 %, Schriftzoom 200 %, hell/dunkel,
# reduzierte Bewegung. Prüft Überlauf, abgeschnittenen Text, Fenster im Viewport, Trefferflächen < 768 px, Knopfhöhen,
# Tabellenrand, axe (serious/critical) und Layoutsprung; schreibt eine Ergebnistabelle. Gruppen einzeln: login, hosts,
# host-detail, packages, containers, cves, cve-detail, cve-sources, agents, notifications, settings, notfound, sidebar. Keine verändernden Aktionen.
node scripts/responsive-all.mjs ergebnis.md [gruppe,gruppe]
# Pixelvergleich mit docs/design/snapshot-2026-11-11/screenshots (1440/390 px, hell/dunkel); Abweichung in %, Schwelle 2 %.
# Die Demo-Daten unterscheiden sich vom Snapshot, Treffer sind zu deuten (PW_DIFFDIR schreibt Differenzbilder).
node scripts/snapshot-diff.mjs ergebnis.md
```

Robustheit (`scripts/fuzz-inputs.mjs`, `scripts/load-test.mjs`, nur fetch, Ergebnis in `docs/overnight/robustness.md`):

```sh
scripts/dev-stack.sh restart-server && node scripts/fuzz-inputs.mjs   # ungültige Eingaben an alle Routen; Exit 1 bei 5xx oder Antwort über 5 s (~7 min wegen des API-Limits)
# Last: Wegwerf-Server mit PATCHWATCH_TRUST_PROXY=true starten (sonst greift das Limit von 600 Anfragen/min je IP); für 3.000 CVEs je Host
# den Mock mit `node scripts/mock-feeds.mjs 8190 --demo-load=3000` starten (erzeugte "[Demo-Last]"-CVEs, nur Wegwerf-Stack) und einen Debian-Abruf auslösen
PATCHWATCH_TRUST_PROXY=true scripts/dev-stack.sh restart-server && node scripts/load-test.mjs   # 50 gleichzeitig x 10 Runden je Route: Median, p95, Maximum, Server-RSS
```

Beide Skripte verändern nichts Gültiges (der Fuzz schickt nur abzulehnende Werte); danach für den Seed-Zustand `down && up`.

Ausfall (`scripts/e2e-outage.mjs`, ein Browser): stoppt **nur** den in `PW_PG_CONTAINER` genannten Container (muss mit `pw-night-`
beginnen) für `PW_OUTAGE_SECS` (30) Sekunden und startet ihn wieder, auch bei Fehlern. Prüft 503 mit deutschem Text und `Retry-After`,
Fehlerzustand im UI ohne Umleitung zur Anmeldung, die Fehlerseiten bei Render-Fehlern, Erholung ohne Neustart (gleiche PID), gleiche
Hosts-/CVE-Zahlen, Live-Anzeige und LISTEN/NOTIFY danach. Fordert für zwei Hosts einen Report an, sonst keine Änderung.

```sh
scripts/dev-stack.sh restart-server && PW_PG_CONTAINER=pw-night-pg PW_SERVER_PIDFILE=$PW_STACK_DIR/server.pid node scripts/e2e-outage.mjs   # Exit 1 bei Fehlern
```

Ist die Datenbank beim Start des Servers noch nicht erreichbar, versucht er es bis zu 60 s lang erneut (Backoff 1 s bis 5 s); im
Betrieb antwortet die API bei nicht erreichbarer Datenbank mit 503 (`code: db_unavailable`) und erholt sich ohne Neustart.

Funktionstest Ende-zu-Ende (`scripts/e2e-functional.mjs`: Anmeldung und Sperre, Passwortwechsel mit Rückgabe, Hosts, Token und
Check-in, auch mit dem echten Agent-Binary, Watchlist, Filter, Suche, Quellenverwaltung, Abruf-Läufe mit Fehlermodi, Kanäle, WebSocket,
Profilbild). Er **verändert** Daten (Debian-Quelle wird gelöscht, Passwort kurz geändert): nur im Wegwerf-Stack, danach
`scripts/dev-stack.sh down && scripts/dev-stack.sh up`. Für den vollen Umfang den Server mit `PATCHWATCH_SECRET_KEY` (Geheimnisse der
Kanäle) und `PATCHWATCH_CONFIG=<toml>` mit `[cve] request_timeout_secs = 2, retries = 2, retry_base_delay_ms = 200` (Zeitüberschreitung)
starten; die Mock-Feeds nehmen den Fehlermodus per `POST /__mode` (`ok`, `fresh`, `304`, `503`, `503ra`, `422`, `hang`). Ergebnis
und Abdeckung: `docs/overnight/functional.md`.

```sh
scripts/dev-stack.sh restart-server && node scripts/e2e-functional.mjs      # Exit 1 bei Fehlern
```

Das Web-UI kommt aus dem vorhandenen Build (`npm --prefix web run build`). Zustand (PID-Dateien, Logs, zufälliges
Admin-Passwort mit `chmod 600`) liegt außerhalb des Repos in `PW_STACK_DIR`; Ports, Containername und Passwortdatei sind über
`PW_*`-Variablen einstellbar (Kopf von `dev-stack.sh`). `scripts/mock-feeds.mjs [Port]` (nur Node-Standardbibliothek) liefert
auf 127.0.0.1 die Demo-Dateien aus `scripts/fixtures/` in der Form der echten Quellen: Debian-Tracker (`Last-Modified`, 304),
Ubuntu-API (paginiert, `limit` höchstens 20), Ubuntu-Einzelabruf und die OVAL-Dateien für noble und jammy (beim Start mit
`bzip2` komprimiert). Die CVE-IDs sind echt, die Statuswerte erfunden („[Demo]“); sie ergeben auf den Seed-Hosts offene,
„Neustart nötig“-, gefixte und unbekannte CVEs, Proxmox bleibt „unbekannt / manuell prüfen“. Die Adressen der eingebauten
Quellen stehen in der Konfiguration (`PATCHWATCH_CVE_UBUNTU_URL`, `..._OVAL_URL`, `..._DEBIAN_URL`) und dürfen auf Loopback
zeigen; der SSRF-Schutz für in der UI angelegte Quellen bleibt unverändert.

</details>

## Benutzer und Rechte

Menü **Benutzer** (nur mit dem Recht `users.manage`) mit den Tabs *Benutzer* und *Aktivität*. Die OIDC-Anmeldung wird unter
**Einstellungen → OIDC** eingerichtet (`/settings#oidc`, Recht `oidc.manage`); `/users#oidc` leitet dorthin um. Der **Server**
prüft bei jeder Anfrage das benannte Recht der Route (Standard: verweigert, 401 ohne Anmeldung, 403 ohne Recht). Die Oberfläche
blendet Aktionen ohne Recht nur aus. Rechte und Status werden bei **jeder** Anfrage aus der Datenbank gelesen; Rechteänderung,
Rollenwechsel, Sperren, Löschen, Passwortwechsel und -reset beenden alle Sitzungen des Benutzers sofort.

Es gibt drei **Vorlagen** (Administrator, Betreiber, Nur Lesen); jeder Benutzer kann zusätzlich **einzelne Rechte** haben („Eigene“).
Im Dialog setzt die Vorlage die Schalter, danach lässt sich jedes der 22 Rechte einzeln ändern. Schreiben, Ausführen und Löschen
setzen das jeweilige Lesen voraus (die Abhängigkeit steht an einer Stelle im Server, die Schalter folgen ihr). Ältere Konten ohne
eigene Auswahl folgen weiter ihrer Rolle; Migration 0024 ändert kein bestehendes Konto.

| Vorlage | Rechte |
|---|---|
| Nur Lesen | Hosts, Container, CVEs, Quellen-Zustand, Kanäle, Einstellungen ansehen |
| Betreiber | wie Nur Lesen, dazu Hosts anlegen/löschen und abrufen, Agent-Token erneuern, Image-Prüfung anstoßen, CVEs beobachten, Quellen und Kanäle ändern und abrufen/testen, Schlüssel setzen, Einstellungen und Zeitpläne ändern |
| Administrator | alle Rechte, auch Benutzer verwalten (`users.manage`), OIDC einrichten (`oidc.manage`), Aktivitätsprotokoll (`audit.read`) |

Keine Vorlage und kein Recht zeigt Geheimnisse (Token, Passwörter, Client-Secret): Die API gibt sie nie aus, nur „gesetzt/nicht
gesetzt“; vergeben wird nur das **Setzen** (`sources.secrets.write`, `channels.secrets.write`). Die vollständige Sicherheitsliste steht in
[docs/users-security.md](docs/users-security.md).

- **Keine Rechteausweitung:** Man vergibt nur Rechte, die man selbst hat, und verwaltet (ändern, sperren, löschen, freigeben,
  Passwort zurücksetzen) nur Benutzer, deren Rechte eine Teilmenge der eigenen sind (sonst 403 mit Klartext).
- **Einmalpasswort:** Lokale Konten bekommen ein Zufallspasswort (32 Zeichen), das **einmal** angezeigt wird (nie in Logs,
  nie erneut abrufbar) und beim ersten Anmelden geändert werden muss (mindestens 12 Zeichen).
- **Sensible Rechte** (`users.manage`, `oidc.manage`, `audit.read`) zu vergeben oder zu entziehen und jeder Rollenwechsel verlangen
  das eigene Passwort (bei OIDC-Konten eine Anmeldung, die höchstens 5 Minuten alt ist); Rechteänderungen verlangen zusätzlich den
  Namen des Benutzers. Niemand ändert die eigenen Rechte oder löscht/sperrt sich selbst.
- **Aussperrschutz:** Der letzte aktive **lokale** Benutzer mit `users.manage` lässt sich nicht löschen, sperren, herabstufen
  oder ihm das Recht entziehen (Transaktion mit Zeilensperre, auch bei gleichzeitigen Anfragen). In der Liste sind die Knöpfe
  dafür gesperrt, mit Tooltip und sichtbarem Grund.
- **Löschen ist weich:** Das Konto wird gesperrt und anonymisiert (Name, E-Mail, OIDC-Identität, Passwort, Bild entfernt),
  damit das Aktivitätsprotokoll gültige Verweise behält.
- **Aktivitätsprotokoll:** Anmeldungen, Benutzer- und OIDC-Änderungen mit Zeit, Benutzer, Ergebnis und **gekürzter** IP
  (IPv4 /24, IPv6 /48); nie Passwörter, Token, Secrets oder Sitzungs-IDs. Aufbewahrung 365 Tage
  (Einstellung `audit.retention_days`, 30–3650).
- Beim Update läuft Migration 0021/0022 beim Start: alle bisherigen Konten werden Administrator; frühere `oidc:<email>`-Konten
  werden zu OIDC-Konten im Status *wartet auf Freigabe* (siehe unten).

## OIDC einrichten

Neben dem Passwort lässt sich ein OIDC-Anbieter einrichten (*Einstellungen → OIDC* oder `PATCHWATCH_OIDC_*`, siehe `.env.example`).
Voraussetzung: `PATCHWATCH_PUBLIC_URL=https://patchwatch.example.org` (daraus entsteht die Redirect-URI
`<public-url>/api/v1/auth/oidc/callback`, ersatzweise `PATCHWATCH_OIDC_REDIRECT_URL`) und `PATCHWATCH_SECRET_KEY`
(das Client-Secret wird verschlüsselt gespeichert). *Verbindung testen* (erst nach dem Speichern möglich) nutzen, bevor jemand sich anmeldet.

1. **Authentik:** Provider *OAuth2/OpenID*, Client-Typ vertraulich, Redirect-URI wie oben (exakt), Signaturschlüssel
   *RS256* (Zertifikat zuweisen), Scopes `openid email profile`; Issuer ist die *OpenID-Konfigurations-Aussteller*-URL
   (`https://auth.example.org/application/o/<slug>/`). Gruppen: Scope-Mapping `groups` ist im Standard-Scope `profile` enthalten.
2. **Keycloak:** Client *OpenID Connect*, *Client authentication* an, *Standard flow* an, Redirect-URI wie oben;
   Issuer `https://kc.example.org/realms/<realm>`. Gruppen: Client-Scope mit Mapper *Group Membership* (Token-Claim `groups`,
   *Full group path* aus).
3. **Authelia:** `identity_providers.oidc.clients` mit `client_id`, `client_secret` (Hash), `redirect_uris`,
   `scopes: [openid, profile, email, groups]`, `token_endpoint_auth_method: client_secret_basic` oder `client_secret_post`;
   Issuer ist die öffentliche Authelia-Adresse. E-Mail und Gruppen liefert bei Authelia oft nur der UserInfo-Endpunkt;
   patchwatch ruft ihn bei Bedarf ab.

**Regeln (fest eingebaut):** Authorization Code mit PKCE S256, state (Cookie + Datenbank, einmalig, 10 Minuten) und nonce;
die Signatur des ID-Tokens wird gegen das JWKS des Anbieters geprüft (nur RS256 und ES256; `none`, HMAC und
Schlüsseltyp-Verwechslung werden abgelehnt), außerdem `iss`, `aud`, `azp`, `exp`, `iat`, `nbf` (60 s Toleranz) und `nonce`.
JWKS-Cache 10 Minuten, Neuabruf bei unbekannter `kid` höchstens einmal je Minute. Ein Konto wird **nur** über (Issuer, `sub`)
gefunden, **nie** über E-Mail oder Namen: gleiche E-Mail mit neuem `sub` ergibt ein neues, getrenntes Konto.
Neue Konten sind standardmäßig *ausstehend* (ohne Rechte, bis ein Administrator sie freigibt und die Rolle wählt); es gibt nie
automatisch Administratorrechte. Optionen unter *Einstellungen → OIDC*: *Nur Lesen vergeben* (nur bei Gruppenzuordnung oder verifizierter
E-Mail in `…_ALLOWED_DOMAINS`/`…_ALLOWED_EMAILS`) oder *Ablehnen*; **Gruppe → Rolle**: ist eine Zuordnung eingerichtet, gilt sie
als maßgeblich (keine passende Gruppe = Nur Lesen). Eine **Hochstufung** durch den Anbieter wartet auf die Bestätigung eines
Administrators (Hinweis in der Tabelle), eine **Herabstufung** wirkt sofort; eine Administrator-Zuordnung speichert nur,
wer sein Passwort bestätigt. Nach jeder Anmeldung gibt es eine neue Sitzungs-ID. Das Rücksprungziel `return_to` stammt nur
aus einer Positivliste relativer Pfade. Fehler zeigen dem Browser nur „Anmeldung nicht möglich“; der Grund (fester Code,
nie Tokens) steht im Aktivitätsprotokoll. Die Passwort-Anmeldung bleibt als Notzugang bestehen, mindestens ein lokaler
Administrator bleibt immer erhalten.

**Sicherheit der Abrufe:** Discovery, JWKS, Token- und UserInfo-Endpunkt laufen durch die SSRF-Prüfung (nur `https://`,
Adresse geprüft und gepinnt, keine Weiterleitungen, kein Proxy, Zeitlimit, Antwort höchstens 256 KiB, alle Endpunkte beim
selben Host wie der Issuer). `http://` ist nur für Hosts erlaubt, die in `PATCHWATCH_NOTIFY_ALLOWED_HOSTS` stehen (Anbieter
im Heimnetz); Loopback und Link-Local bleiben immer gesperrt.

## Zugang wiederherstellen

Ist der Zugang verloren (Passwort vergessen, alle Administratoren gesperrt oder gelöscht, OIDC-Anbieter ausgefallen), hilft
der Server-Unterbefehl auf dem Server selbst (der Zugriff auf den Server ist die Berechtigung):

```sh
docker compose exec server patchwatch-server reset-admin <benutzer>   # fragt das Passwort ohne Anzeige ab (zweimal)
```

Er macht `<benutzer>` (wird angelegt, falls es fehlt) zum aktiven **lokalen Administrator**, hebt Sperre, Löschvermerk und
OIDC-Bindung auf, schaltet Zwei-Faktor aus und die Anmeldung per Passwort wieder ein, entfernt die Passkeys, beendet alle Sitzungen des Kontos und schreibt einen Eintrag ins Aktivitätsprotokoll. Das Passwort steht
nie in Argumenten, Umgebung oder Dateien (ohne Terminal liest der Befehl die erste Zeile von stdin). Mindestens 12 Zeichen.

## Sicherheitshinweise

- Nach dem Update: Migration läuft beim Start; Server neu starten; OIDC (falls genutzt) neu prüfen, frühere `oidc:<email>`-Konten
  freigeben oder neu anlegen; mindestens einen lokalen Administrator mit starkem Passwort behalten.
- `PATCHWATCH_PUBLIC_URL` und `PATCHWATCH_SECRET_KEY` setzen, sonst lässt sich OIDC nicht speichern.
- Hinter einem Reverse-Proxy `trust_proxy=true` nur setzen, wenn der Proxy `X-Forwarded-For` anhängt (Rate-Limits und
  Aktivitätsprotokoll nutzen die Client-IP).
- Vergib `users.manage`, `oidc.manage` und `audit.read` (Vorlage Administrator) sparsam; Betreiber können Hosts, Quellen und Kanäle ändern, aber keine Benutzer verwalten.

### Ubuntu-Erstabruf: Umfang und Entscheidung

Die Ubuntu-API hat keinen „updated since“-Filter, `limit` ist auf 20 begrenzt. Gemessen: 22.307 CVEs ≈ 1.116 Seiten, ca. 90 KB je Seite im Netz (gzip, ca. 3,7 MB entpackt, 169 Kernel-Varianten je CVE), insgesamt ca. 100 MB Übertragung und ca. 5,6 Mio. gespeicherte Statuszeilen bei vollständigem Abruf; Antwortzeit 0,2–30 s je Seite. Bei 100 Seiten je Lauf und 60 Minuten Intervall sind das ca. 12 Läufe (ca. 12 Stunden) für die ganze Liste. Etwa 4.000 CVEs wurden in der letzten Woche geändert (Sammelaktualisierungen), ein kurzer Horizont spart daher kaum Seiten; 365 Tage decken ca. 95 % der Liste ab. **Entscheidung:** Horizont = konfigurierbares Alter nach `updated`, Standard 365 Tage; `PATCHWATCH_CVE_UBUNTU_HORIZON_DAYS=0` lädt alles. Ein Filter `package=linux` reduziert die Treffer von 85.337 auf 22.307, die Liste der anderen Kernel-Varianten ist kleiner (z. B. azure 20.597), aber die Records enthalten alle Varianten; vollständig belegt ist die Auslassungsfreiheit nicht, deshalb wird der Filter **nicht** verwendet.

### Datenmengen der Feeds

Feed-Downloads werden gestreamt und nie als Datei abgelegt. Die Details je Quelle zeigen pro Lauf „Übertragen / entpackt“, die in die Datenbank geschriebenen Zeilen, „Temporär auf Platte: 0 B“ und die Summe der letzten 24 Stunden. Siehe `docs/ubuntu-source.md`.
