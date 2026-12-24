<div align="center">

# patchwatch

**Updates, Sicherheitslücken und Checks aller Server und PCs auf einen Blick.**<br>
Für Debian, Ubuntu, Proxmox VE und Windows. Ein kleiner Agent pro Rechner, ein Server, eine Web-Oberfläche.

[![CI](https://github.com/EinNiki/patchwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/EinNiki/patchwatch/actions/workflows/ci.yml)
[![Security](https://github.com/EinNiki/patchwatch/actions/workflows/security.yml/badge.svg)](https://github.com/EinNiki/patchwatch/actions/workflows/security.yml)

<a href="docs/media/hosts-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/hosts-dark.png"><img src="docs/media/hosts-light.png" alt="patchwatch: Übersicht aller Hosts"></picture></a>

[Schnellstart](#schnellstart) · [Bilder](#bilder) · [Agent einrichten](#agent-einrichten) · [Software installieren](#software-und-updates-installieren) · [Windows](#windows) · [Container](#container) · [Monitoring](#monitoring) · [Benachrichtigungen](#benachrichtigungen) · [Benutzer](#benutzer-und-anmeldung) · [Betrieb](#betrieb)

</div>

## Das kann patchwatch

- **Sehen, was veraltet ist:** laufender und neuester Kernel, offene Updates (Sicherheit gekennzeichnet), nötige Neustarts.
- **Sicherheitslücken finden:** CVEs für Kernel, Pakete und Container, abgeglichen mit Debian, Ubuntu, OSV, NVD und CISA KEV. Was sich
  nicht bewerten lässt, steht als „Nicht bewertbar“ da und nie als „sicher“.
- **Software installieren:** Updates und Programme aus dem Browser einspielen, unter Linux mit `apt`, unter Windows mit `winget`. Nur auf
  Rechnern, auf denen du es ausdrücklich freigibst.
- **Container im Blick:** welche laufen, für welche es eine neuere Version gibt und welche Lücken sie haben.
- **Überwachen wie mit Nagios:** eigene Skripte und vorhandene Nagios-Plugins, Backups, Ping, TCP und HTTP, mit Graphen und Alarm.
- **Benachrichtigt werden:** ntfy, Matrix, Gotify, Discord, Telegram, Slack, E-Mail, Webhook und im Browser.
- **Zugang absichern:** Rollen und Einzelrechte, Zwei-Faktor-Code, Passkeys, OIDC und LDAP.
- **Sparsam:** Der Agent ist ein einzelnes Programm von rund 2 MB ohne offenen Port. Der Server braucht im Leerlauf unter 10 MB
  Arbeitsspeicher, die Oberfläche etwa 50 MB, dazu kommt PostgreSQL.

## Schnellstart

Du brauchst Docker mit Compose und einen Reverse-Proxy (zum Beispiel Caddy). Gebaut wird nichts: Die fertigen Images kommen von GitHub (`ghcr.io`).

1. **Dateien holen und ausfüllen:**

   ```sh
   curl -fsSLO https://raw.githubusercontent.com/EinNiki/patchwatch/main/docker-compose.yml
   curl -fsSL -o .env https://raw.githubusercontent.com/EinNiki/patchwatch/main/.env.example
   ```

   In der `.env` die Felder mit „EINTRAGEN“ ausfüllen, in der `docker-compose.yml` den Ordner der Datenbank anpassen.

2. **Starten:**

   ```sh
   docker compose up -d
   docker compose logs server      # zeigt beim ersten Start einmalig das Passwort für "admin"
   ```

3. **Reverse-Proxy einrichten:** `/api/*` geht an Port 8080, alles andere an Port 3000 ([Beispiel](#betrieb-mit-tls)).
4. **Ersten Rechner hinzufügen:** in der Oberfläche **Agents → Agent hinzufügen** und den angezeigten Befehl dort ausführen.

> **Netzwerk:** patchwatch gehört ins Heimnetz oder hinter ein VPN, nicht offen ins Internet.

## Bilder

Demo-Daten. Die Bilder folgen deinem Farbschema (hell oder dunkel).

<table>
<tr>
<td width="50%"><a href="docs/media/patch-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/patch-dark.png"><img src="docs/media/patch-light.png" alt="Updates und Software installieren"></picture></a><br><sub>Updates und Software installieren</sub></td>
<td width="50%"><a href="docs/media/patch-install-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/patch-install-dark.png"><img src="docs/media/patch-install-light.png" alt="Bestätigen mit Passkey, 2FA-Code oder Passwort"></picture></a><br><sub>Bestätigen mit Passkey, 2FA-Code oder Passwort</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/media/host-ubuntu-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/host-ubuntu-dark.png"><img src="docs/media/host-ubuntu-light.png" alt="Ubuntu-Host: Kernel, Updates, Lücken"></picture></a><br><sub>Ubuntu-Host: Kernel, Updates, Lücken</sub></td>
<td width="50%"><a href="docs/media/host-windows-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/host-windows-dark.png"><img src="docs/media/host-windows-light.png" alt="Windows-PC: Software und offene Updates"></picture></a><br><sub>Windows-PC: Software und offene Updates</sub></td>
</tr>
</table>

<details>
<summary><b>Mehr Bilder</b></summary>

<table>
<tr>
<td width="50%"><a href="docs/media/cves-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/cves-dark.png"><img src="docs/media/cves-light.png" alt="CVEs mit Filtern"></picture></a><br><sub>CVEs mit Filtern</sub></td>
<td width="50%"><a href="docs/media/cve-detail-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/cve-detail-dark.png"><img src="docs/media/cve-detail-light.png" alt="Eine CVE mit betroffenen Hosts"></picture></a><br><sub>Eine CVE mit betroffenen Hosts</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/media/host-proxmox-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/host-proxmox-dark.png"><img src="docs/media/host-proxmox-light.png" alt="Proxmox VE"></picture></a><br><sub>Proxmox VE</sub></td>
<td width="50%"><a href="docs/media/agents-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/agents-dark.png"><img src="docs/media/agents-light.png" alt="Agents verwalten"></picture></a><br><sub>Agents verwalten</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/media/agents-add-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/agents-add-dark.png"><img src="docs/media/agents-add-light.png" alt="Agent hinzufügen"></picture></a><br><sub>Agent hinzufügen</sub></td>
<td width="50%"><a href="docs/media/notifications-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/notifications-dark.png"><img src="docs/media/notifications-light.png" alt="Benachrichtigungen"></picture></a><br><sub>Benachrichtigungen</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/media/users-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/users-dark.png"><img src="docs/media/users-light.png" alt="Benutzer und Rechte"></picture></a><br><sub>Benutzer und Rechte</sub></td>
<td width="50%"><a href="docs/media/settings-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/settings-dark.png"><img src="docs/media/settings-light.png" alt="Einstellungen"></picture></a><br><sub>Einstellungen</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/media/login-light.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/login-dark.png"><img src="docs/media/login-light.png" alt="Anmeldung"></picture></a><br><sub>Anmeldung</sub></td>
</tr>
</table>

</details>

## Agent einrichten

1. In der Oberfläche **Agents → Agent hinzufügen**: Namen eingeben, Linux oder Windows wählen.
2. Den angezeigten **Token** kopieren. Er erscheint nur jetzt.
3. Den angezeigten **Befehl** auf dem Rechner ausführen und den Token einfügen (die Eingabe bleibt unsichtbar).

Nach etwa einer Minute steht der Rechner in der Liste. Unter Linux sieht das so aus:

```sh
sudo apt update && sudo apt install -y curl minisign
curl -fsSL -o install.sh https://github.com/EinNiki/patchwatch/releases/latest/download/install.sh
sudo sh install.sh --server-url https://patchwatch.example.org
```

Das gilt für **Debian, Ubuntu und Proxmox VE** (dort auf dem Host selbst, nicht in den Gästen). [Windows](#windows) hat einen eigenen Abschnitt.

| Aufgabe | Befehl |
|---|---|
| Zustand ansehen | `patchwatch-agent status` |
| Agent aktualisieren | `sudo patchwatch-agent-update` |
| Neuen Token eintragen | `sudo patchwatch-agent set-token` |
| Automatisch aktualisieren (wöchentlich, von Haus aus aus) | `sudo sh install.sh --auto-update` |
| Viele Rechner ohne Rückfragen | `sudo sh install.sh --server-url … --token-file /root/pw.token` |

Der Agent läuft ohne Root-Rechte, öffnet keinen Port und meldet einmal täglich gegen 12 Uhr, dazu sofort, wenn du „Daten jetzt abrufen“
drückst. Einstellungen stehen in `/etc/patchwatch/agent.toml`. Jeder Download wird mit Prüfsumme und Signatur geprüft, sonst wird nichts installiert.

**Auch der Rechner, auf dem patchwatch selbst läuft,** bekommt einen normalen Agent. Läuft ein Agent in einem Container, meldet er dessen
Pakete und nicht die des Hosts, siehe [Technik](docs/technik.md#docker-container-und-image-versionen).

## Software und Updates installieren

Dafür gibt es ein zweites, eigenes Programm. Ohne es kann patchwatch auf einem Rechner nur lesen.

| | Read-Agent | Write-Agent (nur, wenn du ihn willst) |
|---|---|---|
| Programm | `patchwatch-agent`, ohne besondere Rechte | `patchwatch-agent-write`, mit vollen Rechten (Linux: root, Windows: System) |
| Aufgabe | meldet Pakete, Updates, Container, Checks | installiert, was du in der Oberfläche anforderst |
| Führt etwas vom Server aus | nie | nur fünf feste Aktionen, nie Befehle, Pfade oder Skripte |

**Wechseln** geht jederzeit mit einem Befehl auf dem Rechner:

| | Linux | Windows (PowerShell „Als Administrator“) |
|---|---|---|
| Installieren freigeben | `sudo patchwatch-switch write` | `& "$env:ProgramFiles\patchwatch\switch.cmd" write` |
| Wieder nur lesen | `sudo patchwatch-switch read` | `& "$env:ProgramFiles\patchwatch\switch.cmd" read` |

> **Ab Version 0.3.0.** Kennt ein Rechner `patchwatch-switch` noch nicht, führe dort einmal den Installationsbefehl aus
> [Agent einrichten](#agent-einrichten) neu aus; Token und Einstellungen bleiben.

Danach findest du beim Host unter **Patchmanagement**: nach Updates suchen, Sicherheitsupdates oder alle Updates installieren, Software
installieren oder entfernen. Jeder Auftrag, der etwas ändert, wird mit Passkey, 2FA-Code oder Passwort bestätigt und steht im Protokoll. Nötig ist
das Recht „Patchen“ (von Haus aus nur Administratoren).

- **Der Rechner entscheidet:** `write.toml` (`/etc/patchwatch` oder `C:\Program Files\patchwatch`) nennt die erlaubten Aktionen und auf Wunsch
  die erlaubten Pakete. Der Server kann sie nicht ändern. Entfernen ist von Haus aus nicht erlaubt.
- **Risiko:** Wer deinen Server übernimmt, kann auf Rechnern mit Write-Agent Software aus deren Paketquellen installieren. Eine
  `packages`-Liste begrenzt das. Wo das nicht vertretbar ist, richte den Write-Agent nicht ein.
- **Neustarts:** Dienste und Docker-Container können bei Updates neu starten. Den Rechner selbst startet patchwatch nie neu.
- Hängen andere Pakete am entfernten, wird der Auftrag abgelehnt. Holt ein Rechner einen Auftrag einen Tag lang nicht ab, verfällt er.

## Windows

Für 64-Bit-Windows ab Windows 10 und Server 2016. Die Oberfläche zeigt den passenden Befehl; von Hand geht es so (PowerShell „Als Administrator“):

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1 -ServerUrl https://patchwatch.example.org
powershell -ExecutionPolicy Bypass -File install.ps1              # aktualisieren (dafür das neue install.ps1 laden)
powershell -ExecutionPolicy Bypass -File install.ps1 -NewToken    # nach „Token erneuern“
powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall
```

- **Gemeldet werden** Version und Build, installierte Software, offene Updates und ein nötiger Neustart. Der Read-Agent läuft ohne
  Administratorrechte als geplante Aufgabe.
- **Offene Updates** stammen aus der letzten Suche von Windows. Hat Windows noch nie gesucht, steht dort „unbekannt“, nicht „keine“.
- **Keine CVE-Bewertung:** Für Windows gibt es noch keine Quelle, der Host steht deshalb auf „Nicht bewertbar“.
- **Software installieren** (mit Write-Agent): über `winget` mit der genauen ID, zum Beispiel `7zip.7zip` (`winget search 7zip` zeigt sie), immer für
  alle Benutzer. Ist ein Programm schon da, wird es aktualisiert. `winget` gibt es ab Windows 10 (1809), Windows 11 und Server 2025; auf
  älteren Servern gehen nur Windows-Updates.
- **Windows-Updates:** Eine neue Windows-Version und Updates mit Rückfragen werden ausgelassen.
- **Fehlersuche:** `last-report.txt` und `last-checkin.txt` in `C:\Program Files\patchwatch\state`, beim Write-Agent `write-state\last-run.txt`.
- Container und eigene Checks gibt es unter Windows noch nicht.

## CVEs

Der Server lädt stündlich die Daten der Quellen und bewertet jeden Host neu. Von Haus aus sind Debian und Ubuntu an; OSV, NVD und
CISA KEV schaltest du unter **CVEs → CVE-Quellen** dazu.

| Was | Quelle |
|---|---|
| Kernel und Pakete unter Debian und Ubuntu | Debian Security Tracker, Ubuntu |
| Container und Programme (über ein SBOM) | OSV |
| Beschreibung, Schweregrad, bekannte Angriffe | NVD, CISA KEV |

- **Hostliste:** zeigt Lücken im Kernel sowie die Zahl der Pakete und Komponenten mit bekannten CVEs. „CVEs bekannt“ heißt: Alle Updates sind
  drin, für einige Lücken gibt es aber noch keinen Fix.
- **Neustart nötig:** Der Fix ist installiert, läuft aber erst nach einem Neustart.
- **Proxmox-Kernel** haben keine belastbare Quelle und stehen auf „manuell prüfen“.

Alle Regeln und Grenzen: [docs/technik.md](docs/technik.md#cve-abgleich). Eigene Stücklisten (CycloneDX, SPDX) importieren:
[docs/software-inventory.md](docs/software-inventory.md).

## Container

Der Agent liest Docker nur, wenn du es einschaltest. Der Installer fragt danach, später geht es in `/etc/patchwatch/agent.toml`:

```toml
docker_enabled = true
docker_endpoint = "http://127.0.0.1:2375"           # empfohlen: Socket-Proxy, nur lesend
# docker_endpoint = "unix:///var/run/docker.sock"   # direkter Socket; die Gruppe docker entspricht praktisch root
```

- **Neuere Version:** prüft der Server bei Docker Hub, ghcr.io und quay.io. patchwatch startet, stoppt oder ändert nie einen Container; es zeigt
  dir den Befehl zum Kopieren. Bei Tags wie `postgres:17-alpine` siehst du, dass es ein neueres Image gibt, aber nicht dessen genaue Version.
- **CVEs:** brauchen eine Stückliste (SBOM) des Images. **SBOM erzeugen** erledigt das auf Knopfdruck. Dafür läuft ein eigener Dienst:
  `PATCHWATCH_SBOM_WORKER_TOKEN` in der `.env` setzen (`openssl rand -hex 32`) und mit `docker compose --profile sbom up -d` starten.

Mehr dazu: [Technik](docs/technik.md#docker-container-und-image-versionen), [Sicherheit](docs/containers-security.md).

## Monitoring

Checks im Format der Nagios-Plugins: Exit-Code 0 bis 3, eine Zeile Text, Messwerte nach `|`.

- **Auf dem Rechner:** eine Datei je Check in `/etc/patchwatch/checks.d/`. Was ausgeführt wird, steht nur dort, nie auf dem Server.
- **Skripte ohne Agent** (Backups, NAS): melden sich mit einem eigenen Token. Bleibt die Meldung aus, gibt es Alarm.
- **Vom Server aus:** Ping, TCP-Port und HTTP(S). Ziele im eigenen Netz gibst du mit `PATCHWATCH_MONITOR_ALLOWED_TARGETS` frei.

```toml
# /etc/patchwatch/checks.d/disk-root.toml
name = "disk-root"
command = ["/usr/lib/nagios/plugins/check_disk", "-w", "20%", "-c", "10%", "-p", "/"]
interval_secs = 300
timeout_secs = 20
category = "system"
```

Dazu Wartungsfenster, Bestätigen, Wiederholung und Entwarnung. Anleitung mit Beispielen für restic, borg und rsync:
[docs/monitoring.md](docs/monitoring.md). Graphen in Grafana: [docs/grafana.md](docs/grafana.md).

## Benachrichtigungen

Kanäle richtest du unter **Benachrichtigungen** ein, jeder hat eine Testnachricht und eine eigene Auswahl:

- Host-Status ändert sich, Agent meldet sich nicht mehr
- neue Sicherheitsupdates, neue Software-Updates, neue Version für einen Container
- neue Lage zu einer beobachteten CVE, Fix verfügbar, CVE-Quelle fällt aus
- Checks: Alarm und Entwarnung
- Tageszusammenfassung

Jedes Update wird einmal gemeldet, gebündelt je Host. Bei neuen Kanälen ist alles an; bestehende Kanäle behalten ihre Auswahl.

- **`PATCHWATCH_SECRET_KEY`** verschlüsselt die Zugangsdaten der Kanäle. Sichere ihn getrennt von der Datenbank: Geht er verloren, musst du sie neu eingeben.
- **Ziele im eigenen Netz** (etwa Gotify) brauchen eine Freigabe: `PATCHWATCH_NOTIFY_ALLOWED_HOSTS=gotify.lan,10.0.0.5`.

## Benutzer und Anmeldung

Vorlagen für Rechte, im Dialog lässt sich jedes der 27 Rechte einzeln ändern:

| Vorlage | Rechte |
|---|---|
| Nur Lesen | alles ansehen, nichts ändern |
| Betreiber | dazu Hosts, Quellen, Kanäle und Einstellungen ändern, Prüfungen anstoßen |
| Administrator | alles, auch Benutzer verwalten, Software installieren und das Aktivitätsprotokoll |

- **Zwei-Faktor-Code und Passkeys** richtet jeder unter **Einstellungen** ein. Passkeys brauchen HTTPS.
- Neue Benutzer bekommen ein Einmalpasswort. Der letzte lokale Administrator lässt sich nicht aussperren.
- Passwörter, Token und Schlüssel zeigt patchwatch nach dem Speichern nie wieder an.

Einzelheiten: [docs/users-security.md](docs/users-security.md).

<details>
<summary><b>Anmeldung über OIDC (Authentik, Keycloak, Authelia)</b></summary>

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

Neue Konten warten auf Freigabe durch einen Administrator. Alle Regeln: [docs/technik.md](docs/technik.md#oidc-regeln).

</details>

### Zugang wiederherstellen

Ist der Zugang verloren (Passwort vergessen, alle Administratoren gesperrt oder gelöscht, OIDC-Anbieter ausgefallen), hilft
der Server-Unterbefehl auf dem Server selbst (der Zugriff auf den Server ist die Berechtigung):

```sh
docker compose exec server patchwatch-server reset-admin <benutzer>   # fragt das Passwort ohne Anzeige ab (zweimal)
```

Er macht `<benutzer>` (wird angelegt, falls es fehlt) zum aktiven **lokalen Administrator**, hebt Sperre, Löschvermerk und
OIDC-Bindung auf, schaltet Zwei-Faktor aus und die Anmeldung per Passwort wieder ein, entfernt die Passkeys, beendet alle Sitzungen des Kontos und schreibt einen Eintrag ins Aktivitätsprotokoll. Das Passwort steht
nie in Argumenten, Umgebung oder Dateien (ohne Terminal liest der Befehl die erste Zeile von stdin). Mindestens 12 Zeichen.

## Betrieb

### Aktualisieren

Vorher die Datenbank sichern, dann die neuen Images holen:

```sh
docker compose exec -T postgres pg_dump -U patchwatch -Fc patchwatch > patchwatch-$(date +%F).dump
docker compose pull && docker compose up -d
```

Die Datenbank wird beim Start angepasst. Ein Weg zurück auf eine ältere Version führt deshalb nur über die Sicherung.

| Tag | Inhalt |
|---|---|
| `latest` | aktueller Stand von `main` |
| `dev` | Entwicklungsstand |
| `0.3.0` | feste Version aus einem Release |

Alle patchwatch-Dienste müssen denselben Tag haben. Agents aktualisierst du getrennt mit `sudo patchwatch-agent-update`.

### Betrieb mit TLS

`docker compose up -d` startet Postgres, Server und Web-Oberfläche. Ein Reverse-Proxy gehört nicht dazu: Er leitet
`/api/*` an den Server (Port 8080) und alles andere an die Web-Oberfläche (Port 3000) und setzt `X-Forwarded-For`.
In der `.env` müssen `PATCHWATCH_PUBLIC_URL` (die Adresse im Browser), `PATCHWATCH_TRUST_PROXY=true` und bei HTTPS
`PATCHWATCH_COOKIE_SECURE=true` stehen. Nur bei Betrieb per `http://IP` ohne HTTPS gilt `PATCHWATCH_COOKIE_SECURE=false`;
Passkeys und OIDC brauchen HTTPS und eine Domain.

<details>
<summary><b>Beispiel: Caddy</b></summary>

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

### Sicherheit

- Server nur im Heimnetz oder über VPN erreichbar machen, mit HTTPS davor.
- `PATCHWATCH_TRUST_PROXY=true` nur setzen, wenn ein eigener Proxy davorsteht und `X-Forwarded-For` anhängt.
- Rechte wie `users.manage` und `hosts.patch` sparsam vergeben und mindestens einen lokalen Administrator behalten.
- Eine Lücke gefunden? Bitte wie in [SECURITY.md](SECURITY.md) beschrieben melden.

## Mehr

| Thema | Dokument |
|---|---|
| Technik, Regeln, Entwicklung, Release-Signatur | [docs/technik.md](docs/technik.md) |
| Checks und Backups | [docs/monitoring.md](docs/monitoring.md) |
| Grafana | [docs/grafana.md](docs/grafana.md) |
| Software-Inventar und SBOM | [docs/software-inventory.md](docs/software-inventory.md) |
| Container: Sicherheitsmodell | [docs/containers-security.md](docs/containers-security.md) |
| Benutzer: Sicherheitsmodell | [docs/users-security.md](docs/users-security.md) |

Aufbau: `agent/` und `agent-write/` (Rust), `server/` (Rust, PostgreSQL), `web/` (Next.js), gemeinsame Bausteine in `crates/`.
