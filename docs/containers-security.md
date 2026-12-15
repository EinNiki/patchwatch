# Docker-Container und Image-Versionen: Sicherheitsliste

Gilt für die optionale Docker-Erfassung des Agents (Migration 0028), die Registry-Prüfung im Server und die Anzeige. Maßgeblich ist
immer der **Server** und der **Agent-Code**; die Oberfläche zeigt nur an.

## Datenfluss

```
Docker (Socket oder Socket-Proxy) --GET--> Agent --HTTPS POST /api/v1/report (Block "docker")--> Server --GET/HEAD--> Registry
                                                                              Server --> Datenbank --> Oberfläche (nur Anzeige)
```

- **Agent → Docker:** nur `GET /containers/json` und `GET /images/<id>/json` (Pfad-Positivliste im Client, getestet mit
  abgelehnten Pfaden wie `/containers/x/exec`, `/containers/x/json`, `/images/create`). Kein Schreibzugriff, keine Methode außer
  `GET`. Antwort höchstens 8 MiB, Zeitlimit 5 s; die Antwort wird in **eigene, schmale Strukturen** gelesen (kein Durchreichen).
- **Agent → Server:** Name, Container-ID (12 Zeichen), Zustand, Erstellzeit, Statustext (bereinigt, ≤ 64 Zeichen), Image wie
  angegeben, Image-ID, `RepoDigests` (≤ 8), Plattform, `com.docker.compose.project` und `.service`; höchstens 500 Container.
  **Nie:** Umgebungsvariablen, Mounts, Befehle, übrige Labels, Netzwerk, Logs. Test mit einer Fixture, die solche Felder mit
  Erkennungswörtern enthält: kein Wort davon im serialisierten Bericht.
- **Server → Registry:** anonym, nur https, nur `docker.io` (`registry-1.docker.io`, Token von `auth.docker.io`), `ghcr.io`,
  `quay.io`. Keine Anmeldedaten, keine privaten Registries (auch nicht beim SBOM-Erzeugen).
- **SBOM-Worker → Registry (nur auf Knopfdruck):** Der Worker liest mit syft die Schichten eines Images, **nicht** der Server und
  nicht der Agent. syft hat einen eigenen HTTP-Client und umgeht deshalb die Adressprüfung von `notify::ssrf`; **die einzige
  Sperre ist die Eingabe**: Ziel nur `docker.io`, `ghcr.io`, `quay.io` mit `@sha256:`-Digest und `linux/…`-Plattform. Der Server
  baut das Ziel aus der Meldung des Agents und prüft es; der Worker prüft es **noch einmal** und vertraut dem Server nicht blind.
  syft läuft mit festen Argumenten, ohne Shell, mit leerer Umgebung, 10 Minuten Frist, Ausgabe
  ≤ 8 MiB. Das ist eine bewusste Änderung der früheren Aussage „patchwatch zieht nie ein Image“: Es gilt jetzt „nie von selbst“.
- **Server ↔ Worker:** Bearer-Token (`PATCHWATCH_SBOM_WORKER_TOKEN`, ≥ 32 Zeichen, konstante Zeit verglichen). Ohne Token gibt es
  die Routen nicht (404). Der Worker hat keine Datenbank- und Schlüsselwerte; das Ergebnis geht über die Server-API durch dieselbe
  SBOM-Prüfung wie ein Import.
- **Server → Oberfläche:** Anzeige und ein Text zum Kopieren. Es gibt **keine** Route, die ein Image direkt zieht (nur den Auftrag an den Worker), einen Container
  startet, stoppt oder ändert, und keine, die einen Befehl ausführt.

## Annahmen

- **Opt-in:** `docker_enabled = false` ist der Standard. Ist es aus, greift der Agent **nicht** auf den Socket zu (Test mit
  Zugriffszähler).
- **Docker-Zugriff ist Vertrauen:** Wer den Docker-Socket lesen darf, ist meist in der Gruppe `docker`, und die ist faktisch Root.
  Darum empfiehlt die Doku einen **Socket-Proxy** (nur `CONTAINERS` und `IMAGES`, nur Lesen, nur Loopback). Der Agent akzeptiert für
  TCP nur Loopback-Adressen. `install.sh` führt `usermod -aG docker patchwatch` nie von selbst aus, sondern nur nach ausdrücklichem
  „ja“ auf einem Terminal.
- **Die Meldung des Agents ist Eingabe:** Der Server prüft Namen, Referenzen, Digests (`sha256:` + 64 Hexzeichen),
  Compose-Namen (`^[A-Za-z0-9._-]{1,64}$`) und Längen und verwirft fremde Felder beim Einlesen (kein `flatten`).
- **Befehl zum Kopieren:** nur mit gültigem Dienstnamen; sonst wird kein Befehl angezeigt (Test mit
  `evil; rm -rf /`).
- **Registry-Antworten sind Eingabe:** Manifeste ≤ 1 MiB, Tag-Listen ≤ 4 MiB, Token ≤ 16 KiB; Weiterleitungen werden nicht
  befolgt; Auflösung und Adressprüfung wie bei den CVE-Quellen (keine Loopback-, Link-Local- oder private Ziele, gepinnte
  Verbindung, kein Proxy); `Link`-Kopfzeilen der Tag-Liste nur innerhalb desselben Repositorys.

## Grenzen

- **Abruflimit Docker Hub:** anonym 100 Pulls je 6 Stunden und IPv4-Adresse bzw. IPv6-/64; `HEAD` zählt nicht, `GET` zählt
  (docs.docker.com/docker-hub/usage/pulls). Zu `tags/list` und zum Token-Abruf steht dort nichts, sie werden als zählend
  behandelt. Budget von patchwatch: höchstens 60 zählende Abrufe je 6 Stunden, aus `container_image_checks.get_count`
  berechnet (neustartfest); darüber „später geprüft“. Befindet sich dieselbe IP-Adresse hinter einer gemeinsamen NAT mit anderen
  Docker-Hub-Nutzern, kann das Limit früher erreicht sein; dann erscheint ein Fehler mit Klartext, nie ein falsches „aktuell“.
- **Gleitende Tags:** Der Vergleich beruht auf Digests. Ein Index kann sich für eine andere Plattform ändern, ohne dass das
  Image des Hosts betroffen ist; patchwatch prüft deshalb das Manifest der Host-Plattform. Ist sie nicht bestimmbar, steht
  „für die Plattform des Hosts nicht bestätigt“.
- **Feste Versionen:** Es wird nur verglichen, was sicher vergleichbar ist (mindestens drei Zahlenglieder, gleiches Präfix und
  gleiche Variante, keine Vorabversionen). Ist die Tag-Liste nach 5 Seiten nicht zu Ende, gilt sie als unvollständig.
- **Startzeit:** wird nicht erfasst (siehe README). Mehr als 500 Container werden nicht gemeldet.
- **Aussagekraft:** Ein neueres Image ist ein Hinweis, keine Sicherheitsbewertung; es ändert weder den Host-Status noch eine
  CVE-Bewertung.
- **Nicht von hier aus prüfbar gewesen:** echte Registries, echte Docker-Hosts, das Verhalten des Docker-Sockets unter der
  gehärteten systemd-Unit (`ProtectSystem=strict`), das tatsächliche Zählverhalten von `tags/list` und Token bei Docker Hub.

## Rechte

`containers.read` (Container und Bewertung sehen, auch die Zeile in der Hostliste) und `containers.check` (Prüfung anstoßen,
setzt `containers.read` voraus). Jede Route nennt ihr Recht (Rechte-Matrix im Test `server/tests/users.rs`); der Anstoß braucht
zusätzlich das CSRF-Token, ist je Konto begrenzt (6 je Minute) und je Image auf 5 Minuten Abstand.

`POST /containers/sbom` (Auftrag anlegen) braucht zusätzlich `hosts.write`, weil das SBOM als Inventar des Hosts gespeichert wird;
`GET /containers/sbom/{id}` (Stand) braucht `containers.read`. Anzahl der CVEs im Ergebnis zeigt nur, wer `cves.read` hat.
Aufträge sind nie automatisch: weder Zeitplan noch Ereignis löst einen aus.

## Private Registries (SBOM-Erzeugung)

Für Images aus privaten Registries trägt ein Administrator (Recht `registries.manage`, nur Administratoren) unter
*Einstellungen → Private Registries* Adresse, Benutzername und Passwort oder Token ein.

- **Speicherung:** Das Passwort liegt verschlüsselt in der Datenbank (XChaCha20-Poly1305 mit `PATCHWATCH_SECRET_KEY`, der
  Registry-Host geht als Associated Data ein). Ohne Schlüssel lässt sich nichts speichern. Keine Antwort der Oberfläche
  enthält das Passwort; es lässt sich nur löschen und neu anlegen.
- **Weitergabe:** Nur der SBOM-Worker bekommt es, nur zusammen mit einem Auftrag und nur für den Host, bei dem das Image liegt.
  Der Worker schreibt es in eine Docker-Konfiguration (Ordner 0700 unter `/tmp`, Datei 0600), startet syft damit und löscht
  sie danach. Es steht nie in Argumenten, Umgebung, Protokollen oder Fehlertexten.
- **Reichweite:** Der Worker darf nur die Hosts erreichen, die ein Administrator eingetragen hat (zusätzlich zu Docker Hub,
  ghcr.io und quay.io). Das gilt auch für Adressen im internen Netz; deshalb: nur Registries eintragen, denen du vertraust.
  Der Worker prüft jedes Ziel selbst noch einmal und akzeptiert einen zusätzlichen Host nur, wenn der Server für genau
  diesen Host Zugangsdaten mitgeschickt hat.
- **Nicht unterstützt:** Registries ohne gültiges TLS-Zertifikat und unverschlüsseltes HTTP.
- **Protokoll:** Anlegen und Löschen stehen im Aktivitätsprotokoll (`registries.created`, `registries.deleted`).
