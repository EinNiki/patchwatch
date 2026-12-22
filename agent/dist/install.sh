#!/bin/sh
# patchwatch-agent installieren: lädt das Binary aus dem GitHub Release und
# prüft SHA256-Summe und minisign-Signatur vor der Installation. Als root ausführen.
#
#   sh install.sh --server-url https://patchwatch.example.org [--version v0.1.0] [--token-file PFAD]
#
# Aktualisieren: einfach erneut ausführen (Server-URL und Token werden aus /etc/patchwatch übernommen) oder
# `sudo patchwatch-agent-update`. Der Befehl lädt nur das Binary (nie ein Skript), prüft Summe und Signatur und
# ersetzt die alte Datei erst danach (mit Sicherung und Rückfall). Automatische Updates sind AUS; wer sie will,
# schaltet sie mit --auto-update ein (Eintrag auto_update=yes in /etc/patchwatch/update.conf). Sie bleiben
# innerhalb der installierten Hauptversion.
#
# Zwei Arten, mit --mode wählbar (ohne Angabe fragt eine Neuinstallation am Terminal, sonst bleibt der bisherige Modus):
#   read-only  (Standard) Der Agent liest nur und läuft ohne besondere Rechte.
#   write      Zusätzlich läuft patchwatch-agent-write als root. Er installiert Updates und Software, aber nur, was
#              /etc/patchwatch/write.toml erlaubt.
# Später wechseln: sudo patchwatch-agent-update --mode write   oder   --mode read-only
#
# Voraussetzung: das Paket `minisign` (apt install minisign) und ein in dieses Skript eingetragener
# öffentlicher Schlüssel (PW_PUBKEY, siehe README "Release-Signatur einrichten").
# Der Token steht nie im Befehl (sichtbar in `ps` und in der Shell-History): Er wird ohne Echo
# abgefragt (Standard), aus einer Datei gelesen (--token-file) oder per Umgebungsvariable
# PATCHWATCH_TOKEN übergeben (nur für Automatisierung). Gespeichert wird er als
# /etc/patchwatch/token (root:root, 0600).
set -eu

REPO="EinNiki/patchwatch"
BASE="${PATCHWATCH_RELEASE_BASE:-https://github.com/$REPO/releases}"
VERSION="latest"
SERVER_URL=""
TOKEN_FILE=""
AUTO_UPDATE=""
DOCKER=""
DOCKER_ENDPOINT=""
MODE=""

die() { echo "install.sh: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --server-url) SERVER_URL="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --token-file) TOKEN_FILE="${2:-}"; shift 2 ;;
    --auto-update) AUTO_UPDATE=yes; shift ;;
    --no-auto-update) AUTO_UPDATE=no; shift ;;
    --docker=proxy|--docker=socket|--docker=no) DOCKER="${1#--docker=}"; shift ;;
    --docker-endpoint) DOCKER_ENDPOINT="${2:-}"; shift 2 ;;
    --mode) MODE="${2:-}"; shift 2 ;;
    *) die "unbekannte Option: $1" ;;
  esac
done
case "$MODE" in ""|read-only|write) ;; *) die "--mode muss read-only oder write sein" ;; esac

[ "$(id -u)" -eq 0 ] || die "bitte als root ausführen"
# Bereits installiert: Server-URL aus der bestehenden Konfiguration übernehmen.
if [ -z "$SERVER_URL" ] && [ -r /etc/patchwatch/agent.toml ]; then
  SERVER_URL="$(sed -n 's/^server_url *= *"\(.*\)".*/\1/p' /etc/patchwatch/agent.toml | head -n 1)"
fi
[ -n "$SERVER_URL" ] || die "--server-url fehlt"
case "$SERVER_URL" in https://*) ;; *) die "server-url muss mit https:// beginnen" ;; esac
command -v systemctl >/dev/null || die "systemd wird benötigt"
command -v sha256sum >/dev/null || die "sha256sum fehlt"

case "$(uname -m)" in
  x86_64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) die "nicht unterstützte Architektur: $(uname -m)" ;;
esac

TOKEN="${PATCHWATCH_TOKEN:-}"
if [ -n "$TOKEN_FILE" ]; then
  [ -r "$TOKEN_FILE" ] || die "Token-Datei nicht lesbar: $TOKEN_FILE"
  # Nur die erste Zeile; Leerraum am Rand entfernen.
  TOKEN="$(head -n 1 "$TOKEN_FILE" | tr -d '[:space:]')"
fi
# Bereits installiert und kein neuer Token angegeben: die vorhandene Token-Datei bleibt unangetastet
# (Token ändern: `sudo patchwatch-agent set-token`).
KEEP_TOKEN=no
if [ -z "$TOKEN" ] && [ -e /etc/patchwatch/token ]; then KEEP_TOKEN=yes; fi
if [ -z "$TOKEN" ] && [ "$KEEP_TOKEN" = no ]; then
  # Eingabe vom Terminal (auch wenn das Skript per Pipe läuft), ohne Echo.
  if [ -r /dev/tty ]; then TTY=/dev/tty; else TTY=/dev/stdin; fi
  printf 'Agent-Token (Eingabe bleibt unsichtbar): ' >&2
  stty -echo <"$TTY" 2>/dev/null || true
  read -r TOKEN <"$TTY" || true
  stty echo <"$TTY" 2>/dev/null || true
  echo >&2
fi
[ -n "$TOKEN" ] || [ "$KEEP_TOKEN" = yes ] || die "kein Token angegeben"

# --- docker-begin ---
# Docker-Container erfassen ist freiwillig (Standard: nein). Gefragt wird nur bei einer Neuinstallation mit Terminal;
# ohne Terminal gilt nur --docker=proxy|socket|no. Der Agent liest ausschließlich GET /containers/json und /images/<id>/json.
# Erlaubt sind nur Loopback-Adressen mit Port (Socket-Proxy auf demselben Host).
pw_docker_endpoint_ok() {
  case "$1" in
    http://127.0.0.1:[0-9]*|http://localhost:[0-9]*|"http://[::1]:"[0-9]*) ;;
    *) return 1 ;;
  esac
  port="${1##*:}"
  case "$port" in *[!0-9]*|"") return 1 ;; esac
  [ "$port" -ge 1 ] && [ "$port" -le 65535 ]
}
pw_yes() { case "$1" in j|J|ja|Ja|JA|y|Y|yes) return 0 ;; *) return 1 ;; esac; }
if [ -z "$DOCKER" ] && [ ! -e /etc/patchwatch/agent.toml ] && ( : </dev/tty ) 2>/dev/null; then
  printf 'Docker-Container und Image-Versionen dieses Hosts erfassen? [j/N] ' >&2
  read -r ANSWER </dev/tty || ANSWER=""
  if pw_yes "$ANSWER"; then
    echo "  1) Socket-Proxy auf diesem Host (empfohlen: der Agent bekommt nur Lesezugriff auf Container und Images)" >&2
    echo "  2) Direkter Docker-Socket (Achtung: Mitglieder der Gruppe docker haben faktisch Root-Rechte)" >&2
    printf 'Auswahl [1/2]: ' >&2
    read -r CHOICE </dev/tty || CHOICE=""
    case "$CHOICE" in 2) DOCKER=socket ;; *) DOCKER=proxy ;; esac
  else
    DOCKER=no
  fi
fi
DOCKER_CFG=""
case "$DOCKER" in
  proxy)
    DOCKER_ENDPOINT="${DOCKER_ENDPOINT:-http://127.0.0.1:2375}"
    pw_docker_endpoint_ok "$DOCKER_ENDPOINT" || die "--docker-endpoint muss http://127.0.0.1:PORT sein (nur Loopback)"
    DOCKER_CFG="docker_enabled = true
docker_endpoint = \"$DOCKER_ENDPOINT\"" ;;
  socket)
    DOCKER_CFG="docker_enabled = true
docker_endpoint = \"unix:///var/run/docker.sock\"" ;;
esac
# --- docker-end ---

if [ -z "$MODE" ]; then
  if [ -e /etc/patchwatch/agent.toml ]; then
    if grep -qx 'mode=write' /etc/patchwatch/update.conf 2>/dev/null; then MODE="write"; fi
  elif ( : </dev/tty ) 2>/dev/null; then
    echo "Welcher Agent?" >&2
    echo "  1) Read-only: liest nur, ohne besondere Rechte (Standard)" >&2
    echo "  2) Write: darf auch Updates und Software installieren (läuft als root, Grenzen in /etc/patchwatch/write.toml)" >&2
    printf 'Auswahl [1/2]: ' >&2
    read -r CHOICE </dev/tty || CHOICE=""
    if [ "$CHOICE" = 2 ]; then MODE="write"; fi
  fi
fi
MODE="${MODE:-read-only}"
if [ "$MODE" = write ]; then command -v apt-get >/dev/null || die "der Write-Agent braucht apt"; fi

if [ "$VERSION" = "latest" ]; then
  URL_BASE="$BASE/latest/download"
else
  URL_BASE="$BASE/download/$VERSION"
fi
NAME="patchwatch-agent-$ARCH-linux"
WRITE_NAME="patchwatch-agent-write-$ARCH-linux"

# Prüfbibliothek. Wird hier einmal definiert, für diesen Lauf eingebunden und für `patchwatch-agent-update`
# nach /usr/local/lib/patchwatch/verify.sh installiert (eine Quelle, kein doppelter Code).
write_lib() {
cat > "$1" <<'PWLIB'
# patchwatch: Prüffunktionen (von install.sh und patchwatch-agent-update eingebunden).
# Öffentlicher minisign-Schlüssel der Releases. Solange hier der Platzhalter steht, wird NICHTS installiert.
PW_PUBKEY="RWT//BFiwhinkd6WQwC05CKkAEM8MjbHmvI7o2swbcKnEdNraMmchM3h"

# SHA256 einer Datei, selbst berechnet.
pw_hash() { sha256sum "$1" | cut -d' ' -f1; }

# Erwarteter Hash aus einer .sha256-Datei für genau diesen Dateinamen ($2). Zeilen: "<hash>  <name>" oder
# "<hash> *<name>". Fremde Namen zählen nicht. Genau ein eindeutiger Hash muss übrig bleiben.
pw_expected_hash() {
  _h="$(awk -v n="$2" 'NF == 2 { f = $2; sub(/^\*/, "", f); if (f == n) print tolower($1) }' "$1" | sort -u)"
  [ -n "$_h" ] || return 1
  [ "$(printf '%s\n' "$_h" | wc -l)" -eq 1 ] || return 1
  printf '%s\n' "$_h" | grep -Eq '^[0-9a-f]{64}$' || return 1
  printf '%s\n' "$_h"
}

# $1 = heruntergeladene Datei, $2 = .sha256-Datei. Der Name in der Summendatei muss dem Dateinamen entsprechen.
pw_verify_checksum() {
  _name="$(basename "$1")"
  _exp="$(pw_expected_hash "$2" "$_name")" || { echo "Keine eindeutige Prüfsumme für $_name in $(basename "$2")" >&2; return 1; }
  _got="$(pw_hash "$1")"
  [ "$_got" = "$_exp" ] || { echo "SHA256 von $_name stimmt nicht mit der Summendatei überein" >&2; return 1; }
}

# $1 = Datei, $2 = .minisig. Ohne eingetragenen Schlüssel oder ohne minisign schlägt die Prüfung fehl (nie überspringen).
pw_verify_signature() {
  case "$PW_PUBKEY" in
    __MINISIGN_PUBLIC_KEY_NOT_CONFIGURED__) echo "Signaturprüfung nicht eingerichtet: PW_PUBKEY fehlt (README: Release-Signatur einrichten)" >&2; return 1 ;;
  esac
  command -v minisign >/dev/null 2>&1 || { echo "minisign fehlt (apt install minisign)" >&2; return 1; }
  [ -s "$2" ] || { echo "Signaturdatei fehlt: $(basename "$2")" >&2; return 1; }
  minisign -V -q -P "$PW_PUBKEY" -m "$1" -x "$2" >/dev/null 2>&1 || { echo "Signatur von $(basename "$1") ungültig" >&2; return 1; }
}

# Summe UND Signatur. Beides muss stimmen.
pw_verify_all() { pw_verify_checksum "$1" "$2" && pw_verify_signature "$1" "$3"; }

# Lädt $2 samt Summe und Signatur von $1 nach $3 und prüft beides. Was nicht besteht, bleibt nicht liegen.
pw_download() {
  for _f in "$2.sha256" "$2.minisig" "$2"; do
    if command -v curl >/dev/null 2>&1; then curl -fsSL --proto '=https' --tlsv1.2 -o "$3/$_f" "$1/$_f"
    elif command -v wget >/dev/null 2>&1; then wget -q -O "$3/$_f" "$1/$_f"
    else echo "curl oder wget wird benötigt" >&2; return 1; fi || { echo "Download fehlgeschlagen: $_f" >&2; return 1; }
  done
  pw_verify_all "$3/$2" "$3/$2.sha256" "$3/$2.minisig" || { rm -f "$3/$2"; return 1; }
}

# Ersetzt die Datei $2 durch $1: Sicherung als $2.prev, Probelauf der neuen Datei vor dem Tausch, Rückfall auf die
# Sicherung, wenn die neue Datei danach nicht startet.
pw_apply_update() {
  _new="$1"; _target="$2"; _stage="$2.new"; _prev="$2.prev"
  [ ! -e "$_target" ] || cp -p "$_target" "$_prev" || return 1
  install -m 0755 "$_new" "$_stage" || return 1
  "$_stage" --version >/dev/null 2>&1 || { rm -f "$_stage"; echo "Neue Version startet nicht, alte bleibt" >&2; return 1; }
  mv -f "$_stage" "$_target" || { rm -f "$_stage"; return 1; }
  if ! "$_target" --version >/dev/null 2>&1; then
    [ ! -e "$_prev" ] || mv -f "$_prev" "$_target"
    echo "Neue Version startet nicht, Rückfall auf die vorherige" >&2
    return 1
  fi
}

# Neueste Version innerhalb der Hauptversion $2 aus der Weiterleitung von $1/latest (Tag-URL). Gibt "vX.Y.Z" aus.
pw_latest_in_major() {
  _url="$(curl -fsSL --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "$1/latest")" || return 1
  _tag="${_url##*/}"
  printf '%s\n' "$_tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || { echo "Unerwartete Versionsangabe" >&2; return 1; }
  [ "$(printf '%s' "${_tag#v}" | cut -d. -f1)" = "$2" ] \
    || { echo "Neueste Version $_tag gehört zu einer anderen Hauptversion als $2; bitte bewusst von Hand aktualisieren" >&2; return 1; }
  printf '%s\n' "$_tag"
}

# Test-Lauf des Dienstes. Rückgabe: 0 = Report gesendet, 4 = Server lehnt den Token ab (Exit-Code 4 des Agents),
# 1 = anderer Fehler. Aufrufer entscheiden über die Meldung; so wird ein abgelehnter Token nie als
# "erster Lauf fehlgeschlagen" gemeldet.
pw_test_run() {
  if systemctl start patchwatch-agent.service; then return 0; fi
  _st="$(systemctl show -p ExecMainStatus --value patchwatch-agent.service 2>/dev/null || true)"
  if [ "$_st" = 4 ]; then return 4; fi
  return 1
}

# Alle Pfade der folgenden Funktionen; nur die Tests setzen hier etwas ein.
PW_ROOT=""

# $1 = Schlüssel, $2 = Wert in update.conf.
pw_set_conf() {
  _conf="$PW_ROOT/etc/patchwatch/update.conf"
  sed -i "/^$1=/d" "$_conf" && printf '%s=%s\n' "$1" "$2" >> "$_conf"
}

# Modus dieses Hosts: "write" nur, wenn er ausdrücklich eingeschaltet wurde.
pw_mode() {
  if grep -qx 'mode=write' "$PW_ROOT/etc/patchwatch/update.conf" 2>/dev/null; then echo write; else echo read-only; fi
}

# Schaltet den Write-Agent ein oder aktualisiert ihn. $1 = geprüftes Binary. Token, Konfiguration und eine vorhandene
# Freigabe (write.toml) bleiben unberührt; der Read-only-Agent läuft unverändert weiter.
pw_enable_write() {
  _units="$PW_ROOT/etc/systemd/system"; _policy="$PW_ROOT/etc/patchwatch/write.toml"
  pw_apply_update "$1" "$PW_ROOT/usr/local/bin/patchwatch-agent-write" || return 1
  cat > "$_units/patchwatch-agent-write.service" <<'EOF'
[Unit]
Description=patchwatch write agent (führt freigegebene Paketaufträge aus)
Documentation=https://github.com/EinNiki/patchwatch
After=network-online.target
Wants=network-online.target
# Ohne Freigabe auf diesem Host passiert nichts.
ConditionPathExists=/etc/patchwatch/write.toml

[Service]
Type=oneshot
# Läuft als root und ohne Einschränkung des Dateisystems: apt und die Skripte der Pakete brauchen beides.
LoadCredential=token:/etc/patchwatch/token
StateDirectory=patchwatch-agent-write
StateDirectoryMode=0700
ExecStart=/usr/local/bin/patchwatch-agent-write --config /etc/patchwatch/agent.toml
# Wird der Dienst beendet, darf ein laufendes apt seine Arbeit abschließen (halb installierte Pakete vermeiden).
KillMode=process
TimeoutStartSec=2h
Nice=10
EOF
  cat > "$_units/patchwatch-agent-write.timer" <<'EOF'
[Unit]
Description=patchwatch write agent (fragt minütlich nach einem Auftrag)

[Timer]
OnCalendar=minutely
RandomizedDelaySec=15
AccuracySec=1s

[Install]
WantedBy=timers.target
EOF
  if [ ! -e "$_policy" ]; then
    cat > "$_policy" <<'EOF'
# Was patchwatch auf diesem Host tun darf. Diese Datei entscheidet, nicht der Server.
# Mögliche Aktionen:
#   refresh           Paketlisten neu laden
#   upgrade_security  nur Sicherheitsupdates einspielen
#   upgrade_all       alle Updates einspielen
#   install           Pakete aus den eingerichteten apt-Quellen installieren
#   remove            Pakete entfernen (von Haus aus nicht erlaubt)
allow = ["refresh", "upgrade_security", "upgrade_all", "install"]

# Nur diese Pakete dürfen installiert oder entfernt werden. Ohne die Zeile sind es alle Pakete der apt-Quellen.
# packages = ["htop", "jq"]
EOF
    chmod 0644 "$_policy"
  fi
  pw_set_conf mode write && systemctl daemon-reload && systemctl enable --now patchwatch-agent-write.timer
}

# Zurück auf read-only: beim Server abmelden, dann Dienst und Programm entfernen. write.toml bleibt für später liegen;
# ohne das Programm hat sie keine Wirkung.
pw_disable_write() {
  _bin="$PW_ROOT/usr/local/bin/patchwatch-agent-write"; _units="$PW_ROOT/etc/systemd/system"
  if [ -e "$_bin" ] || [ -e "$_units/patchwatch-agent-write.timer" ]; then
    systemctl stop patchwatch-agent-write.timer || true
    # Der Dienst fragt minütlich kurz nach. Dauert es länger, läuft ein Auftrag: dann nichts ändern.
    _n=0
    while [ "$(systemctl show -p ActiveState --value patchwatch-agent-write.service)" = activating ]; do
      _n=$((_n + 1))
      if [ "$_n" -gt 30 ]; then
        echo "Auf diesem Host läuft gerade ein Auftrag. Bitte danach erneut umschalten." >&2
        systemctl start patchwatch-agent-write.timer
        return 1
      fi
      sleep 1
    done
    # Von Hand gestartet gibt es kein systemd-Credential; das Programm sucht dort die Datei "token".
    CREDENTIALS_DIRECTORY="$PW_ROOT/etc/patchwatch" "$_bin" sign-off || echo "Hinweis: Abmelden beim Server fehlgeschlagen. Die Weboberfläche zeigt den Host weiter als Write an." >&2
    systemctl disable patchwatch-agent-write.timer || true
    rm -f "$_bin" "$_bin.prev" "$_units/patchwatch-agent-write.service" "$_units/patchwatch-agent-write.timer"
    systemctl daemon-reload
  fi
  pw_set_conf mode read-only
}
PWLIB
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
write_lib "$TMP/verify.sh"
. "$TMP/verify.sh"
echo "Lade $NAME ($VERSION) ..."
# Erst prüfen, dann installieren: Summe (selbst berechnet, Eintrag für genau diesen Dateinamen) und Signatur.
pw_download "$URL_BASE" "$NAME" "$TMP" || die "Download oder Prüfung fehlgeschlagen, nichts geändert"
if [ "$MODE" = write ]; then
  echo "Lade $WRITE_NAME ($VERSION) ..."
  pw_download "$URL_BASE" "$WRITE_NAME" "$TMP" || die "Write-Agent: Download oder Prüfung fehlgeschlagen, nichts geändert"
fi

id patchwatch >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin patchwatch
OLD_VERSION="$(/usr/local/bin/patchwatch-agent --version 2>/dev/null || true)"
install -m 0755 "$TMP/$NAME" /usr/local/bin/patchwatch-agent
NEW_VERSION="$(/usr/local/bin/patchwatch-agent --version 2>/dev/null || true)"

# Update-Befehl: lädt NUR das Binary (nie ein Skript), prüft Summe und Signatur und ersetzt die alte Datei erst danach.
install -d -m 0755 /usr/local/lib/patchwatch
write_lib /usr/local/lib/patchwatch/verify.sh
chmod 0644 /usr/local/lib/patchwatch/verify.sh
# Hauptversion festhalten: Updates (auch automatische) bleiben innerhalb davon.
MAJOR="$(printf '%s\n' "$NEW_VERSION" | sed -n 's/^[^0-9]*\([0-9][0-9]*\)\..*/\1/p')"
install -d -m 0755 /etc/patchwatch
if [ ! -e /etc/patchwatch/update.conf ]; then
  printf 'auto_update=no\nmajor=%s\n' "$MAJOR" > /etc/patchwatch/update.conf
  chmod 0644 /etc/patchwatch/update.conf
fi
# Die gerade installierte Version bestimmt die Hauptversion (bei bewusstem Versionswechsel neu gesetzt).
if [ -n "$MAJOR" ]; then
  sed -i '/^major=/d' /etc/patchwatch/update.conf
  printf 'major=%s\n' "$MAJOR" >> /etc/patchwatch/update.conf
fi
if [ "$AUTO_UPDATE" = "yes" ] || [ "$AUTO_UPDATE" = "no" ]; then
  [ "$AUTO_UPDATE" = "no" ] || [ -n "$MAJOR" ] || die "Hauptversion nicht erkennbar, automatische Updates nicht möglich"
  sed -i '/^auto_update=/d' /etc/patchwatch/update.conf
  printf 'auto_update=%s\n' "$AUTO_UPDATE" >> /etc/patchwatch/update.conf
fi
cat > /usr/local/bin/patchwatch-agent-update <<UPDATER
#!/bin/sh
# Aktualisiert den patchwatch-agent: nur das Binary der festgelegten Hauptversion, geprüft, mit Rückfall.
#   patchwatch-agent-update              neueste Version der Hauptversion aus /etc/patchwatch/update.conf
#   patchwatch-agent-update --version vX.Y.Z
#   patchwatch-agent-update --mode write      zusätzlich den Write-Agent einrichten (installiert Updates und Software)
#   patchwatch-agent-update --mode read-only  den Write-Agent wieder entfernen
#   patchwatch-agent-update --scheduled  (Timer) nur, wenn auto_update=yes
set -eu
BASE="\${PATCHWATCH_RELEASE_BASE:-$BASE}"
BIN=/usr/local/bin/patchwatch-agent
fail() { echo "patchwatch-agent-update: \$*" >&2; exit 1; }
[ "\$(id -u)" -eq 0 ] || fail "bitte als root ausführen (sudo patchwatch-agent-update)"
. /usr/local/lib/patchwatch/verify.sh
conf() { sed -n "s/^\$1=//p" /etc/patchwatch/update.conf 2>/dev/null | head -n 1; }
VERSION=""; SCHEDULED=no; MODE="\$(pw_mode)"
while [ \$# -gt 0 ]; do
  case "\$1" in
    --version) VERSION="\${2:-}"; shift 2 ;;
    --scheduled) SCHEDULED=yes; shift ;;
    --mode) MODE="\${2:-}"; shift 2 ;;
    *) fail "unbekannte Option: \$1" ;;
  esac
done
case "\$MODE" in
  read-only)
    # Der Rückweg braucht keinen Download.
    if [ "\$(pw_mode)" = write ]; then
      pw_disable_write || fail "nicht umgeschaltet"
      echo "Modus: Read-only. Der Write-Agent ist entfernt."
      exit 0
    fi ;;
  write) command -v apt-get >/dev/null || fail "der Write-Agent braucht apt" ;;
  *) fail "--mode muss read-only oder write sein" ;;
esac
if [ "\$SCHEDULED" = yes ] && [ "\$(conf auto_update)" != yes ]; then exit 0; fi
command -v curl >/dev/null || fail "curl wird benötigt"
MAJOR="\$(conf major)"
[ -n "\$MAJOR" ] || fail "Hauptversion fehlt in /etc/patchwatch/update.conf"
if [ -z "\$VERSION" ]; then VERSION="\$(pw_latest_in_major "\$BASE" "\$MAJOR")" || fail "Version nicht bestimmbar"; fi
printf '%s\n' "\$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+\$' || fail "ungültige Version"
[ "\$(printf '%s' "\${VERSION#v}" | cut -d. -f1)" = "\$MAJOR" ] || fail "Version \$VERSION liegt außerhalb der Hauptversion \$MAJOR"
case "\$(uname -m)" in x86_64) ARCH=x86_64 ;; aarch64|arm64) ARCH=aarch64 ;; *) fail "nicht unterstützte Architektur" ;; esac
NAME="patchwatch-agent-\$ARCH-linux"
T="\$(mktemp -d)"; trap 'rm -rf "\$T"' EXIT
pw_download "\$BASE/download/\$VERSION" "\$NAME" "\$T" || fail "Download oder Prüfung fehlgeschlagen, nichts geändert"
WRITE_NAME="patchwatch-agent-write-\$ARCH-linux"
if [ "\$MODE" = write ]; then
  pw_download "\$BASE/download/\$VERSION" "\$WRITE_NAME" "\$T" || fail "Write-Agent: Download oder Prüfung fehlgeschlagen, nichts geändert"
fi
pw_apply_update "\$T/\$NAME" "\$BIN" || fail "Update nicht angewendet"
if [ "\$MODE" = write ]; then pw_enable_write "\$T/\$WRITE_NAME" || fail "Write-Agent nicht eingerichtet"; fi
echo "Aktualisiert auf \$VERSION (Modus: \$MODE)"
# Token und Konfiguration bleiben unberührt. Test-Lauf trennt "Update fehlgeschlagen" (oben, Abbruch) von
# "Update ok, aber Token abgelehnt" und "Update ok, Report gesendet".
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  rc=0; pw_test_run || rc=\$?
  case "\$rc" in
    0) echo "Update ok, Report gesendet." ;;
    4) echo "Update ok, aber der Server lehnt den Token ab (HTTP 401/403). Das Update ist nicht die Ursache. Neuen Token in der Weboberfläche unter Agents erzeugen, dann: sudo patchwatch-agent set-token" >&2 ;;
    *) echo "Update ok, aber der Test-Report ist fehlgeschlagen. Details: journalctl -u patchwatch-agent; Zustand: patchwatch-agent status" >&2 ;;
  esac
fi
UPDATER
chmod 0755 /usr/local/bin/patchwatch-agent-update

install -d -m 0755 /etc/patchwatch
# Token: nur root lesbar; systemd reicht ihn per LoadCredential an den Dienst.
if [ "$KEEP_TOKEN" = no ]; then
  ( umask 077; printf '%s\n' "$TOKEN" > /etc/patchwatch/token )
  chown root:root /etc/patchwatch/token
  chmod 0600 /etc/patchwatch/token
fi
if [ ! -e /etc/patchwatch/agent.toml ]; then
  cat > /etc/patchwatch/agent.toml <<EOF
server_url = "$SERVER_URL"
include_packages = true
timeout_secs = 30
checkin_enabled = true
checkin_interval_secs = 300
EOF
  [ -z "$DOCKER_CFG" ] || printf '%s\n' "$DOCKER_CFG" >> /etc/patchwatch/agent.toml
  chmod 0644 /etc/patchwatch/agent.toml
elif [ -n "$DOCKER_CFG" ] && ! grep -q '^docker_enabled' /etc/patchwatch/agent.toml; then
  # Bestehende Konfiguration: nur ergänzen, wenn Docker ausdrücklich angefordert wurde und noch nicht konfiguriert ist.
  printf '%s\n' "$DOCKER_CFG" >> /etc/patchwatch/agent.toml
fi
case "$DOCKER" in
  proxy)
    echo "Docker: Der Agent liest von $DOCKER_ENDPOINT. Dort muss ein Socket-Proxy laufen, der nur CONTAINERS und IMAGES erlaubt" >&2
    echo "  (z. B. tecnativa/docker-socket-proxy mit CONTAINERS=1 IMAGES=1, Port nur an 127.0.0.1 binden). Siehe docs/containers-security.md." >&2 ;;
  socket)
    echo "Docker: Der Agentbenutzer braucht Zugriff auf /var/run/docker.sock. Das geht mit:" >&2
    echo "  usermod -aG docker patchwatch" >&2
    echo "Die Gruppe docker ist faktisch Root auf diesem Host. Der Befehl wird NICHT automatisch ausgeführt." >&2
    if ( : </dev/tty ) 2>/dev/null; then
      printf 'Jetzt ausführen? [j/N] ' >&2
      read -r ANSWER </dev/tty || ANSWER=""
      if pw_yes "$ANSWER"; then usermod -aG docker patchwatch && echo "patchwatch ist jetzt in der Gruppe docker." >&2; fi
    fi ;;
esac

cat > /etc/systemd/system/patchwatch-agent.service <<'EOF'
[Unit]
Description=patchwatch agent (einmaliger Patch- und Kernel-Report)
Documentation=https://github.com/EinNiki/patchwatch
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=patchwatch
Group=patchwatch
# Token-Datei gehört root:root 0600; systemd stellt sie dem Dienst als Credential bereit.
LoadCredential=token:/etc/patchwatch/token
# Ergebnis des letzten Laufs für `patchwatch-agent status`; gehört dem Dienstbenutzer.
StateDirectory=patchwatch-agent
StateDirectoryMode=0700
ExecStart=/usr/local/bin/patchwatch-agent --config /etc/patchwatch/agent.toml
TimeoutStartSec=120

NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
EOF
cat > /etc/systemd/system/patchwatch-agent.timer <<'EOF'
[Unit]
Description=patchwatch agent täglich um 12:00

[Timer]
OnCalendar=*-*-* 12:00:00
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
EOF

cat > /etc/systemd/system/patchwatch-agent-checkin.service <<'EOF'
[Unit]
Description=patchwatch agent Check-in (sendet nur auf Anfrage des Servers einen Report)
Documentation=https://github.com/EinNiki/patchwatch
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=patchwatch
Group=patchwatch
# Token-Datei gehört root:root 0600; systemd stellt sie dem Dienst als Credential bereit.
LoadCredential=token:/etc/patchwatch/token
# Zeitstempel des letzten Check-ins (Intervall aus agent.toml); gehört dem Dienstbenutzer.
StateDirectory=patchwatch-agent
StateDirectoryMode=0700
ExecStart=/usr/local/bin/patchwatch-agent checkin --config /etc/patchwatch/agent.toml
TimeoutStartSec=120

NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
EOF
cat > /etc/systemd/system/patchwatch-agent-checkin.timer <<'EOF'
[Unit]
Description=patchwatch agent Check-in (Intervall: checkin_interval_secs in agent.toml)

[Timer]
# Der Timer weckt den Agent minütlich; ob ein Check-in fällig ist, entscheidet der Agent anhand des Intervalls.
OnCalendar=minutely
RandomizedDelaySec=15
AccuracySec=1s

[Install]
WantedBy=timers.target
EOF

# Checks (Nagios-Plugins): Der Agent führt nur aus, was in /etc/patchwatch/checks.d/*.toml steht (root-eigen).
cat > /etc/systemd/system/patchwatch-agent-checks.service <<'EOF'
[Unit]
Description=patchwatch agent Checks (führt nur die Plugins aus /etc/patchwatch/checks.d aus)
Documentation=https://github.com/EinNiki/patchwatch
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=patchwatch
Group=patchwatch
# Token-Datei gehört root:root 0600; systemd stellt sie dem Dienst als Credential bereit.
LoadCredential=token:/etc/patchwatch/token
# Zeitpunkte der letzten Läufe je Check; gehört dem Dienstbenutzer.
StateDirectory=patchwatch-agent
StateDirectoryMode=0700
ExecStart=/usr/local/bin/patchwatch-agent checks --config /etc/patchwatch/agent.toml
TimeoutStartSec=300
# Plugins laufen mit genau diesen Rechten (Benutzer patchwatch, keine neuen Rechte, Dateisystem schreibgeschützt).

NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
EOF

cat > /etc/systemd/system/patchwatch-agent-checks.timer <<'EOF'
[Unit]
Description=patchwatch agent Checks (minütlich; welche fällig sind, steht in interval_secs der Definitionen)

[Timer]
OnCalendar=minutely
AccuracySec=1s

[Install]
WantedBy=timers.target
EOF

# Beispiel-Plugins (POSIX-sh, nur /proc, df, stat) und Beispiel-Definitionen; aktive *.toml werden nie verändert.
install -d -m 0755 /usr/local/lib/patchwatch/plugins /etc/patchwatch/checks.d
cat > /usr/local/lib/patchwatch/plugins/check_pw_disk <<'PWPLUGIN'
#!/bin/sh
# patchwatch Beispiel-Plugin (Nagios-Format): Belegung eines Dateisystems (df -P).
#   check_pw_disk -p PFAD [-w PROZENT] [-c PROZENT]   Standard 80 und 90
set -u
P=/; W=80; C=90
while [ $# -gt 0 ]; do
  case "$1" in
    -p) P=${2:-}; shift 2 ;;
    -w) W=${2:-}; shift 2 ;;
    -c) C=${2:-}; shift 2 ;;
    *) echo "UNKNOWN - Aufruf: check_pw_disk -p PFAD [-w PROZENT] [-c PROZENT]"; exit 3 ;;
  esac
done
case "$W$C" in *[!0-9]*|'') echo "UNKNOWN - Schwellen müssen ganze Zahlen sein"; exit 3 ;; esac
case "$P" in /*) ;; *) echo "UNKNOWN - PFAD muss absolut sein"; exit 3 ;; esac
case "$P" in *"'"*) echo "UNKNOWN - PFAD darf kein ' enthalten"; exit 3 ;; esac
OUT=$(df -P -k -- "$P" 2>/dev/null | awk 'NR==2 { print $2, $3, $4 }')
[ -n "$OUT" ] || { echo "UNKNOWN - df für $P fehlgeschlagen"; exit 3; }
# shellcheck disable=SC2086
set -- $OUT
awk -v size="$1" -v used="$2" -v avail="$3" -v w="$W" -v c="$C" -v p="$P" 'BEGIN {
  tot=used+avail; if (tot <= 0) { print "UNKNOWN - Größe 0"; exit 3 }
  pct=used*100/tot; s="OK"; rc=0
  if (pct >= c) { s="CRITICAL"; rc=2 } else if (pct >= w) { s="WARNING"; rc=1 }
  printf "DISK %s - %s %.0f %% belegt, %.1f GiB frei | %c%s%c=%.0fB;%.0f;%.0f;0;%.0f %c%s used%c=%.1f%%;%d;%d;0;100\n", s, p, pct, avail/1048576, 39, p, 39, used*1024, tot*1024*w/100, tot*1024*c/100, tot*1024, 39, p, 39, pct, w, c
  exit rc
}'
PWPLUGIN
chmod 0755 /usr/local/lib/patchwatch/plugins/check_pw_disk
cat > /usr/local/lib/patchwatch/plugins/check_pw_file_age <<'PWPLUGIN'
#!/bin/sh
# patchwatch Beispiel-Plugin (Nagios-Format): Alter einer Datei, z. B. einer Erfolgsmarke, die ein Backup-Skript
# nach jedem erfolgreichen Lauf anlegt (touch /var/lib/backup/last-success). Liest nur die Änderungszeit.
#   check_pw_file_age -f DATEI [-w STUNDEN] [-c STUNDEN]   Standard 26 und 50
set -u
F=""; W=26; C=50
while [ $# -gt 0 ]; do
  case "$1" in
    -f) F=${2:-}; shift 2 ;;
    -w) W=${2:-}; shift 2 ;;
    -c) C=${2:-}; shift 2 ;;
    *) echo "UNKNOWN - Aufruf: check_pw_file_age -f DATEI [-w STUNDEN] [-c STUNDEN]"; exit 3 ;;
  esac
done
case "$W$C" in *[!0-9]*|'') echo "UNKNOWN - Schwellen müssen ganze Zahlen sein"; exit 3 ;; esac
case "$F" in /*) ;; *) echo "UNKNOWN - DATEI muss absolut sein"; exit 3 ;; esac
[ -e "$F" ] || { echo "CRITICAL - $F fehlt (noch nie erfolgreich gelaufen?)"; exit 2; }
M=$(stat -c %Y -- "$F" 2>/dev/null) || { echo "UNKNOWN - $F nicht lesbar"; exit 3; }
N=$(date +%s)
awk -v m="$M" -v n="$N" -v w="$W" -v c="$C" -v f="$F" 'BEGIN {
  age=n-m; h=age/3600; s="OK"; rc=0
  if (h >= c) { s="CRITICAL"; rc=2 } else if (h >= w) { s="WARNING"; rc=1 }
  printf "FILE_AGE %s - %s ist %.1f h alt | age=%.0fs;%.0f;%.0f;0\n", s, f, h, age, w*3600, c*3600
  exit rc
}'
PWPLUGIN
chmod 0755 /usr/local/lib/patchwatch/plugins/check_pw_file_age
cat > /usr/local/lib/patchwatch/plugins/check_pw_load <<'PWPLUGIN'
#!/bin/sh
# patchwatch Beispiel-Plugin (Nagios-Format): Systemlast je CPU. Liest nur /proc/loadavg.
#   check_pw_load [-w WARN] [-c CRIT]   Schwellen für die 5-Minuten-Last je CPU (Standard 1.5 und 3)
set -u
W=1.5; C=3
while [ $# -gt 0 ]; do
  case "$1" in
    -w) W=${2:-}; shift 2 ;;
    -c) C=${2:-}; shift 2 ;;
    *) echo "UNKNOWN - Aufruf: check_pw_load [-w WARN] [-c CRIT]"; exit 3 ;;
  esac
done
case "$W$C" in *[!0-9.]*|'') echo "UNKNOWN - Schwellen müssen Zahlen sein"; exit 3 ;; esac
[ -r /proc/loadavg ] || { echo "UNKNOWN - /proc/loadavg nicht lesbar"; exit 3; }
CPUS=$(nproc 2>/dev/null || echo 1)
awk -v w="$W" -v c="$C" -v n="$CPUS" '{
  l1=$1; l5=$2; l15=$3; per=l5/n
  st="OK"; rc=0
  if (per >= c) { st="CRITICAL"; rc=2 } else if (per >= w) { st="WARNING"; rc=1 }
  printf "LOAD %s - Last %s %s %s (1/5/15 min) bei %d CPUs | load1=%s;%.2f;%.2f;0 load5=%s;%.2f;%.2f;0 load15=%s;%.2f;%.2f;0\n", st, l1, l5, l15, n, l1, w*n, c*n, l5, w*n, c*n, l15, w*n, c*n
  exit rc
}' /proc/loadavg
PWPLUGIN
chmod 0755 /usr/local/lib/patchwatch/plugins/check_pw_load
cat > /usr/local/lib/patchwatch/plugins/check_pw_mem <<'PWPLUGIN'
#!/bin/sh
# patchwatch Beispiel-Plugin (Nagios-Format): belegter Arbeitsspeicher (MemTotal minus MemAvailable). Liest nur /proc/meminfo.
#   check_pw_mem [-w PROZENT] [-c PROZENT]   Standard 85 und 95
set -u
W=85; C=95
while [ $# -gt 0 ]; do
  case "$1" in
    -w) W=${2:-}; shift 2 ;;
    -c) C=${2:-}; shift 2 ;;
    *) echo "UNKNOWN - Aufruf: check_pw_mem [-w PROZENT] [-c PROZENT]"; exit 3 ;;
  esac
done
case "$W$C" in *[!0-9]*|'') echo "UNKNOWN - Schwellen müssen ganze Zahlen sein"; exit 3 ;; esac
[ -r /proc/meminfo ] || { echo "UNKNOWN - /proc/meminfo nicht lesbar"; exit 3; }
awk -v w="$W" -v c="$C" '
  /^MemTotal:/ { t=$2 } /^MemAvailable:/ { a=$2 } /^SwapTotal:/ { st=$2 } /^SwapFree:/ { sf=$2 }
  END {
    if (t == "" || a == "" || t == 0) { print "UNKNOWN - MemTotal/MemAvailable fehlt"; exit 3 }
    u=t-a; p=u*100/t; s="OK"; rc=0
    if (p >= c) { s="CRITICAL"; rc=2 } else if (p >= w) { s="WARNING"; rc=1 }
    printf "RAM %s - %.0f %% belegt (%.1f von %.1f GiB) | used=%.0fB;%.0f;%.0f;0;%.0f used_pct=%.1f%%;%d;%d;0;100 swap_used=%.0fB;;;0;%.0f\n", s, p, u/1048576, t/1048576, u*1024, t*1024*w/100, t*1024*c/100, t*1024, p, w, c, (st-sf)*1024, st*1024
    exit rc
  }' /proc/meminfo
PWPLUGIN
chmod 0755 /usr/local/lib/patchwatch/plugins/check_pw_mem
cat > /etc/patchwatch/checks.d/backup-stamp.toml.example <<'PWCHECK'
# Backup über eine Erfolgsmarke: das Backup-Skript legt nach jedem erfolgreichen Lauf die Datei neu an
# (restic backup ... && touch /var/lib/backup/last-success). Der Agent prüft nur ihr Alter (Benutzer patchwatch
# braucht dafür nur Suchrecht auf das Verzeichnis). Alternative ohne Agent: passiver Check per HTTPS (README, "Monitoring").
name = "backup-home"
command = ["/usr/local/lib/patchwatch/plugins/check_pw_file_age", "-f", "/var/lib/backup/last-success", "-w", "26", "-c", "50"]
interval_secs = 900
timeout_secs = 10
category = "backup"
max_check_attempts = 1
PWCHECK
chmod 0644 /etc/patchwatch/checks.d/backup-stamp.toml.example
cat > /etc/patchwatch/checks.d/disk-root.toml.example <<'PWCHECK'
# Festplatte /. Für weitere Dateisysteme eine Kopie mit anderem name und -p anlegen.
# Mit dem Paket monitoring-plugins geht auch: command = ["/usr/lib/nagios/plugins/check_disk", "-w", "20%", "-c", "10%", "-p", "/"]
name = "disk-root"
command = ["/usr/local/lib/patchwatch/plugins/check_pw_disk", "-p", "/", "-w", "80", "-c", "90"]
interval_secs = 300
timeout_secs = 20
category = "system"
PWCHECK
chmod 0644 /etc/patchwatch/checks.d/disk-root.toml.example
cat > /etc/patchwatch/checks.d/load.toml.example <<'PWCHECK'
# Systemlast. Aktivieren: sudo cp /etc/patchwatch/checks.d/load.toml.example /etc/patchwatch/checks.d/load.toml
# Nur Dateien mit der Endung .toml zählen; Datei und Plugin müssen root gehören (nicht für andere beschreibbar).
name = "load"
command = ["/usr/local/lib/patchwatch/plugins/check_pw_load", "-w", "1.5", "-c", "3"]
interval_secs = 60
timeout_secs = 10
category = "system"
PWCHECK
chmod 0644 /etc/patchwatch/checks.d/load.toml.example
cat > /etc/patchwatch/checks.d/mem.toml.example <<'PWCHECK'
# Arbeitsspeicher (MemAvailable). Aktivieren: Datei ohne .example kopieren.
name = "mem"
command = ["/usr/local/lib/patchwatch/plugins/check_pw_mem", "-w", "85", "-c", "95"]
interval_secs = 60
timeout_secs = 10
category = "system"
PWCHECK
chmod 0644 /etc/patchwatch/checks.d/mem.toml.example
chown -R root:root /usr/local/lib/patchwatch/plugins /etc/patchwatch/checks.d

# Automatische Updates (nur auf Wunsch, Standard AUS): wöchentlich als root, nur das Binary der festen Hauptversion.
if [ "$AUTO_UPDATE" = "yes" ]; then
  cat > /etc/systemd/system/patchwatch-agent-update.service <<'EOF'
[Unit]
Description=patchwatch agent aktualisieren
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/patchwatch-agent-update --scheduled
EOF
  cat > /etc/systemd/system/patchwatch-agent-update.timer <<'EOF'
[Unit]
Description=patchwatch agent wöchentlich auf Updates prüfen

[Timer]
OnCalendar=weekly
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
EOF
elif [ "$AUTO_UPDATE" = "no" ]; then
  systemctl disable --now patchwatch-agent-update.timer 2>/dev/null || true
  rm -f /etc/systemd/system/patchwatch-agent-update.service /etc/systemd/system/patchwatch-agent-update.timer
fi

systemctl daemon-reload
if [ "$AUTO_UPDATE" = "yes" ]; then systemctl enable --now patchwatch-agent-update.timer; fi
systemctl enable --now patchwatch-agent.timer
# Check-in-Timer: weckt den Agent minütlich; bei checkin_enabled = false beendet er sich sofort.
systemctl enable --now patchwatch-agent-checkin.timer
# Checks-Timer: minütlich; ohne aktive Definition in /etc/patchwatch/checks.d endet der Lauf sofort ohne Netzverkehr.
systemctl enable --now patchwatch-agent-checks.timer
if [ "$MODE" = write ]; then
  pw_enable_write "$TMP/$WRITE_NAME" || die "Write-Agent nicht eingerichtet"
else
  pw_disable_write || die "Write-Agent nicht entfernt"
fi
echo "Test-Lauf ..."
rc=0; pw_test_run || rc=$?
case "$rc" in
  0) echo "OK: erster Report gesendet" ;;
  4) echo "Hinweis: Installation ok, aber der Server lehnt den Token ab (HTTP 401/403). Neuen Token in der Weboberfläche unter Agents erzeugen, dann: sudo patchwatch-agent set-token" >&2 ;;
  *) echo "Hinweis: erster Lauf fehlgeschlagen, siehe: journalctl -u patchwatch-agent" >&2 ;;
esac
if [ -n "$OLD_VERSION" ] && [ "$OLD_VERSION" != "$NEW_VERSION" ]; then
  echo "Aktualisiert: $OLD_VERSION -> $NEW_VERSION"
else
  echo "Installiert: $NEW_VERSION"
fi
if [ "$MODE" = write ]; then
  echo "Modus: Write. Was erlaubt ist, steht in /etc/patchwatch/write.toml. Zurück: sudo patchwatch-agent-update --mode read-only"
else
  echo "Modus: Read-only. Auf Write wechseln: sudo patchwatch-agent-update --mode write"
fi
echo "Später aktualisieren: sudo patchwatch-agent-update"
