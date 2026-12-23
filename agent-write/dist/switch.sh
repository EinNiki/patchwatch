#!/bin/sh
# patchwatch-switch: zwischen "nur lesen" und "auch installieren" wechseln.
#
#   sudo patchwatch-switch write    Write-Agent dazu einrichten (oder aktualisieren)
#   sudo patchwatch-switch read     Write-Agent wieder entfernen
#
# Der Read-Agent läuft in beiden Fällen unverändert weiter; er selbst kann nie etwas installieren. Der Write-Agent ist ein
# eigenes Programm (patchwatch-agent-write). Er tut nur, was du in patchwatch anforderst und /etc/patchwatch/write.toml
# erlaubt. Option: --version vX.Y.Z
#
# Das Programm wird nur mit gültiger SHA256-Summe und minisign-Signatur installiert (Prüfcode und Schlüssel vom Read-Agent).
set -eu

BASE="${PATCHWATCH_RELEASE_BASE:-https://github.com/EinNiki/patchwatch/releases}"
SWITCH=/usr/local/bin/patchwatch-switch

# --- functions-begin ---
# Vorsatz aller Pfade; nur die Tests setzen hier etwas ein.
PW_ROOT=""

# Lädt $2 samt Summe und Signatur von $1 nach $3 und prüft beides. Was nicht besteht, bleibt nicht liegen.
pw_write_download() {
  for _f in "$2.sha256" "$2.minisig" "$2"; do
    if command -v curl >/dev/null 2>&1; then curl -fsSL --proto '=https' --tlsv1.2 -o "$3/$_f" "$1/$_f"
    elif command -v wget >/dev/null 2>&1; then wget -q -O "$3/$_f" "$1/$_f"
    else echo "curl oder wget wird benötigt" >&2; return 1; fi || { echo "Download fehlgeschlagen: $_f" >&2; return 1; }
  done
  pw_verify_all "$3/$2" "$3/$2.sha256" "$3/$2.minisig" || { rm -f "$3/$2"; return 1; }
}

# $1 = geprüftes Programm. Eine vorhandene Freigabe (write.toml) bleibt unberührt.
pw_write_enable() {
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
  # Hat der Read-Agent automatische Updates an, gelten sie auch hier.
  mkdir -p "$_units/patchwatch-agent-update.service.d"
  printf '[Service]\nExecStart=-/usr/local/bin/patchwatch-switch write --scheduled\n' > "$_units/patchwatch-agent-update.service.d/write.conf"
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
  systemctl daemon-reload && systemctl enable --now patchwatch-agent-write.timer
}

# Beim Server abmelden, dann Dienst und Programm entfernen. write.toml bleibt für später liegen; ohne das Programm hat
# sie keine Wirkung.
pw_write_disable() {
  _bin="$PW_ROOT/usr/local/bin/patchwatch-agent-write"; _units="$PW_ROOT/etc/systemd/system"
  if [ ! -e "$_bin" ] && [ ! -e "$_units/patchwatch-agent-write.timer" ]; then return 0; fi
  systemctl stop patchwatch-agent-write.timer || true
  # Der Dienst fragt minütlich kurz nach. Dauert es länger, läuft ein Auftrag: dann nichts ändern.
  _n=0
  while [ "$(systemctl show -p ActiveState --value patchwatch-agent-write.service)" = activating ]; do
    _n=$((_n + 1))
    if [ "$_n" -gt 30 ]; then
      echo "Auf diesem Host läuft gerade ein Auftrag. Bitte danach erneut versuchen." >&2
      systemctl start patchwatch-agent-write.timer
      return 1
    fi
    sleep 1
  done
  # Von Hand gestartet gibt es kein systemd-Credential; das Programm sucht dort die Datei "token".
  CREDENTIALS_DIRECTORY="$PW_ROOT/etc/patchwatch" "$_bin" sign-off || echo "Hinweis: Abmelden beim Server fehlgeschlagen. Die Weboberfläche zeigt den Host weiter als Write an." >&2
  systemctl disable patchwatch-agent-write.timer || true
  rm -f "$_bin" "$_bin.prev" \
    "$_units/patchwatch-agent-write.service" "$_units/patchwatch-agent-write.timer" "$_units/patchwatch-agent-update.service.d/write.conf"
  systemctl daemon-reload
}
# --- functions-end ---

die() { echo "$(basename "$0"): $*" >&2; exit 1; }

USAGE="Verwendung: sudo patchwatch-switch write   (Installieren freigeben)
            sudo patchwatch-switch read    (nur noch lesen)"
VERSION=""; SCHEDULED=no; TO="${1:-}"
case "$TO" in write|read) shift ;; *) echo "$USAGE" >&2; exit 2 ;; esac
while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="${2:-}"; [ -n "$VERSION" ] || die "--version braucht einen Wert"; shift 2 ;;
    --scheduled) SCHEDULED=yes; shift ;;
    *) die "unbekannte Option: $1" ;;
  esac
done
[ "$(id -u)" -eq 0 ] || die "bitte als root ausführen (sudo)"

# Aufruf durch den Update-Timer des Read-Agents.
if [ "$SCHEDULED" = yes ] && ! grep -qx 'auto_update=yes' /etc/patchwatch/update.conf; then exit 0; fi

if [ "$TO" = read ]; then
  pw_write_disable || die "nichts geändert"
  echo "Fertig: Dieser Host wird nur noch gelesen. Zurück: sudo patchwatch-switch write"
  exit 0
fi

command -v apt-get >/dev/null || die "der Write-Agent braucht apt (Debian, Ubuntu)"
LIB=/usr/local/lib/patchwatch/verify.sh
if [ ! -x /usr/local/bin/patchwatch-agent ] || [ ! -e /etc/patchwatch/agent.toml ] || [ ! -e "$LIB" ]; then
  die "zuerst den Read-Agent einrichten (install.sh), der Write-Agent nutzt dessen Verbindung"
fi
# shellcheck disable=SC1090
. "$LIB"
case "$(uname -m)" in x86_64) ARCH=x86_64 ;; aarch64|arm64) ARCH=aarch64 ;; *) die "nicht unterstützte Architektur" ;; esac
if [ -z "$VERSION" ]; then
  # Dieselbe Hauptversion wie der Read-Agent.
  MAJOR="$(sed -n 's/^major=//p' /etc/patchwatch/update.conf | head -n 1)"
  [ -n "$MAJOR" ] || die "Hauptversion fehlt in /etc/patchwatch/update.conf"
  VERSION="$(pw_latest_in_major "$BASE" "$MAJOR")" || die "neueste Version nicht ermittelbar"
fi
printf '%s\n' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$' || die "ungültige Version: $VERSION"

NAME="patchwatch-agent-write-$ARCH-linux"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
echo "Lade $NAME ($VERSION) ..."
pw_write_download "$BASE/download/$VERSION" "$NAME" "$T" || die "Download oder Prüfung fehlgeschlagen, nichts geändert"
pw_write_enable "$T/$NAME" || die "Write-Agent nicht eingerichtet"
# Bleibt als Befehl auf dem Host; er wird nie von selbst nachgeladen.
[ "$(readlink -f "$0")" = "$SWITCH" ] || install -m 0755 "$0" "$SWITCH"
echo "Fertig: Installieren ist freigegeben (Write-Agent $VERSION). Was erlaubt ist, steht in /etc/patchwatch/write.toml."
echo "Zurück: sudo patchwatch-switch read"
