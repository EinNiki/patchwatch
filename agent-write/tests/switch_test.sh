#!/bin/sh
# Tests für agent-write/dist/switch.sh. Ohne Root und Netz: Die Funktionen werden aus dem Skript herausgezogen, die
# Prüffunktionen kommen wie im Betrieb vom Read-Agent.
#   sh agent-write/tests/switch_test.sh
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
SWITCH="$HERE/../dist/switch.sh"
READ="$HERE/../../agent/dist/install.sh"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
FAILS=0
PASSES=0
ok() { PASSES=$((PASSES + 1)); }
bad() { FAILS=$((FAILS + 1)); echo "FEHLER: $*" >&2; }

{ sed -n "/<<'PWLIB'/,/^PWLIB\$/p" "$READ" | sed '1d;$d'; sed -n '/^# --- functions-begin ---/,/^# --- functions-end ---/p' "$SWITCH"; } > "$T/lib.sh"
grep -q '^pw_verify_all' "$T/lib.sh" && grep -q '^pw_write_enable' "$T/lib.sh" || { echo "Funktionen nicht gefunden" >&2; exit 1; }
printf '#!/bin/sh\nexit 1\n' > "$T/new-broken"

# --- Zwei getrennte Programme: Der Installer legt nur den Befehl zum Wechseln bereit, eingerichtet wird nichts ---
grep -qE 'agent-write|write\.toml|--mode' "$READ" && bad "der Installer des Read-Agents richtet den Write-Agent ein" || ok
grep -q '/usr/local/bin/patchwatch-switch' "$READ" && ok || bad "der Befehl zum Wechseln fehlt"
for args in "" "quatsch" "--version v1.2.3"; do
  # shellcheck disable=SC2086
  sh "$SWITCH" $args >/dev/null 2>&1; [ $? -eq 2 ] && ok || bad "ohne write oder read muss die Hilfe erscheinen: $args"
done

# --- Herunterladen: nur, was Summe UND Signatur besteht, bleibt liegen ---
mkdir "$T/get" "$T/srv" "$T/dlbin"
N=patchwatch-agent-write-x86_64-linux
printf 'programm\n' > "$T/srv/$N"
(cd "$T/srv" && sha256sum "$N" > "$N.sha256")
cat > "$T/dlbin/curl" <<'STUB'
#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2 ;; https://*) url="$1"; shift ;; *) shift ;; esac; done
cp "$SERVE/${url##*/}" "$out" 2>/dev/null
STUB
cat > "$T/dlbin/minisign" <<'STUB'
#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in -x) sig="$2"; shift 2 ;; *) shift ;; esac; done
[ "$(cat "$sig")" = gut ]
STUB
chmod +x "$T/dlbin/curl" "$T/dlbin/minisign"
get() { rm -f "$T/get/"*; env PATH="$T/dlbin:$PATH" SERVE="$T/srv" sh -c ". '$T/lib.sh'; pw_write_download https://example.invalid/v1 '$N' '$T/get'" >/dev/null 2>&1; }
printf gut > "$T/srv/$N.minisig"
get && [ -e "$T/get/$N" ] && ok || bad "Download mit gültiger Summe und Signatur"
printf falsch > "$T/srv/$N.minisig"
get && bad "falsche Signatur angenommen" || ok
[ ! -e "$T/get/$N" ] && ok || bad "ungeprüfte Datei bleibt liegen"
rm "$T/srv/$N.minisig"
get && bad "fehlende Signatur angenommen" || ok
printf gut > "$T/srv/$N.minisig"; printf 'anders\n' > "$T/srv/$N"
get && bad "falsche Summe angenommen" || ok

# --- Einrichten und entfernen (PW_ROOT verlegt alle Pfade ins Testverzeichnis) ---
R="$T/root"; mkdir -p "$R/etc/patchwatch" "$R/etc/systemd/system" "$R/usr/local/bin" "$T/modebin"
printf 'auto_update=no\nmajor=0\n' > "$R/etc/patchwatch/update.conf"
BEFORE="$(cat "$R/etc/patchwatch/update.conf")"
printf 'geheim\n' > "$R/etc/patchwatch/token"
cat > "$T/modebin/systemctl" <<'STUB'
#!/bin/sh
echo "systemctl $*" >> "$CALLS"
[ "$1" != show ] || printf '%s\n' "${FAKE_STATE:-inactive}"
STUB
printf '#!/bin/sh\n' > "$T/modebin/sleep"
cat > "$T/write-new" <<'NEW'
#!/bin/sh
[ -z "${CALLS:-}" ] || echo "write $*" >> "$CALLS"
[ "${1:-}" != sign-off ] || { echo "token $(cat "$CREDENTIALS_DIRECTORY/token")" >> "$CALLS"; exit "${FAKE_SIGN_OFF:-0}"; }
NEW
chmod +x "$T/modebin/systemctl" "$T/modebin/sleep"
CALLS="$T/calls"
write_agent() { env PATH="$T/modebin:$PATH" CALLS="$CALLS" FAKE_STATE="${FAKE_STATE:-}" FAKE_SIGN_OFF="${FAKE_SIGN_OFF:-}" \
  sh -c ". '$T/lib.sh'; PW_ROOT='$R'; $1" >/dev/null 2>&1; }
W="$R/usr/local/bin/patchwatch-agent-write"
POLICY="$R/etc/patchwatch/write.toml"

: > "$CALLS"
write_agent 'pw_write_disable' && [ ! -s "$CALLS" ] && ok || bad "ohne Write-Agent darf Entfernen nichts anstoßen"

write_agent "pw_write_enable '$T/write-new'" && ok || bad "Einrichten"
[ -x "$W" ] && ok || bad "Write-Agent fehlt"
grep -q '^systemctl enable --now patchwatch-agent-write.timer' "$CALLS" && ok || bad "Write-Timer nicht aktiviert"
cmp -s "$R/etc/systemd/system/patchwatch-agent-write.service" "$HERE/../dist/patchwatch-agent-write.service" && ok || bad "Write-Dienst weicht ab"
cmp -s "$R/etc/systemd/system/patchwatch-agent-write.timer" "$HERE/../dist/patchwatch-agent-write.timer" && ok || bad "Write-Timer weicht ab"
cmp -s "$POLICY" "$HERE/../dist/write.toml" && ok || bad "Freigabe weicht ab"
[ "$(stat -c %a "$POLICY")" = 644 ] && ok || bad "Freigabe hat falsche Rechte"
grep '^allow' "$POLICY" | grep -q remove && bad "Entfernen ist von Haus aus erlaubt" || ok

# Eigene Freigaben überstehen Update, Entfernen und erneutes Einschalten.
printf 'allow = ["refresh"]\n' > "$POLICY"
write_agent "pw_write_enable '$T/write-new'"
[ "$(cat "$POLICY")" = 'allow = ["refresh"]' ] && ok || bad "eigene Freigabe überschrieben"
write_agent "pw_write_enable '$T/new-broken'" && bad "defekter Write-Agent angenommen" || ok

# Läuft ein Auftrag, bleibt alles, wie es ist.
FAKE_STATE=activating write_agent 'pw_write_disable' && bad "Entfernen trotz laufendem Auftrag" || ok
[ -x "$W" ] && ok || bad "abgelehnter Entfernen hat etwas verändert"
[ "$(tail -n 1 "$CALLS")" = "systemctl start patchwatch-agent-write.timer" ] && ok || bad "Timer läuft nach abgelehntem Entfernen nicht weiter"

# Zurück: erst abmelden, dann entfernen. Ein nicht erreichbarer Server hält das nicht auf.
: > "$CALLS"
FAKE_SIGN_OFF=1 write_agent 'pw_write_disable' && ok || bad "Entfernen ohne Server"
grep -q '^write sign-off' "$CALLS" && ok || bad "Abmeldung beim Server fehlt"
grep -q '^token geheim' "$CALLS" && ok || bad "Abmeldung findet den Token nicht"
[ -z "$(ls "$R/usr/local/bin" "$R/etc/systemd/system" | grep write)" ] && ok || bad "Reste des Write-Agents"
[ "$(cat "$R/etc/patchwatch/update.conf")" = "$BEFORE" ] && ok || bad "Einstellungen des Read-Agents verändert"
[ "$(cat "$POLICY" "$R/etc/patchwatch/token")" = 'allow = ["refresh"]
geheim' ] && ok || bad "Freigabe oder Token verändert"


echo "switch_test: $PASSES bestanden, $FAILS fehlgeschlagen"
[ "$FAILS" -eq 0 ]
