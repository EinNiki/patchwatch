# Grafana

patchwatch bringt Grafana als optionalen Dienst mit. Es zeigt Messwerte (Performance-Daten) und Zustände der Checks, nutzt die
Anmeldung von patchwatch und ist **nur über den Reverse-Proxy** erreichbar (kein eigener Port).

## Aufbau

```
Browser ── Proxy (/grafana) ──forward_auth──► patchwatch /api/v1/auth/grafana   (Sitzung + Recht monitoring.read)
                │                                   └─ setzt X-Webauth-User und X-Webauth-Role
                └──► Grafana (Auth-Proxy-Modus)
Grafana ── Bearer-Token ──► patchwatch /api/v1/grafana/prom   (lesende Prometheus-Schnittstelle)
```

* **Datenquelle** `patchwatch` (Typ Prometheus) und die Dashboards **Überblick** und **Host** liegen in `grafana/` und werden beim
  Start eingelesen. Hosts und Checks werden über Variablen abgefragt: neue Hosts und Checks erscheinen von allein, ohne Synchronisierung.
* **Reihen:** `pw_metric_<einheit>` (`percent`, `bytes`, `seconds`, `count`, `value`) mit den Labels `host`, `check`, `label`, `kind`,
  `category`; `pw_threshold_<einheit>` (zusätzlich `severity="warn|crit"`); `pw_check_state` (0 OK, 1 Warnung, 2 Kritisch,
  3 Unbekannt); `pw_checks_total{state="ok|warning|critical|unknown"}`. Es gibt nur Selektoren (`name{label="x", check=~"a|b"}`),
  keine PromQL-Funktionen; höchstens 200 Reihen je Abfrage.
* **Rollen:** Wer `monitoring.read` hat, ist in Grafana Betrachter; mit `monitoring.write` Editor (eigene Dashboards, Explore).
  Datenquellen, Plugins und Benutzer verwaltet niemand in Grafana: Das Login-Formular, Basic-Auth und anonymer Zugriff sind aus.
  Die mitgelieferten Dashboards sind schreibgeschützt (mit „Speichern unter“ lassen sich Kopien anlegen).

## Einrichten

1. In `.env`: `PATCHWATCH_GRAFANA_TOKEN=$(openssl rand -hex 32)` (mindestens 32 Zeichen) und `PATCHWATCH_PUBLIC_URL` auf die Adresse setzen,
   unter der der Proxy erreichbar ist. Ohne Token gibt es die Schnittstelle nicht (404).
2. Den Proxy so erweitern, dass `/grafana` vor jedem Zugriff bei patchwatch prüft (Caddy):

```caddyfile
handle /grafana* {
	route {
		request_header -Authorization
		request_header -X-Webauth-User
		request_header -X-Webauth-Role
		forward_auth server:8080 {
			uri /api/v1/auth/grafana
			copy_headers X-Webauth-User X-Webauth-Role
		}
		reverse_proxy grafana:3000
	}
}
```

   `route` ist nötig, weil die Reihenfolge zählt: Erst werden eingehende `X-Webauth-*`-Kopfzeilen verworfen, dann setzt die
   Vorabprüfung sie neu. Grafana vertraut ihnen nur, weil niemand außer dem Proxy es erreicht; veröffentliche den Port von Grafana nie.
3. `docker compose --profile grafana up -d`. Die Seite **Monitoring → Grafana** bettet es ein.

Die Datenbank bleibt für Grafana zu: Es sieht nur, was die Schnittstelle liefert (Messwerte und Zustände der Checks).

## Eigenen Grafana-Server nutzen

Wer schon ein Grafana betreibt, braucht kein zweites: **Einstellungen → Grafana** bietet *Aus*, *Mitgeliefertes Grafana* und
*Eigener Grafana-Server* (nur Administratoren, `settings.write`).

* patchwatch verbindet sich **nie** nach außen. Der eigene Server holt die Daten selbst ab: Datenquelle vom Typ Prometheus mit der URL
  `<patchwatch-Adresse>/api/v1/grafana/prom`, Methode `GET`, Kopfzeile `Authorization: Bearer <PATCHWATCH_GRAFANA_TOKEN>`. Die
  Dashboards aus `grafana/dashboards/*.json` lassen sich dort importieren (Datenquellen-UID `patchwatch`).
* Die gespeicherte Adresse dient nur Links und der Einbettung (nur `http(s)`, ohne Benutzer/Passwort, ohne Parameter).
  Die Seite **Monitoring → Grafana** bettet den Server ein, wenn er `allow_embedding = true` setzt; sonst hilft „In Grafana öffnen“.
* In der Check-Liste führt ein zweites Symbol hinter jedem Check in das Dashboard „Host“ mit diesem Host und Check. Bei *Aus* entfallen Menüpunkt und Symbole.
