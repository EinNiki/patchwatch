//! Anbindung von Grafana (nur lesend, nur lokal):
//!
//! * `GET /auth/grafana`: Vorabprüfung für den Reverse-Proxy (Caddy `forward_auth`). Gültige Sitzung mit `monitoring.read`
//!   antwortet 204 mit `X-Webauth-User` und `X-Webauth-Role`; Grafana vertraut diesen Kopfzeilen nur vom Proxy.
//! * `/grafana/prom/api/v1/*`: eine kleine, Prometheus-kompatible Abfrageschnittstelle über die Messwerte und Zustände
//!   der Checks. Grafana nutzt sie als gewöhnliche Prometheus-Datenquelle; neue Hosts und Checks erscheinen dadurch von
//!   selbst. Zugang nur mit `PATCHWATCH_GRAFANA_TOKEN` (Bearer); ohne gesetzten Token antwortet die Schnittstelle 404.
//!
//! Die Schnittstelle versteht nur Selektoren (`name{label="x", label=~"a|b"}`), keine PromQL-Funktionen, und liefert
//! höchstens `MAX_SERIES` Reihen mit höchstens `MAX_POINTS` Punkten.
use crate::authz::p::MonitoringRead;
use crate::authz::Permission;
use crate::error::{ApiError, ApiResult};
use crate::extract::Authed;
use crate::monitoring::metrics;
use crate::monitoring::settings::Settings;
use crate::security;
use crate::state::AppState;
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const MAX_SERIES: usize = 200;
const MAX_POINTS: i64 = 2000;

// ---------- Anmeldung für den Proxy ----------

/// GET /auth/grafana
pub async fn auth(Authed(admin, _): Authed<MonitoringRead>) -> ApiResult<impl IntoResponse> {
    let role = if admin.can(Permission::MonitoringWrite) {
        "Editor"
    } else {
        "Viewer"
    };
    let mut h = HeaderMap::new();
    h.insert(
        "x-webauth-user",
        HeaderValue::from_str(&admin.username)
            .map_err(|_| ApiError::Forbidden("Benutzername nicht als Kopfzeile darstellbar"))?,
    );
    h.insert("x-webauth-role", HeaderValue::from_static(role));
    Ok((StatusCode::NO_CONTENT, h))
}

// ---------- Token ----------

/// Bearer-Token der Datenquelle. Ohne konfigurierten Token gibt es die Schnittstelle nicht (404).
pub struct GrafanaToken;

impl FromRequestParts<AppState> for GrafanaToken {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, ApiError> {
        let want = st.cfg.grafana_token.as_deref().ok_or(ApiError::NotFound)?;
        let got = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(ApiError::Unauthorized)?;
        if security::ct_eq(got, want) {
            Ok(Self)
        } else {
            Err(ApiError::Unauthorized)
        }
    }
}

// ---------- Katalog der Reihen ----------

#[derive(Clone)]
enum Source {
    Metric,
    Threshold(f64),
    State(i64),
    Total,
}

#[derive(Clone)]
struct Series {
    name: String,
    labels: BTreeMap<String, String>,
    src: Source,
    /// Für Schwellen und Zähler: Metrik, deren Zeitachse genutzt wird (Schwellen laufen als Gerade mit).
    metric: Option<i64>,
    last: Option<(DateTime<Utc>, f64)>,
}

fn unit_suffix(unit: &str) -> &'static str {
    match unit {
        "s" => "seconds",
        "B" => "bytes",
        "%" => "percent",
        "c" => "count",
        _ => "value",
    }
}

const STATES: [&str; 4] = ["ok", "warning", "critical", "unknown"];

/// Alle Reihen, die es gerade gibt (ohne ausgemusterte Checks): Messwerte, Schwellen, Zustände, Summen.
async fn catalog(st: &AppState) -> sqlx::Result<Vec<Series>> {
    type Row = (
        i64,
        String,
        String,
        String,
        Option<String>,
        Option<i16>,
        Option<i64>,
        Option<String>,
        Option<String>,
        Option<Value>,
        Option<Value>,
        Option<f64>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT s.id, s.name, s.kind, s.category, h.name, s.state, m.id, m.label, m.unit, m.warn, m.crit, m.last_value, \
                m.last_at, s.last_result_at \
         FROM monitor_services s LEFT JOIN hosts h ON h.id = s.host_id \
              LEFT JOIN monitor_metrics m ON m.service_id = s.id \
         WHERE s.retired_at IS NULL ORDER BY s.id, m.id",
    )
    .fetch_all(&st.pool)
    .await?;
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut totals = [0f64; 4];
    for (
        sid,
        name,
        kind,
        cat,
        host,
        state,
        mid,
        label,
        unit,
        warn,
        crit,
        last,
        last_at,
        last_result,
    ) in rows
    {
        let host = host.unwrap_or_else(|| "-".into());
        let base = |extra: &[(&str, &str)]| {
            let mut l = BTreeMap::new();
            l.insert("host".to_owned(), host.clone());
            l.insert("check".to_owned(), name.clone());
            l.insert("kind".to_owned(), kind.clone());
            l.insert("category".to_owned(), cat.clone());
            for (k, v) in extra {
                l.insert((*k).to_owned(), (*v).to_owned());
            }
            l
        };
        if seen.insert(sid) {
            if let Some(s) = state.filter(|s| (0..4).contains(s)) {
                totals[s as usize] += 1.0;
                out.push(Series {
                    name: "pw_check_state".into(),
                    labels: base(&[]),
                    src: Source::State(sid),
                    metric: None,
                    last: last_result.map(|t| (t, f64::from(s))),
                });
            }
        }
        if let (Some(mid), Some(label), Some(unit)) = (mid, label, unit) {
            let suffix = unit_suffix(&unit);
            out.push(Series {
                name: format!("pw_metric_{suffix}"),
                labels: base(&[("label", &label)]),
                src: Source::Metric,
                metric: Some(mid),
                last: last.zip(last_at).map(|(v, t)| (t, v)),
            });
            for (sev, r) in [("warn", &warn), ("crit", &crit)] {
                let v = r
                    .as_ref()
                    .and_then(|r| r["end"].as_f64().or_else(|| r["start"].as_f64()));
                if let Some(v) = v {
                    out.push(Series {
                        name: format!("pw_threshold_{suffix}"),
                        labels: base(&[("label", &label), ("severity", sev)]),
                        src: Source::Threshold(v),
                        metric: Some(mid),
                        last: last_at.map(|t| (t, v)),
                    });
                }
            }
        }
    }
    for (i, s) in STATES.iter().enumerate() {
        let mut l = BTreeMap::new();
        l.insert("state".to_owned(), (*s).to_owned());
        out.push(Series {
            name: "pw_checks_total".into(),
            labels: l,
            src: Source::Total,
            metric: None,
            last: Some((Utc::now(), totals[i])),
        });
    }
    Ok(out)
}

// ---------- Selektoren ----------

#[derive(Debug, PartialEq)]
enum Op {
    Eq,
    Ne,
    Re,
    Nre,
}

#[derive(Debug)]
struct Selector {
    name: Option<String>,
    matchers: Vec<(String, Op, String)>,
}

/// Liest `name{a="b", c=~"d|e"}`. Alles andere (Funktionen, Operatoren) ist ein Fehler.
fn parse_selector(q: &str) -> Result<Selector, String> {
    let q = q.trim();
    let (name, rest) = match q.find('{') {
        Some(i) => (&q[..i], &q[i..]),
        None => (q, ""),
    };
    let name = name.trim();
    if !name.is_empty()
        && !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
    {
        return Err("nur Selektoren der Form name{label=\"wert\"} werden unterstützt".into());
    }
    let mut matchers = Vec::new();
    if !rest.is_empty() {
        let inner = rest
            .strip_prefix('{')
            .and_then(|r| r.strip_suffix('}'))
            .ok_or("Selektor: {…} nicht geschlossen")?;
        let b: Vec<char> = inner.chars().collect();
        let mut i = 0;
        while i < b.len() {
            while i < b.len() && (b[i] == ',' || b[i].is_whitespace()) {
                i += 1;
            }
            if i >= b.len() {
                break;
            }
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == '_') {
                i += 1;
            }
            let key: String = b[s..i].iter().collect();
            while i < b.len() && b[i].is_whitespace() {
                i += 1;
            }
            let op = match (b.get(i), b.get(i + 1)) {
                (Some('='), Some('~')) => {
                    i += 2;
                    Op::Re
                }
                (Some('!'), Some('~')) => {
                    i += 2;
                    Op::Nre
                }
                (Some('!'), Some('=')) => {
                    i += 2;
                    Op::Ne
                }
                (Some('='), _) => {
                    i += 1;
                    Op::Eq
                }
                _ => return Err("Selektor: Operator erwartet".into()),
            };
            while i < b.len() && b[i].is_whitespace() {
                i += 1;
            }
            if b.get(i) != Some(&'"') || key.is_empty() {
                return Err("Selektor: Wert in Anführungszeichen erwartet".into());
            }
            i += 1;
            let mut v = String::new();
            while i < b.len() && b[i] != '"' {
                if b[i] == '\\' && i + 1 < b.len() {
                    // Zeichenketten-Escape; `\\.` (Regex-Escape in Grafana) bleibt als `\.` erhalten.
                    i += 1;
                    if b[i] != '\\' && b[i] != '"' {
                        v.push('\\');
                    }
                }
                v.push(b[i]);
                i += 1;
            }
            if i >= b.len() {
                return Err("Selektor: Anführungszeichen nicht geschlossen".into());
            }
            i += 1;
            matchers.push((key, op, v));
        }
    }
    Ok(Selector {
        name: if name.is_empty() {
            None
        } else {
            Some(name.to_owned())
        },
        matchers,
    })
}

/// Vollständiger Abgleich eines einfachen Regex: Alternativen mit `|`, `.*`, `.+`, `\x`. Mehr braucht Grafana für
/// Variablen nicht (es schickt `a|b|c` bzw. `.*`).
fn re_match(pat: &str, text: &str) -> bool {
    fn alt(p: &[char], t: &[char]) -> bool {
        match p.first() {
            None => t.is_empty(),
            Some('.') if p.get(1) == Some(&'*') => (0..=t.len()).any(|k| alt(&p[2..], &t[k..])),
            Some('.') if p.get(1) == Some(&'+') => (1..=t.len()).any(|k| alt(&p[2..], &t[k..])),
            Some('\\') if p.len() > 1 => t.first() == Some(&p[1]) && alt(&p[2..], &t[1..]),
            Some(c) => t.first() == Some(c) && alt(&p[1..], &t[1..]),
        }
    }
    let t: Vec<char> = text.chars().collect();
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut esc = false;
    for c in pat.chars() {
        if esc {
            cur.push('\\');
            cur.push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == '|' {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    parts.push(cur);
    parts
        .iter()
        .any(|p| alt(&p.chars().collect::<Vec<_>>(), &t))
}

fn matches(sel: &Selector, s: &Series) -> bool {
    if let Some(n) = &sel.name {
        // `pw_metric` (ohne Einheit) steht für alle Messwerte.
        let ok = *n == s.name || (n == "pw_metric" && s.name.starts_with("pw_metric_"));
        if !ok {
            return false;
        }
    }
    sel.matchers.iter().all(|(k, op, v)| {
        let have = if k == "__name__" {
            Some(&s.name)
        } else {
            s.labels.get(k)
        };
        let empty = String::new();
        let h = have.unwrap_or(&empty);
        match op {
            Op::Eq => h == v,
            Op::Ne => h != v,
            Op::Re => re_match(v, h),
            Op::Nre => !re_match(v, h),
        }
    })
}

fn full_labels(s: &Series) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("__name__".into(), json!(s.name));
    for (k, v) in &s.labels {
        m.insert(k.clone(), json!(v));
    }
    Value::Object(m)
}

// ---------- Anfrage-Parameter ----------

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(v);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parameter der Anfrage (Schlüssel mehrfach erlaubt, z. B. `match[]`).
pub struct Params(Vec<(String, String)>);

impl Params {
    fn from(parts: &Parts) -> Self {
        Self(
            parts
                .uri
                .query()
                .unwrap_or("")
                .split('&')
                .filter(|p| !p.is_empty())
                .map(|p| {
                    let (k, v) = p.split_once('=').unwrap_or((p, ""));
                    (pct_decode(k), pct_decode(v))
                })
                .collect(),
        )
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.0.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
    }
    fn all(&self, k: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(a, _)| a == k)
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Params {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(Self::from(parts))
    }
}

fn prom_err(msg: impl Into<String>) -> ApiError {
    ApiError::BadRequest(msg.into())
}

/// Zeit als Unix-Sekunden (auch mit Nachkommastellen) oder RFC 3339.
fn parse_time(s: &str) -> Option<f64> {
    s.parse::<f64>().ok().or_else(|| {
        DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|t| t.timestamp_millis() as f64 / 1000.0)
    })
}

fn select(all: &[Series], q: &str) -> ApiResult<Vec<Series>> {
    let sel = parse_selector(q).map_err(prom_err)?;
    Ok(all
        .iter()
        .filter(|s| matches(&sel, s))
        .take(MAX_SERIES)
        .cloned()
        .collect())
}

fn ok(data: Value) -> Json<Value> {
    Json(json!({ "status": "success", "data": data }))
}

// ---------- Endpunkte ----------

/// GET …/api/v1/status/buildinfo: Grafana erkennt daran die Version der Datenquelle.
pub async fn buildinfo(_: GrafanaToken) -> Json<Value> {
    ok(
        json!({ "version": "2.45.0", "revision": "patchwatch", "branch": "patchwatch", "goVersion": "none" }),
    )
}

/// GET …/api/v1/labels
pub async fn labels(_: GrafanaToken) -> Json<Value> {
    Json(
        json!({ "status": "success", "data": ["__name__", "category", "check", "host", "kind", "label", "severity", "state"] }),
    )
}

/// GET …/api/v1/label/{name}/values (mit optionalem `match[]`)
pub async fn label_values(
    _: GrafanaToken,
    State(st): State<AppState>,
    axum::extract::Path(name): axum::extract::Path<String>,
    p: Params,
) -> ApiResult<Json<Value>> {
    let all = catalog(&st).await?;
    let sels = p.all("match[]");
    let mut vals = std::collections::BTreeSet::new();
    let pool: Vec<Series> = if sels.is_empty() {
        all
    } else {
        let mut v = Vec::new();
        for q in sels {
            v.extend(select(&all, q)?);
        }
        v
    };
    for s in &pool {
        if name == "__name__" {
            vals.insert(s.name.clone());
        } else if let Some(v) = s.labels.get(&name) {
            vals.insert(v.clone());
        }
    }
    Ok(Json(
        json!({ "status": "success", "data": vals.into_iter().collect::<Vec<_>>() }),
    ))
}

/// GET …/api/v1/series?match[]=…
pub async fn series_list(
    _: GrafanaToken,
    State(st): State<AppState>,
    p: Params,
) -> ApiResult<Json<Value>> {
    let all = catalog(&st).await?;
    let mut out = Vec::new();
    for q in p.all("match[]") {
        out.extend(select(&all, q)?.iter().map(full_labels));
    }
    Ok(Json(json!({ "status": "success", "data": out })))
}

/// GET …/api/v1/metadata (leer; Grafana fragt es für Hilfetexte ab)
pub async fn metadata(_: GrafanaToken) -> Json<Value> {
    Json(json!({ "status": "success", "data": {} }))
}

fn fmt(v: f64) -> String {
    if v.is_finite() {
        v.to_string()
    } else {
        "NaN".into()
    }
}

/// GET …/api/v1/query?query=… (Momentaufnahme: jeweils der letzte Wert)
pub async fn query(
    _: GrafanaToken,
    State(st): State<AppState>,
    p: Params,
) -> ApiResult<Json<Value>> {
    let q = p.get("query").ok_or_else(|| prom_err("query fehlt"))?;
    let now = Utc::now();
    let all = catalog(&st).await?;
    let result: Vec<Value> = select(&all, q)?
        .iter()
        .filter_map(|s| {
            s.last.map(|(t, v)| {
                let ts = if matches!(s.src, Source::Total) { now } else { t };
                json!({ "metric": full_labels(s), "value": [ts.timestamp_millis() as f64 / 1000.0, fmt(v)] })
            })
        })
        .collect();
    Ok(ok(json!({ "resultType": "vector", "result": result })))
}

/// GET …/api/v1/query_range?query=…&start=…&end=…&step=…
pub async fn query_range(
    _: GrafanaToken,
    State(st): State<AppState>,
    p: Params,
) -> ApiResult<Json<Value>> {
    let q = p.get("query").ok_or_else(|| prom_err("query fehlt"))?;
    let end = p
        .get("end")
        .and_then(parse_time)
        .ok_or_else(|| prom_err("end fehlt"))?;
    let start = p
        .get("start")
        .and_then(parse_time)
        .ok_or_else(|| prom_err("start fehlt"))?;
    if end <= start {
        return Err(prom_err("end muss nach start liegen"));
    }
    let step = p.get("step").and_then(parse_time).unwrap_or(60.0).max(1.0);
    let from = DateTime::from_timestamp_millis((start * 1000.0) as i64)
        .ok_or_else(|| prom_err("start ungültig"))?;
    let to = DateTime::from_timestamp_millis((end * 1000.0) as i64)
        .ok_or_else(|| prom_err("end ungültig"))?;
    let now = Utc::now();
    let set = Settings::load(&st.pool).await;
    // Welche Tabelle (roh, Stunden, Tage) gilt, richtet sich nach dem Alter des Anfangs; die Eimer nie feiner als gefragt.
    let age = (now - from).num_seconds().max(1);
    let (tier, tier_bucket) = metrics::resolution(age, &set);
    let want = (((end - start) / MAX_POINTS as f64).ceil() as i64).max(step as i64);
    let bucket = want.max(tier_bucket);
    let all = catalog(&st).await?;
    let mut result = Vec::new();
    for s in select(&all, q)? {
        let values: Vec<(f64, f64)> = match s.src {
            Source::Metric | Source::Threshold(_) => match s.metric {
                Some(id) => {
                    let pts = metric_points(&st, id, tier, bucket, from, to).await?;
                    match s.src {
                        Source::Threshold(v) => pts.into_iter().map(|(t, _)| (t, v)).collect(),
                        _ => pts,
                    }
                }
                None => Vec::new(),
            },
            Source::State(id) => state_points(&st, id, from, to).await?,
            Source::Total => s.last.map(|(_, v)| vec![(end, v)]).unwrap_or_default(),
        };
        if values.is_empty() {
            continue;
        }
        result.push(json!({
            "metric": full_labels(&s),
            "values": values.iter().map(|(t, v)| json!([t, fmt(*v)])).collect::<Vec<_>>(),
        }));
    }
    Ok(ok(json!({ "resultType": "matrix", "result": result })))
}

async fn metric_points(
    st: &AppState,
    id: i64,
    tier: &str,
    bucket: i64,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> sqlx::Result<Vec<(f64, f64)>> {
    let sql = match tier {
        "raw" => {
            "SELECT extract(epoch FROM date_bin(make_interval(secs => $2), at, TIMESTAMPTZ '2000-01-01'))::float8, avg(value) \
             FROM monitor_samples WHERE metric_id = $1 AND at >= $3 AND at <= $4 GROUP BY 1 ORDER BY 1"
        }
        "hour" => {
            "SELECT extract(epoch FROM date_bin(make_interval(secs => $2), bucket, TIMESTAMPTZ '2000-01-01'))::float8, sum(sum) / sum(cnt) \
             FROM monitor_samples_hourly WHERE metric_id = $1 AND bucket >= $3 AND bucket <= $4 GROUP BY 1 ORDER BY 1"
        }
        _ => {
            "SELECT extract(epoch FROM date_bin(make_interval(secs => $2), bucket, TIMESTAMPTZ '2000-01-01'))::float8, sum(sum) / sum(cnt) \
             FROM monitor_samples_daily WHERE metric_id = $1 AND bucket >= $3 AND bucket <= $4 GROUP BY 1 ORDER BY 1"
        }
    };
    sqlx::query_as(sql)
        .bind(id)
        .bind(bucket as f64)
        .bind(from)
        .bind(to)
        .fetch_all(&st.pool)
        .await
}

async fn state_points(
    st: &AppState,
    id: i64,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> sqlx::Result<Vec<(f64, f64)>> {
    let rows: Vec<(DateTime<Utc>, i16)> = sqlx::query_as(
        "SELECT at, state FROM monitor_results WHERE service_id = $1 AND at >= $2 AND at <= $3 ORDER BY at LIMIT 5000",
    )
    .bind(id)
    .bind(from)
    .bind(to)
    .fetch_all(&st.pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(t, s)| (t.timestamp_millis() as f64 / 1000.0, f64::from(s)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_and_regex() {
        let s = parse_selector(r#"pw_metric_percent{host="a", check=~"load|mem", label!="x"}"#)
            .unwrap();
        assert_eq!(s.name.as_deref(), Some("pw_metric_percent"));
        assert_eq!(s.matchers.len(), 3);
        assert!(re_match("load|mem", "mem"));
        assert!(!re_match("load|mem", "memory"));
        assert!(re_match(".*", "anything"));
        assert!(re_match(r"a\.b", "a.b"));
        assert!(!re_match(r"a\.b", "axb"));
        assert!(parse_selector("rate(x[5m])").is_err());
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(pct_decode("a%7Bb%7D%3D%22c%22"), r#"a{b}="c""#);
        assert_eq!(pct_decode("x+y"), "x y");
        assert_eq!(pct_decode("100%"), "100%");
    }
}

// ---------- Einstellung: welches Grafana ----------

use crate::audit::{self, Outcome};
use crate::authz::p::SettingsWrite;
use crate::extract::{ClientIp, CsrfAuthed};
use serde::Deserialize;

const SETTINGS_KEY: &str = "grafana";

#[derive(Deserialize)]
pub struct GrafanaIn {
    mode: String,
    url: Option<String>,
}

/// Stand der Einstellung: `mode` ist `off`, `builtin` (mitgeliefertes Grafana unter /grafana) oder `external` (eigener Server).
/// Ohne gespeicherte Wahl gilt `builtin`, wenn ein Token konfiguriert ist, sonst `off`.
async fn load_settings(st: &AppState) -> (String, String) {
    let v: Option<Value> = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(SETTINGS_KEY)
        .fetch_optional(&st.pool)
        .await
        .ok()
        .flatten();
    let mode = v
        .as_ref()
        .and_then(|v| v["mode"].as_str())
        .filter(|m| matches!(*m, "off" | "builtin" | "external"))
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if st.cfg.grafana_token.is_some() {
                "builtin".into()
            } else {
                "off".into()
            }
        });
    let url = v
        .as_ref()
        .and_then(|v| v["url"].as_str())
        .unwrap_or("")
        .to_owned();
    (mode, url)
}

/// Adresse eines eigenen Grafana-Servers: nur http(s), kein Benutzer/Passwort, keine Leerzeichen; abschließender `/` entfällt.
/// Der Server ruft diese Adresse nie selbst auf (nur Browser-Links und Einbettung), es gibt also keinen Abruf nach außen.
fn clean_url(u: &str) -> Result<String, String> {
    let u = u.trim().trim_end_matches('/');
    let rest = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"))
        .ok_or("Adresse muss mit http:// oder https:// beginnen")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty()
        || host.contains('@')
        || u.len() > 200
        || u.chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '<' || c == '>')
    {
        return Err("Adresse ungültig (kein Benutzername, keine Leer- oder Sonderzeichen)".into());
    }
    if u.contains('?') || u.contains('#') {
        return Err("Adresse ohne Parameter angeben".into());
    }
    Ok(u.to_owned())
}

/// GET /monitoring/grafana
pub async fn grafana_get(_: Authed<MonitoringRead>, State(st): State<AppState>) -> Json<Value> {
    let (mode, url) = load_settings(&st).await;
    Json(json!({
        "mode": mode,
        "url": url,
        "builtin_available": st.cfg.grafana_token.is_some(),
        // Pfad der Datenquelle, den ein eigener Grafana-Server abfragt (zusammen mit dem Token aus PATCHWATCH_GRAFANA_TOKEN).
        "datasource_path": "/api/v1/grafana/prom",
    }))
}

/// PUT /monitoring/grafana
pub async fn grafana_put(
    CsrfAuthed(admin, _): CsrfAuthed<SettingsWrite>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(b): Json<GrafanaIn>,
) -> ApiResult<Json<Value>> {
    let url = match b.mode.as_str() {
        "off" => b
            .url
            .as_deref()
            .map(clean_url)
            .transpose()
            .ok()
            .flatten()
            .unwrap_or_default(),
        "builtin" => {
            if st.cfg.grafana_token.is_none() {
                return Err(ApiError::BadRequest(
                    "Eingebautes Grafana: PATCHWATCH_GRAFANA_TOKEN fehlt in der Konfiguration"
                        .into(),
                ));
            }
            b.url
                .as_deref()
                .map(clean_url)
                .transpose()
                .ok()
                .flatten()
                .unwrap_or_default()
        }
        "external" => clean_url(b.url.as_deref().unwrap_or("")).map_err(ApiError::BadRequest)?,
        _ => {
            return Err(ApiError::BadRequest(
                "Modus: off, builtin oder external".into(),
            ))
        }
    };
    crate::schedule::set(
        &st.pool,
        SETTINGS_KEY,
        &json!({ "mode": b.mode, "url": url }),
    )
    .await?;
    audit::record(
        &st.pool,
        Some(admin.id),
        &admin.username,
        "monitoring.grafana_changed",
        None,
        Outcome::Ok,
        &ip,
    )
    .await;
    Ok(Json(json!({ "mode": b.mode, "url": url })))
}
