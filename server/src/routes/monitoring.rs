//! Monitoring-API: Agent-Ergebnisse, passive Meldungen, Services, Verlauf, Graphen, Bestätigung, Wartung, Backups.
//!
//! Rechte: Lesen `monitoring.read`; Bestätigen und Wartung `monitoring.operate`; Einrichten (passive und externe Checks,
//! Tokens, Bewertung) `monitoring.write`; Aufbewahrung `settings.read`/`settings.write`. Änderungen stehen im
//! Aktivitätsprotokoll. Keine Antwort an Agent oder Skript enthält Befehle.
use crate::audit::{self, Outcome};
use crate::authz;
use crate::error::{ApiError, ApiResult};
use crate::extract::{Authed, ClientIp, CsrfAuthed};
use crate::monitoring::external::{self, Policy};
use crate::monitoring::intake::{self, AgentPayload, PassiveIn};
use crate::monitoring::metrics;
use crate::monitoring::settings::Settings;
use crate::security;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use nagios_plugin::State as PState;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::time::Duration as StdDuration;

/// Größter Rumpf einer passiven Meldung.
pub const PASSIVE_MAX_BODY: usize = 64 * 1024;
const MAX_COMMENT: usize = 500;
const MAX_MAINTENANCE_DAYS: i64 = 30;

fn bad(m: impl Into<String>) -> ApiError {
    ApiError::BadRequest(m.into())
}

fn state_name(s: Option<i16>) -> &'static str {
    s.and_then(|c| PState::from_code(i64::from(c)))
        .map_or("PENDING", PState::name)
}

// ---------- Agent und passive Skripte ----------

/// POST /api/v1/agent/checks: Definitionen und Ergebnisse eines Agents (Host-Token).
pub async fn agent_checks(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(p): Json<AgentPayload>,
) -> ApiResult<Json<Value>> {
    let host_id = super::agent::authenticate_host(&st, &ip, &headers, "checks", 300).await?;
    intake::validate(&p).map_err(bad)?;
    let n = intake::accept_agent(&st.pool, host_id, &p, Utc::now()).await?;
    Ok(Json(json!({ "accepted": n })))
}

/// POST /api/v1/passive: Ergebnis eines passiven Checks (Bearer-Token des Services, `{exit_code, output}`).
/// Der Token darf nur genau diesen einen Service melden; sonst kann er nichts.
pub async fn passive(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(p): Json<PassiveIn>,
) -> ApiResult<Json<Value>> {
    let limit = |key: String, n: u32, secs: u64| {
        st.limiter
            .check(&key, n, StdDuration::from_secs(secs))
            .map_err(|w| ApiError::TooManyRequests {
                retry_after_secs: w.as_secs().max(1),
            })
    };
    limit(format!("passive:{ip}"), 120, 60)?;
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|t| t.starts_with("pwp_") && t.len() <= 200);
    let row: Option<(i64, Option<i64>)> = match token {
        Some(t) => sqlx::query_as(
            "SELECT id, host_id FROM monitor_services WHERE kind = 'passive' AND token_hash = $1",
        )
        .bind(security::sha256(t))
        .fetch_optional(&st.pool)
        .await?,
        None => None,
    };
    let Some((id, host_id)) = row else {
        limit(format!("passive-bad:{ip}"), 20, 600)?;
        return Err(ApiError::Unauthorized);
    };
    // Je Service höchstens 12 Meldungen je Minute (der Verlauf soll nicht geflutet werden können).
    limit(format!("passive-svc:{id}"), 12, 60)?;
    if !(0..=255).contains(&p.exit_code) {
        return Err(bad("exit_code: 0 bis 255"));
    }
    if p.output.len() > nagios_plugin::MAX_INPUT {
        return Err(bad("output: höchstens 16 KiB"));
    }
    let state = intake::accept_passive(&st.pool, id, host_id, &p, Utc::now()).await?;
    Ok(Json(json!({ "accepted": true, "state": state.name() })))
}

// ---------- Services ----------

const SELECT_SERVICE: &str = "SELECT s.id, s.kind, s.name, s.category, s.host_id, h.name AS host, s.state, s.state_type, \
    s.attempt, s.max_attempts, s.hard_state, s.output, s.long_output, s.last_check_at, s.last_result_at, s.last_change_at, \
    s.last_ok_at, s.duration_ms, s.flapping, s.flap_percent, s.ack_at, s.ack_by, s.ack_comment, s.notify, \
    s.interval_secs, s.freshness_secs, s.stale_state, s.retired_at, s.ext_type, s.ext_target, s.ext_port, \
    s.ext_timeout_secs, s.created_at, \
    EXISTS (SELECT 1 FROM monitor_maintenance m WHERE m.starts_at <= now() AND m.ends_at > now() \
        AND ((m.host_id IS NULL AND m.service_id IS NULL) OR m.service_id = s.id OR m.host_id = s.host_id)) \
        AS in_maintenance \
    FROM monitor_services s LEFT JOIN hosts h ON h.id = s.host_id";

#[derive(sqlx::FromRow)]
struct ServiceRow {
    id: i64,
    kind: String,
    name: String,
    category: String,
    host_id: Option<i64>,
    host: Option<String>,
    state: Option<i16>,
    state_type: String,
    attempt: i16,
    max_attempts: Option<i16>,
    hard_state: Option<i16>,
    output: Option<String>,
    long_output: Option<String>,
    last_check_at: Option<DateTime<Utc>>,
    last_result_at: Option<DateTime<Utc>>,
    last_change_at: Option<DateTime<Utc>>,
    last_ok_at: Option<DateTime<Utc>>,
    duration_ms: Option<i32>,
    flapping: bool,
    flap_percent: f32,
    ack_at: Option<DateTime<Utc>>,
    ack_by: Option<String>,
    ack_comment: Option<String>,
    notify: bool,
    interval_secs: i32,
    freshness_secs: Option<i32>,
    stale_state: i16,
    retired_at: Option<DateTime<Utc>>,
    ext_type: Option<String>,
    ext_target: Option<String>,
    ext_port: Option<i32>,
    ext_timeout_secs: Option<i16>,
    created_at: DateTime<Utc>,
    in_maintenance: bool,
}

fn service_json(r: &ServiceRow, set: &Settings, long: bool) -> Value {
    let mut v = json!({
        "id": r.id, "kind": r.kind, "name": r.name, "category": r.category,
        "host_id": r.host_id, "host": r.host,
        "state": r.state, "state_name": state_name(r.state), "state_type": r.state_type,
        "hard_state": r.hard_state,
        "attempt": r.attempt,
        "max_attempts": r.max_attempts.map_or(set.max_attempts, i64::from),
        "max_attempts_custom": r.max_attempts,
        "output": r.output, "last_check_at": r.last_check_at, "last_result_at": r.last_result_at,
        "last_change_at": r.last_change_at, "last_ok_at": r.last_ok_at, "duration_ms": r.duration_ms,
        "flapping": r.flapping, "flap_percent": r.flap_percent,
        "ack": r.ack_at.map(|at| json!({"at": at, "by": r.ack_by, "comment": r.ack_comment})),
        "in_maintenance": r.in_maintenance, "notify": r.notify,
        "interval_secs": r.interval_secs,
        "freshness_secs": crate::monitoring::freshness_secs(r.freshness_secs, r.interval_secs),
        "freshness_custom": r.freshness_secs,
        "stale_state": r.stale_state,
        "retired": r.retired_at.is_some(),
        "external": r.ext_type.as_ref().map(|t| json!({
            "type": t, "target": r.ext_target, "port": r.ext_port, "timeout_secs": r.ext_timeout_secs,
        })),
        "created_at": r.created_at,
    });
    if long {
        v["long_output"] = json!(r.long_output);
    }
    v
}

#[derive(Deserialize)]
pub struct ListQuery {
    host_id: Option<i64>,
    /// `1` = nur Probleme (WARNING, CRITICAL, UNKNOWN).
    problems: Option<u8>,
    category: Option<String>,
    q: Option<String>,
    /// `1` = auch nicht mehr gemeldete Agent-Checks.
    retired: Option<u8>,
}

/// GET /monitoring/services
pub async fn list(
    _: Authed<authz::p::MonitoringRead>,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    if q.q.as_ref().is_some_and(|s| s.len() > 200) {
        return Err(bad("Suche: höchstens 200 Zeichen"));
    }
    if q.category
        .as_deref()
        .is_some_and(|c| !matches!(c, "system" | "backup" | "reachability" | "other"))
    {
        return Err(bad("Kategorie: system, backup, reachability oder other"));
    }
    let set = Settings::load(&st.pool).await;
    let like = q.q.as_ref().filter(|s| !s.is_empty()).map(|s| {
        format!(
            "%{}%",
            s.replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        )
    });
    let rows: Vec<ServiceRow> = sqlx::query_as(&format!(
        "{SELECT_SERVICE} WHERE ($1::bigint IS NULL OR s.host_id = $1) \
           AND ($2::text IS NULL OR s.category = $2) \
           AND ($3 OR s.retired_at IS NULL) \
           AND ($4::text IS NULL OR s.name ILIKE $4 OR h.name ILIKE $4 OR s.output ILIKE $4) \
         ORDER BY CASE s.state WHEN 2 THEN 0 WHEN 3 THEN 1 WHEN 1 THEN 2 ELSE 3 END, h.name NULLS LAST, s.name \
         LIMIT 1000"
    ))
    .bind(q.host_id)
    .bind(q.category.as_deref())
    .bind(q.retired == Some(1))
    .bind(like.as_deref())
    .fetch_all(&st.pool)
    .await?;
    let count = |c: Option<i16>| rows.iter().filter(|r| r.state == c).count();
    let counts = json!({
        "total": rows.len(), "ok": count(Some(0)), "warning": count(Some(1)), "critical": count(Some(2)),
        "unknown": count(Some(3)), "pending": count(None),
        "acknowledged": rows.iter().filter(|r| r.ack_at.is_some()).count(),
    });
    let items: Vec<Value> = rows
        .iter()
        .filter(|r| q.problems != Some(1) || r.state.is_some_and(|s| s > 0))
        .map(|r| service_json(r, &set, false))
        .collect();
    Ok(Json(json!({ "items": items, "counts": counts })))
}

async fn load_service(st: &AppState, id: i64) -> ApiResult<ServiceRow> {
    sqlx::query_as(&format!("{SELECT_SERVICE} WHERE s.id = $1"))
        .bind(id)
        .fetch_optional(&st.pool)
        .await?
        .ok_or(ApiError::NotFound)
}

/// GET /monitoring/services/{id}: Service mit Langtext, Messreihen und betroffenen Wartungsfenstern.
pub async fn detail(
    _: Authed<authz::p::MonitoringRead>,
    State(st): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let r = load_service(&st, id).await?;
    let set = Settings::load(&st.pool).await;
    type MetricRow = (
        i64,
        String,
        String,
        Option<Value>,
        Option<Value>,
        Option<f64>,
        Option<f64>,
        Option<f64>,
        Option<DateTime<Utc>>,
    );
    let metrics: Vec<MetricRow> = sqlx::query_as(
        "SELECT id, label, unit, warn, crit, min_value, max_value, last_value, last_at FROM monitor_metrics \
         WHERE service_id = $1 ORDER BY id",
    )
    .bind(id)
    .fetch_all(&st.pool)
    .await?;
    let windows = maintenance_rows(&st, Some(r.id), r.host_id).await?;
    let mut v = service_json(&r, &set, true);
    v["metrics"] = metrics
        .into_iter()
        .map(|(id, label, unit, warn, crit, min, max, last, at)| {
            json!({"id": id, "label": label, "unit": unit, "warn": warn, "crit": crit, "min": min, "max": max,
                   "last_value": last, "last_at": at})
        })
        .collect();
    v["maintenance"] = windows;
    Ok(Json(v))
}

#[derive(Deserialize)]
pub struct ResultsQuery {
    limit: Option<i64>,
    /// Ergebnisse vor dieser ID (Blättern).
    before: Option<i64>,
}

/// GET /monitoring/services/{id}/results
pub async fn results(
    _: Authed<authz::p::MonitoringRead>,
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<ResultsQuery>,
) -> ApiResult<Json<Value>> {
    load_service(&st, id).await?;
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    type R = (i64, DateTime<Utc>, i16, String, String, Option<i32>, String);
    let rows: Vec<R> = sqlx::query_as(
        "SELECT id, at, state, state_type, output, duration_ms, source FROM monitor_results \
         WHERE service_id = $1 AND ($2::bigint IS NULL OR id < $2) ORDER BY at DESC, id DESC LIMIT $3",
    )
    .bind(id)
    .bind(q.before)
    .bind(limit)
    .fetch_all(&st.pool)
    .await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(id, at, s, t, out, d, src)| {
            json!({"id": id, "at": at, "state": s, "state_name": state_name(Some(s)), "state_type": t,
                   "output": out, "duration_ms": d, "source": src})
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
pub struct SeriesQuery {
    range: Option<String>,
}

/// GET /monitoring/metrics/{id}/series?range=24h
pub async fn series(
    _: Authed<authz::p::MonitoringRead>,
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<SeriesQuery>,
) -> ApiResult<Json<Value>> {
    let range = q.range.as_deref().unwrap_or("24h");
    let span = metrics::parse_range(range)
        .ok_or_else(|| bad("Zeitraum: 1h, 6h, 24h, 7d, 30d, 90d oder 365d"))?;
    let unit: Option<String> = sqlx::query_scalar("SELECT unit FROM monitor_metrics WHERE id = $1")
        .bind(id)
        .fetch_optional(&st.pool)
        .await?;
    let unit = unit.ok_or(ApiError::NotFound)?;
    let set = Settings::load(&st.pool).await;
    let (res, bucket, points) = metrics::series(&st.pool, id, span, &set, Utc::now()).await?;
    Ok(Json(json!({
        "metric_id": id, "unit": unit, "range": range, "resolution": res, "bucket_secs": bucket,
        "points": points.into_iter().map(|(t, a, mi, ma)| json!([t, a, mi, ma])).collect::<Vec<_>>(),
    })))
}

// ---------- Einrichten ----------

#[derive(Deserialize)]
pub struct NewService {
    kind: String,
    name: String,
    category: Option<String>,
    host_id: Option<i64>,
    notify: Option<bool>,
    max_attempts: Option<i64>,
    /// Passiv: Frist in Sekunden, nach der ein ausgebliebenes Ergebnis zählt.
    freshness_secs: Option<i64>,
    /// `critical` oder `unknown`.
    stale_state: Option<String>,
    /// Extern: `ping`, `tcp` oder `http`.
    ext_type: Option<String>,
    target: Option<String>,
    port: Option<i64>,
    interval_secs: Option<i64>,
    timeout_secs: Option<i64>,
}

fn parse_stale(s: Option<&str>, category: &str) -> ApiResult<i16> {
    match s {
        None if category == "backup" => Ok(2),
        None => Ok(3),
        Some("critical") => Ok(2),
        Some("unknown") => Ok(3),
        Some(_) => Err(bad("Bei Ausbleiben: critical oder unknown")),
    }
}

/// Prüft die Angaben eines externen Checks; IP-Literale werden sofort gegen die Freigaben geprüft (Namen bei jedem
/// Lauf nach der Auflösung).
fn check_external(
    st: &AppState,
    ext_type: &str,
    target: &str,
    port: Option<i64>,
    timeout: i64,
    interval: i64,
) -> ApiResult<Option<i32>> {
    if !external::INTERVAL_RANGE.contains(&interval) {
        return Err(bad("Intervall: 60 bis 86400 Sekunden"));
    }
    if !external::TIMEOUT_RANGE.contains(&timeout) {
        return Err(bad("Timeout: 1 bis 10 Sekunden"));
    }
    let policy = Policy::parse(&st.cfg.monitor_allowed_targets).map_err(bad)?;
    let literal_ok = |host: &str| -> ApiResult<()> {
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
            policy.check(host, ip).map_err(bad)?;
        }
        Ok(())
    };
    match ext_type {
        "http" => {
            let url = crate::notify::ssrf::parse_url(target, true).map_err(|e| bad(e.message()))?;
            literal_ok(url.host_str().unwrap_or_default())?;
            if port.is_some() {
                return Err(bad("HTTP: der Port gehört in die URL"));
            }
            Ok(None)
        }
        "tcp" | "ping" => {
            if !external::valid_host(target) {
                return Err(bad("Ziel: Hostname oder IP-Adresse"));
            }
            literal_ok(target)?;
            match (ext_type, port) {
                ("tcp", Some(p)) if (1..=65_535).contains(&p) => Ok(Some(p as i32)),
                ("tcp", _) => Err(bad("TCP: Port 1 bis 65535")),
                (_, None) => Ok(None),
                (_, Some(_)) => Err(bad("Ping hat keinen Port")),
            }
        }
        _ => Err(bad("Typ: ping, tcp oder http")),
    }
}

async fn host_exists(st: &AppState, id: Option<i64>) -> ApiResult<()> {
    if let Some(id) = id {
        let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM hosts WHERE id = $1)")
            .bind(id)
            .fetch_one(&st.pool)
            .await?;
        if !ok {
            return Err(bad("Host nicht gefunden"));
        }
    }
    Ok(())
}

/// POST /monitoring/services: passiven oder externen Check anlegen. Ein passiver Check bekommt einen eigenen Token,
/// der nur jetzt angezeigt wird.
pub async fn create(
    CsrfAuthed(admin, _): CsrfAuthed<authz::p::MonitoringWrite>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(b): Json<NewService>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if !intake::valid_name(&b.name) {
        return Err(bad("Name: 1–64 Zeichen aus A–Z, a–z, 0–9, '.', '_', '-'"));
    }
    host_exists(&st, b.host_id).await?;
    if b.max_attempts.is_some_and(|n| !(1..=10).contains(&n)) {
        return Err(bad("Fehlversuche: 1 bis 10"));
    }
    let category = b.category.clone().unwrap_or_else(|| {
        if b.kind == "external" {
            "reachability".into()
        } else {
            "backup".into()
        }
    });
    if !matches!(
        category.as_str(),
        "system" | "backup" | "reachability" | "other"
    ) {
        return Err(bad("Kategorie: system, backup, reachability oder other"));
    }
    let stale = parse_stale(b.stale_state.as_deref(), &category)?;
    let mut token: Option<String> = None;
    let res = match b.kind.as_str() {
        "passive" => {
            let fresh = b.freshness_secs.unwrap_or(26 * 3600);
            if !(60..=31_536_000).contains(&fresh) {
                return Err(bad("Frist: 1 Minute bis 365 Tage"));
            }
            let t = security::new_passive_token();
            let r = sqlx::query_scalar::<_, i64>(
                "INSERT INTO monitor_services (kind, host_id, name, category, max_attempts, interval_secs, \
                    freshness_secs, stale_state, notify, token_hash) \
                 VALUES ('passive', $1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
            )
            .bind(b.host_id)
            .bind(&b.name)
            .bind(&category)
            .bind(b.max_attempts.unwrap_or(1) as i16)
            .bind(fresh.clamp(30, 86_400) as i32)
            .bind(fresh as i32)
            .bind(stale)
            .bind(b.notify.unwrap_or(true))
            .bind(security::sha256(&t))
            .fetch_one(&st.pool)
            .await;
            token = Some(t);
            r
        }
        "external" => {
            let count: i64 =
                sqlx::query_scalar("SELECT count(*) FROM monitor_services WHERE kind = 'external'")
                    .fetch_one(&st.pool)
                    .await?;
            if count >= external::MAX_EXTERNAL {
                return Err(ApiError::Conflict(format!(
                    "Höchstens {} externe Checks",
                    external::MAX_EXTERNAL
                )));
            }
            let t = b.ext_type.as_deref().unwrap_or("");
            let target = b.target.as_deref().unwrap_or("").trim().to_owned();
            let interval = b.interval_secs.unwrap_or(300);
            let timeout = b.timeout_secs.unwrap_or(5);
            let port = check_external(&st, t, &target, b.port, timeout, interval)?;
            sqlx::query_scalar::<_, i64>(
                "INSERT INTO monitor_services (kind, host_id, name, category, max_attempts, interval_secs, \
                    stale_state, notify, ext_type, ext_target, ext_port, ext_timeout_secs, next_check_at) \
                 VALUES ('external', $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now()) RETURNING id",
            )
            .bind(b.host_id)
            .bind(&b.name)
            .bind(&category)
            .bind(b.max_attempts.map(|n| n as i16))
            .bind(interval as i32)
            .bind(stale)
            .bind(b.notify.unwrap_or(true))
            .bind(t)
            .bind(&target)
            .bind(port)
            .bind(timeout as i16)
            .fetch_one(&st.pool)
            .await
        }
        _ => {
            return Err(bad(
                "Art: passive oder external (Agent-Checks entstehen auf dem Host)",
            ))
        }
    };
    let id = match res {
        Ok(id) => id,
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err(ApiError::Conflict(
                "Ein Check mit diesem Namen existiert bereits".into(),
            ))
        }
        Err(e) => return Err(e.into()),
    };
    audit::record(
        &st.pool,
        Some(admin.id),
        &admin.username,
        "monitoring.service_created",
        Some(&b.name),
        Outcome::Ok,
        &ip,
    )
    .await;
    let r = load_service(&st, id).await?;
    let mut v = service_json(&r, &Settings::load(&st.pool).await, true);
    if let Some(t) = token {
        v["token"] = json!(t);
    }
    Ok((StatusCode::CREATED, Json(v)))
}

/// PATCH /monitoring/services/{id}: Bewertung ändern. Nur genannte Felder; `null` setzt auf den Standard zurück.
/// Bei Agent-Checks bestimmt die lokale Definition Intervall und Kategorie.
pub async fn update(
    CsrfAuthed(admin, _): CsrfAuthed<authz::p::MonitoringWrite>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(id): Path<i64>,
    Json(body): Json<Map<String, Value>>,
) -> ApiResult<Json<Value>> {
    let r = load_service(&st, id).await?;
    let agent = r.kind == "agent";
    let mut max_attempts = r.max_attempts;
    let mut freshness = r.freshness_secs;
    let mut stale = r.stale_state;
    let mut notify = r.notify;
    let mut category = r.category.clone();
    let mut host_id = r.host_id;
    let mut interval = r.interval_secs;
    let (mut target, mut port, mut timeout) =
        (r.ext_target.clone(), r.ext_port, r.ext_timeout_secs);
    for (k, v) in &body {
        match (k.as_str(), v) {
            ("max_attempts", Value::Null) => max_attempts = None,
            ("max_attempts", v) => {
                max_attempts = Some(
                    v.as_i64()
                        .filter(|n| (1..=10).contains(n))
                        .ok_or_else(|| bad("Fehlversuche: 1 bis 10"))? as i16,
                )
            }
            ("freshness_secs", Value::Null) if r.kind != "passive" => freshness = None,
            ("freshness_secs", v) if r.kind != "external" => {
                freshness = Some(
                    v.as_i64()
                        .filter(|n| (60..=31_536_000).contains(n))
                        .ok_or_else(|| bad("Frist: 1 Minute bis 365 Tage"))?
                        as i32,
                )
            }
            ("stale_state", v) => {
                stale = parse_stale(Some(v.as_str().unwrap_or("")), &category)?;
            }
            ("notify", Value::Bool(b)) => notify = *b,
            ("category", Value::String(c)) if !agent => {
                if !matches!(c.as_str(), "system" | "backup" | "reachability" | "other") {
                    return Err(bad("Kategorie: system, backup, reachability oder other"));
                }
                category = c.clone();
            }
            ("host_id", Value::Null) if !agent => host_id = None,
            ("host_id", v) if !agent => {
                let h = v.as_i64().ok_or_else(|| bad("host_id: Zahl oder null"))?;
                host_exists(&st, Some(h)).await?;
                host_id = Some(h);
            }
            ("interval_secs", v) if r.kind == "external" => {
                interval = v.as_i64().ok_or_else(|| bad("Intervall: Zahl"))? as i32
            }
            ("target", Value::String(t)) if r.kind == "external" => {
                target = Some(t.trim().to_owned())
            }
            ("port", Value::Null) if r.kind == "external" => port = None,
            ("port", v) if r.kind == "external" => {
                port = Some(v.as_i64().ok_or_else(|| bad("Port: Zahl"))? as i32)
            }
            ("timeout_secs", v) if r.kind == "external" => {
                timeout = Some(v.as_i64().ok_or_else(|| bad("Timeout: Zahl"))? as i16)
            }
            _ => return Err(bad(format!("Feld {k} ist hier nicht änderbar"))),
        }
    }
    if r.kind == "external" {
        port = check_external(
            &st,
            r.ext_type.as_deref().unwrap_or(""),
            target.as_deref().unwrap_or(""),
            port.map(i64::from),
            timeout.map_or(5, i64::from),
            i64::from(interval),
        )?;
    }
    sqlx::query(
        "UPDATE monitor_services SET max_attempts = $2, freshness_secs = $3, stale_state = $4, notify = $5, \
            category = $6, host_id = $7, interval_secs = $8, ext_target = $9, ext_port = $10, ext_timeout_secs = $11, \
            next_check_at = CASE WHEN kind = 'external' THEN now() ELSE next_check_at END \
         WHERE id = $1",
    )
    .bind(id)
    .bind(max_attempts)
    .bind(freshness)
    .bind(stale)
    .bind(notify)
    .bind(&category)
    .bind(host_id)
    .bind(interval)
    .bind(&target)
    .bind(port)
    .bind(timeout)
    .execute(&st.pool)
    .await?;
    audit::record(
        &st.pool,
        Some(admin.id),
        &admin.username,
        "monitoring.service_changed",
        Some(&r.name),
        Outcome::Ok,
        &ip,
    )
    .await;
    let r = load_service(&st, id).await?;
    Ok(Json(service_json(
        &r,
        &Settings::load(&st.pool).await,
        true,
    )))
}

/// DELETE /monitoring/services/{id}: Check samt Verlauf und Messwerten entfernen. Ein Agent-Check entsteht neu, solange
/// er in `checks.d` des Hosts steht.
pub async fn remove(
    CsrfAuthed(admin, _): CsrfAuthed<authz::p::MonitoringWrite>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let name: Option<String> =
        sqlx::query_scalar("DELETE FROM monitor_services WHERE id = $1 RETURNING name")
            .bind(id)
            .fetch_optional(&st.pool)
            .await?;
    let name = name.ok_or(ApiError::NotFound)?;
    audit::record(
        &st.pool,
        Some(admin.id),
        &admin.username,
        "monitoring.service_deleted",
        Some(&name),
        Outcome::Ok,
        &ip,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// POST /monitoring/services/{id}/token: neuer Token für einen passiven Check (der alte gilt sofort nicht mehr).
pub async fn rotate_token(
    CsrfAuthed(admin, _): CsrfAuthed<authz::p::MonitoringWrite>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let t = security::new_passive_token();
    let name: Option<String> = sqlx::query_scalar(
        "UPDATE monitor_services SET token_hash = $2 WHERE id = $1 AND kind = 'passive' RETURNING name",
    )
    .bind(id)
    .bind(security::sha256(&t))
    .fetch_optional(&st.pool)
    .await?;
    let name = name.ok_or(ApiError::NotFound)?;
    audit::record(
        &st.pool,
        Some(admin.id),
        &admin.username,
        "monitoring.token_rotated",
        Some(&name),
        Outcome::Ok,
        &ip,
    )
    .await;
    Ok(Json(json!({ "id": id, "token": t })))
}

// ---------- Betrieb: Bestätigen und Wartung ----------

#[derive(Deserialize)]
pub struct AckBody {
    #[serde(default)]
    comment: String,
}

fn clean_comment(s: &str) -> ApiResult<String> {
    if s.chars().count() > MAX_COMMENT || crate::routes::has_nul(s) {
        return Err(bad(format!("Kommentar: höchstens {MAX_COMMENT} Zeichen")));
    }
    Ok(nagios_plugin::sanitize(s.trim(), MAX_COMMENT).0)
}

/// POST /monitoring/services/{id}/ack: aktuelles hartes Problem bestätigen (keine Wiederholungen bis zum nächsten
/// harten Wechsel).
pub async fn ack(
    CsrfAuthed(admin, _): CsrfAuthed<authz::p::MonitoringOperate>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(id): Path<i64>,
    Json(b): Json<AckBody>,
) -> ApiResult<Json<Value>> {
    let comment = clean_comment(&b.comment)?;
    let r = load_service(&st, id).await?;
    if r.hard_state.is_none_or(|s| s == 0) {
        return Err(ApiError::Conflict("Kein Problem zu bestätigen".into()));
    }
    sqlx::query(
        "UPDATE monitor_services SET ack_at = now(), ack_by = $2, ack_comment = $3 WHERE id = $1",
    )
    .bind(id)
    .bind(&admin.username)
    .bind(&comment)
    .execute(&st.pool)
    .await?;
    audit::record(
        &st.pool,
        Some(admin.id),
        &admin.username,
        "monitoring.acknowledged",
        Some(&r.name),
        Outcome::Ok,
        &ip,
    )
    .await;
    let r = load_service(&st, id).await?;
    Ok(Json(service_json(
        &r,
        &Settings::load(&st.pool).await,
        true,
    )))
}

/// DELETE /monitoring/services/{id}/ack
pub async fn unack(
    CsrfAuthed(admin, _): CsrfAuthed<authz::p::MonitoringOperate>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let name: Option<String> = sqlx::query_scalar(
        "UPDATE monitor_services SET ack_at = NULL, ack_by = NULL, ack_comment = NULL WHERE id = $1 RETURNING name",
    )
    .bind(id)
    .fetch_optional(&st.pool)
    .await?;
    let name = name.ok_or(ApiError::NotFound)?;
    audit::record(
        &st.pool,
        Some(admin.id),
        &admin.username,
        "monitoring.ack_removed",
        Some(&name),
        Outcome::Ok,
        &ip,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Wartungsfenster, die einen Service (oder einen Host) betreffen oder, ohne Angabe, alle aktuellen und künftigen.
async fn maintenance_rows(
    st: &AppState,
    service_id: Option<i64>,
    host_id: Option<i64>,
) -> ApiResult<Value> {
    type M = (
        i64,
        Option<i64>,
        Option<i64>,
        Option<String>,
        Option<String>,
        DateTime<Utc>,
        DateTime<Utc>,
        String,
        String,
    );
    let rows: Vec<M> = sqlx::query_as(
        "SELECT m.id, m.host_id, m.service_id, h.name, s.name, m.starts_at, m.ends_at, m.comment, m.created_by \
         FROM monitor_maintenance m LEFT JOIN hosts h ON h.id = m.host_id \
         LEFT JOIN monitor_services s ON s.id = m.service_id \
         WHERE m.ends_at > now() - interval '7 days' \
           AND ($1::bigint IS NULL AND $2::bigint IS NULL \
                OR (m.host_id IS NULL AND m.service_id IS NULL) OR m.service_id = $1 OR m.host_id = $2) \
         ORDER BY m.starts_at DESC LIMIT 200",
    )
    .bind(service_id)
    .bind(host_id)
    .fetch_all(&st.pool)
    .await?;
    let now = Utc::now();
    Ok(rows
        .into_iter()
        .map(|(id, h, s, hn, sn, from, to, comment, by)| {
            json!({"id": id, "host_id": h, "service_id": s, "host": hn, "service": sn, "starts_at": from,
                   "ends_at": to, "comment": comment, "created_by": by,
                   "active": from <= now && to > now, "past": to <= now})
        })
        .collect())
}

#[derive(Deserialize)]
pub struct MaintenanceQuery {
    host_id: Option<i64>,
    service_id: Option<i64>,
}

/// GET /monitoring/maintenance
pub async fn maintenance_list(
    _: Authed<authz::p::MonitoringRead>,
    State(st): State<AppState>,
    Query(q): Query<MaintenanceQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(json!({
        "items": maintenance_rows(&st, q.service_id, q.host_id).await?,
    })))
}

#[derive(Deserialize)]
pub struct NewMaintenance {
    host_id: Option<i64>,
    service_id: Option<i64>,
    starts_at: Option<DateTime<Utc>>,
    ends_at: DateTime<Utc>,
    #[serde(default)]
    comment: String,
}

/// POST /monitoring/maintenance: Fenster für einen Service, einen Host oder (ohne beides) für alle Checks.
pub async fn maintenance_create(
    CsrfAuthed(admin, _): CsrfAuthed<authz::p::MonitoringOperate>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(b): Json<NewMaintenance>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let now = Utc::now();
    let from = b.starts_at.unwrap_or(now);
    if b.host_id.is_some() && b.service_id.is_some() {
        return Err(bad("Entweder Host oder Check, nicht beides"));
    }
    if b.ends_at <= from || b.ends_at <= now {
        return Err(bad("Ende muss nach dem Beginn und in der Zukunft liegen"));
    }
    if b.ends_at - from > Duration::days(MAX_MAINTENANCE_DAYS) || from > now + Duration::days(365) {
        return Err(bad(format!(
            "Höchstens {MAX_MAINTENANCE_DAYS} Tage, Beginn höchstens ein Jahr im Voraus"
        )));
    }
    let comment = clean_comment(&b.comment)?;
    host_exists(&st, b.host_id).await?;
    let target = if let Some(sid) = b.service_id {
        load_service(&st, sid).await?.name
    } else if let Some(h) = b.host_id {
        sqlx::query_scalar::<_, String>("SELECT name FROM hosts WHERE id = $1")
            .bind(h)
            .fetch_one(&st.pool)
            .await?
    } else {
        "alle Checks".into()
    };
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO monitor_maintenance (host_id, service_id, starts_at, ends_at, comment, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(b.host_id)
    .bind(b.service_id)
    .bind(from)
    .bind(b.ends_at)
    .bind(&comment)
    .bind(&admin.username)
    .fetch_one(&st.pool)
    .await?;
    audit::record(
        &st.pool,
        Some(admin.id),
        &admin.username,
        "monitoring.maintenance_created",
        Some(&target),
        Outcome::Ok,
        &ip,
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

/// DELETE /monitoring/maintenance/{id}
pub async fn maintenance_delete(
    CsrfAuthed(admin, _): CsrfAuthed<authz::p::MonitoringOperate>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let n = sqlx::query("DELETE FROM monitor_maintenance WHERE id = $1")
        .bind(id)
        .execute(&st.pool)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    audit::record(
        &st.pool,
        Some(admin.id),
        &admin.username,
        "monitoring.maintenance_deleted",
        None,
        Outcome::Ok,
        &ip,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- Backups ----------

/// GET /monitoring/backups: Checks der Kategorie „backup“ mit letztem Erfolg, Dauer, Größe und Verlauf.
/// Dauer und Größe kommen aus den Performance-Daten (Einheit s bzw. B; bevorzugt Labels wie `duration`, `size`),
/// die Dauer ersatzweise aus der Laufzeit des Plugins.
pub async fn backups(
    _: Authed<authz::p::MonitoringRead>,
    State(st): State<AppState>,
) -> ApiResult<Json<Value>> {
    let set = Settings::load(&st.pool).await;
    let rows: Vec<ServiceRow> = sqlx::query_as(&format!(
        "{SELECT_SERVICE} WHERE s.category = 'backup' AND s.retired_at IS NULL \
         ORDER BY CASE s.state WHEN 2 THEN 0 WHEN 3 THEN 1 WHEN 1 THEN 2 ELSE 3 END, h.name NULLS LAST, s.name"
    ))
    .fetch_all(&st.pool)
    .await?;
    let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
    let metrics: Vec<(i64, String, String, Option<f64>)> = sqlx::query_as(
        "SELECT service_id, label, unit, last_value FROM monitor_metrics WHERE service_id = ANY($1) ORDER BY id",
    )
    .bind(&ids)
    .fetch_all(&st.pool)
    .await?;
    let history: Vec<(i64, DateTime<Utc>, i16)> = sqlx::query_as(
        "SELECT service_id, at, state FROM (SELECT service_id, at, state, \
            row_number() OVER (PARTITION BY service_id ORDER BY at DESC) AS n FROM monitor_results \
            WHERE service_id = ANY($1)) x WHERE n <= 30 ORDER BY service_id, at",
    )
    .bind(&ids)
    .fetch_all(&st.pool)
    .await?;
    let pick = |sid: i64, unit: &str, words: &[&str]| -> Option<(String, f64)> {
        let cand: Vec<&(i64, String, String, Option<f64>)> = metrics
            .iter()
            .filter(|m| m.0 == sid && m.2 == unit && m.3.is_some())
            .collect();
        cand.iter()
            .find(|m| words.iter().any(|w| m.1.to_ascii_lowercase().contains(w)))
            .or_else(|| cand.first())
            .map(|m| (m.1.clone(), m.3.unwrap_or_default()))
    };
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            let mut v = service_json(r, &set, false);
            let duration = pick(r.id, "s", &["duration", "dauer", "time", "elapsed"]);
            v["backup"] = json!({
                "duration_secs": duration.as_ref().map(|d| d.1).or(r.duration_ms.map(|d| f64::from(d) / 1000.0)),
                "duration_label": duration.map(|d| d.0),
                "size_bytes": pick(r.id, "B", &["size", "bytes", "total", "added"]).map(|s| s.1),
                "expected_by": r.last_result_at.map(|t| t + Duration::seconds(
                    crate::monitoring::freshness_secs(r.freshness_secs, r.interval_secs))),
                "history": history.iter().filter(|h| h.0 == r.id)
                    .map(|h| json!({"at": h.1, "state": h.2})).collect::<Vec<_>>(),
            });
            v
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

// ---------- Einstellungen ----------

/// GET /monitoring/settings
pub async fn settings_get(
    _: Authed<authz::p::SettingsRead>,
    State(st): State<AppState>,
) -> ApiResult<Json<Value>> {
    let s = Settings::load(&st.pool).await;
    Ok(Json(json!({
        "settings": s,
        "defaults": Settings::default(),
        "allowed_targets": st.cfg.monitor_allowed_targets,
    })))
}

/// PUT /monitoring/settings
pub async fn settings_put(
    CsrfAuthed(admin, _): CsrfAuthed<authz::p::SettingsWrite>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(s): Json<Settings>,
) -> ApiResult<Json<Value>> {
    s.validate().map_err(bad)?;
    s.save(&st.pool).await?;
    audit::record(
        &st.pool,
        Some(admin.id),
        &admin.username,
        "monitoring.settings_changed",
        None,
        Outcome::Ok,
        &ip,
    )
    .await;
    Ok(Json(json!({ "settings": s })))
}
