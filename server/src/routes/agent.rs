//! Agent-seitige Endpunkte: Token-Authentifizierung und Check-in.
//!
//! Der Check-in beantwortet ausschließlich die Frage "Report jetzt senden?". Der Server schickt dem
//! Agent bewusst nie Befehle, Pfade oder Skripte. Paketaufträge für den Write-Agent: `routes/patch.rs`.

use crate::audit::{self, Outcome};
use crate::error::{ApiError, ApiResult};
use crate::extract::{bearer, ClientIp};
use crate::security;
use crate::state::AppState;
use axum::extract::{FromRequestParts, MatchedPath, Query, State};
use axum::http::request::Parts;
use axum::Json;
use serde_json::{json, Value};
use std::time::Duration;

/// Eine Anfrage gilt als verloren, wenn der Agent nach "ja" 10 Minuten keinen Report liefert.
pub const DISPATCH_RETRY_MINUTES: i32 = 10;

/// The host a bearer token belongs to (the database knows only its hash). `PER_MINUTE` limits the requests of a client
/// address to this endpoint; failed attempts have a limit of their own on top.
pub struct AgentHost<const PER_MINUTE: u32>(pub i64);

impl<const PER_MINUTE: u32> FromRequestParts<AppState> for AgentHost<PER_MINUTE> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, ApiError> {
        let Ok(ClientIp(ip)) = ClientIp::from_request_parts(parts, st).await;
        // Every endpoint counts for itself, e.g. `/api/v1/agent/inventories/{key}`.
        let route = parts
            .extensions
            .get::<MatchedPath>()
            .map_or("", MatchedPath::as_str);
        st.limiter
            .check_ip(route, &ip, PER_MINUTE, Duration::from_secs(60))?;
        let token = bearer(&parts.headers).filter(|t| !t.is_empty() && t.len() <= 200);
        let host = match token {
            Some(t) => {
                sqlx::query_scalar("SELECT id FROM hosts WHERE token_hash = $1")
                    .bind(security::sha256(t))
                    .fetch_optional(&st.pool)
                    .await?
            }
            None => None,
        };
        if let Some(id) = host {
            return Ok(Self(id));
        }
        st.limiter
            .check_ip(&format!("{route}-bad"), &ip, 20, Duration::from_secs(600))?;
        // An agent with an old token asks again and again: one entry per address and hour is enough.
        let first = st
            .limiter
            .check_ip("agent-login-audit", &ip, 1, Duration::from_secs(3600));
        if first.is_ok() {
            audit::record(
                &st.pool,
                None,
                "agent",
                "agent.login_failed",
                None,
                Outcome::Denied,
                &ip,
            )
            .await;
        }
        Err(ApiError::Unauthorized)
    }
}

/// Längste Wartezeit eines Check-ins (Long-Poll); der Agent fragt danach sofort erneut.
const MAX_WAIT_SECS: u64 = 55;

#[derive(serde::Deserialize)]
pub struct CheckinQuery {
    /// Sekunden, die der Server auf eine Anforderung wartet, bevor er „nein“ antwortet (0 = sofort).
    wait: Option<u64>,
}

/// Atomar: meldet, ob ein Report gewünscht ist, und markiert ihn als ausgeliefert.
/// Aktualisiert `last_checkin_at`.
async fn dispatch(st: &AppState, host_id: i64) -> ApiResult<bool> {
    let mut tx = st.pool.begin().await?;
    let requested: (bool,) = sqlx::query_as(
        "WITH old AS ( \
            SELECT id, (report_requested_at IS NOT NULL AND ( \
                report_dispatched_at IS NULL OR report_dispatched_at < report_requested_at \
                OR report_dispatched_at < now() - make_interval(mins => $2))) AS want \
            FROM hosts WHERE id = $1 FOR UPDATE) \
         UPDATE hosts h SET last_checkin_at = now(), \
            report_dispatched_at = CASE WHEN old.want THEN now() ELSE h.report_dispatched_at END \
         FROM old WHERE h.id = old.id RETURNING old.want",
    )
    .bind(host_id)
    .bind(DISPATCH_RETRY_MINUTES)
    .fetch_one(&mut *tx)
    .await?;
    crate::live::notify(&mut tx, "checkin", Some(host_id), None).await;
    tx.commit().await?;
    Ok(requested.0)
}

/// Leichte Abfrage ohne Schreibzugriff: liegt eine auslieferbare Anforderung vor?
async fn wanted(st: &AppState, host_id: i64) -> ApiResult<bool> {
    let w: Option<bool> = sqlx::query_scalar(
        "SELECT report_requested_at IS NOT NULL AND (report_dispatched_at IS NULL \
            OR report_dispatched_at < report_requested_at \
            OR report_dispatched_at < now() - make_interval(mins => $2)) FROM hosts WHERE id = $1",
    )
    .bind(host_id)
    .bind(DISPATCH_RETRY_MINUTES)
    .fetch_optional(&st.pool)
    .await?
    .flatten();
    Ok(w.unwrap_or(false))
}

/// POST /api/v1/agent/checkin[?wait=N]: aktualisiert `last_checkin_at` und meldet, ob ein Report gewünscht ist.
/// "Ja" gibt es genau einmal je Anfrage (atomar), danach erst wieder nach `DISPATCH_RETRY_MINUTES`,
/// falls der Report ausbleibt. Mit `wait` hält der Server die Anfrage bis zu N Sekunden offen und antwortet sofort,
/// sobald in der UI „Jetzt aktualisieren“ gedrückt wird (Long-Poll). Der Request-Body wird nicht gelesen.
pub async fn checkin(
    AgentHost(host_id): AgentHost<600>,
    State(st): State<AppState>,
    Query(q): Query<CheckinQuery>,
) -> ApiResult<Json<Value>> {
    // Zuerst abonnieren: eine Anforderung zwischen Prüfung und Warten geht so nicht verloren.
    let mut events = st.live.subscribe();
    let mut requested = dispatch(&st, host_id).await?;
    let wait = q.wait.unwrap_or(0).min(MAX_WAIT_SECS);
    // Long-Poll nur mit freiem globalem Platz; sonst sofort antworten (der Agent fragt ohnehin regelmäßig nach).
    // Je Host wartet höchstens eine Anfrage: eine neue löst die alte ab (z. B. nach Verbindungsabbruch des Agents).
    let slot = if wait > 0 && !requested {
        st.checkin_slots.clone().try_acquire_owned().ok()
    } else {
        None
    };
    let waiter = slot.as_ref().map(|_| Waiter::register(&st, host_id));
    let deadline = tokio::time::Instant::now()
        + std::time::Duration::from_secs(if slot.is_some() { wait } else { 0 });
    while !requested && tokio::time::Instant::now() < deadline {
        if waiter.as_ref().is_some_and(|w| !w.is_current()) {
            break; // von einer neueren Anfrage desselben Hosts abgelöst
        }
        // Auf ein Live-Ereignis warten, spätestens nach 2 s erneut nachsehen (falls kein Listener läuft).
        let nap = std::time::Duration::from_secs(2).min(deadline - tokio::time::Instant::now());
        let _ = tokio::time::timeout(nap, events.recv()).await;
        if waiter.as_ref().is_some_and(|w| !w.is_current()) {
            break;
        }
        if wanted(&st, host_id).await? {
            requested = dispatch(&st, host_id).await?;
        }
    }
    Ok(Json(json!({ "report_requested": requested })))
}

/// Eintrag "dieser Host wartet" mit Laufnummer; die jüngste Anfrage eines Hosts ist die gültige.
struct Waiter {
    map: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<i64, u64>>>,
    host_id: i64,
    generation: u64,
}

static NEXT_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl Waiter {
    fn register(st: &AppState, host_id: i64) -> Self {
        let generation = NEXT_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        st.checkin_waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(host_id, generation);
        Self {
            map: st.checkin_waiters.clone(),
            host_id,
            generation,
        }
    }

    fn is_current(&self) -> bool {
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&self.host_id)
            == Some(&self.generation)
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        let mut m = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if m.get(&self.host_id) == Some(&self.generation) {
            m.remove(&self.host_id);
        }
    }
}
