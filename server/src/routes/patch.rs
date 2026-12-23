//! Patch management: jobs for hosts with the write agent (`patchwatch-agent-write`).
//!
//! The server cannot switch a host to writing. It learns from the write agent what the file on the host allows, and passes
//! on nothing but one of the fixed actions and package names (Windows: IDs of winget). A job is handed out once: whatever happened to it, a change to
//! a host is never repeated on its own.
use super::agent::AgentHost;
use super::users::{reauth_any, Proof};
use crate::audit;
use crate::authz;
use crate::error::{ApiError, ApiResult};
use crate::extract::{Authed, ClientIp, CsrfAuthed};
use crate::live;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgExecutor;

/// The agent sends at most 64 KiB of output; escaped as JSON it can become several times as long.
pub const MAX_RESULT_BODY: usize = 512 * 1024;
const MAX_OUTPUT_CHARS: usize = 64 * 1024;
const MAX_PACKAGES: usize = 50;
const ACTIONS: [&str; 5] = [
    "refresh",
    "upgrade_security",
    "upgrade_all",
    "install",
    "remove",
];

const COLUMNS: &str =
    "id, host_id, action, packages, status, requested_by, created_at, started_at, finished_at, \
    exit_code, reason, detail";

#[derive(Serialize, sqlx::FromRow)]
pub struct JobRow {
    id: i64,
    host_id: i64,
    action: String,
    packages: Vec<String>,
    status: String,
    requested_by: String,
    created_at: DateTime<Utc>,
    started_at: Option<DateTime<Utc>>,
    finished_at: Option<DateTime<Utc>>,
    exit_code: Option<i32>,
    reason: Option<String>,
    detail: Option<String>,
}

/// Closes jobs nobody works on any more: not fetched within a day (a host coming back after a week must not start it), or
/// without a result for longer than the agent's unit may run (two hours).
async fn expire(db: impl PgExecutor<'_>) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE patch_jobs SET finished_at = now(), \
            status = CASE status WHEN 'queued' THEN 'canceled' ELSE 'lost' END, \
            reason = CASE status WHEN 'queued' THEN 'expired' ELSE 'no_result' END \
         WHERE (status = 'queued' AND created_at < now() - interval '1 day') \
            OR (status = 'running' AND started_at < now() - interval '3 hours')",
    )
    .execute(db)
    .await?;
    Ok(())
}

/// GET /hosts/{id}/patch-jobs: what the host accepts and its latest jobs (without their output).
pub async fn list(
    _: Authed<authz::p::HostsRead>,
    State(st): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let (allow, seen_at): (Option<Vec<String>>, Option<DateTime<Utc>>) =
        sqlx::query_as("SELECT patch_actions, patch_seen_at FROM hosts WHERE id = $1")
            .bind(id)
            .fetch_optional(&st.pool)
            .await?
            .ok_or(ApiError::NotFound)?;
    expire(&st.pool).await?;
    let items: Vec<JobRow> = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM patch_jobs WHERE host_id = $1 ORDER BY id DESC LIMIT 20"
    ))
    .bind(id)
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(
        json!({ "allow": allow, "seen_at": seen_at, "items": items }),
    ))
}

/// GET /patch-jobs/{id}: one job with the end of its output.
pub async fn get(
    _: Authed<authz::p::HostsRead>,
    State(st): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    #[derive(Serialize, sqlx::FromRow)]
    struct WithOutput {
        #[serde(flatten)]
        #[sqlx(flatten)]
        job: JobRow,
        output: Option<String>,
    }
    let job: WithOutput = sqlx::query_as(&format!(
        "SELECT {COLUMNS}, output FROM patch_jobs WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(&st.pool)
    .await?
    .ok_or(ApiError::NotFound)?;
    Ok(Json(json!(job)))
}

#[derive(Deserialize)]
pub struct NewJob {
    action: String,
    #[serde(default)]
    packages: Vec<String>,
    #[serde(flatten)]
    proof: Proof,
}

impl NewJob {
    fn check(&mut self, windows: bool) -> Result<(), &'static str> {
        if !ACTIONS.contains(&self.action.as_str()) {
            return Err("Unbekannte Aktion");
        }
        if !matches!(self.action.as_str(), "install" | "remove") {
            return if self.packages.is_empty() {
                Ok(())
            } else {
                Err("Diese Aktion nimmt keine Paketnamen an")
            };
        }
        self.packages.sort_unstable();
        self.packages.dedup();
        if self.packages.is_empty() || self.packages.len() > MAX_PACKAGES {
            return Err("Bitte 1 bis 50 Pakete angeben");
        }
        if windows {
            if !self.packages.iter().all(|p| debversion::valid_winget_id(p)) {
                return Err(
                    "Ungültige Paket-ID (gemeint ist die ID von winget, zum Beispiel 7zip.7zip)",
                );
            }
        } else if !self.packages.iter().all(|p| debversion::valid_package(p)) {
            return Err("Ungültiger Paketname (erlaubt sind Kleinbuchstaben, Ziffern und + - .)");
        }
        Ok(())
    }
}

/// POST /hosts/{id}/patch-jobs: order a change. Everything but looking for updates has to be
/// confirmed with the own password, a passkey or the code of the authenticator app.
pub async fn create(
    CsrfAuthed(me, _): CsrfAuthed<authz::p::HostsPatch>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(id): Path<i64>,
    Json(mut b): Json<NewJob>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let os: Option<String> = sqlx::query_scalar("SELECT os_id FROM hosts WHERE id = $1")
        .bind(id)
        .fetch_optional(&st.pool)
        .await?
        .ok_or(ApiError::NotFound)?;
    b.check(os.as_deref() == Some("windows"))
        .map_err(|why| ApiError::BadRequest(why.into()))?;
    if b.action != "refresh" {
        reauth_any(&st, &me, &b.proof).await?;
    }
    let mut tx = st.pool.begin().await?;
    // Locked: the host may be switching back to read-only right now.
    let (name, allow): (String, Option<Vec<String>>) =
        sqlx::query_as("SELECT name, patch_actions FROM hosts WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(ApiError::NotFound)?;
    let Some(allow) = allow else {
        return Err(ApiError::Conflict(
            "Dieser Host ist nur lesend angebunden (Read-only-Agent).".into(),
        ));
    };
    if !allow.contains(&b.action) {
        return Err(ApiError::Conflict(
            "Der Host erlaubt diese Aktion nicht (write.toml auf dem Host).".into(),
        ));
    }
    expire(&mut *tx).await?;
    let job: Option<i64> = sqlx::query_scalar(
        "INSERT INTO patch_jobs (host_id, action, packages, requested_by) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (host_id) WHERE status IN ('queued', 'running') DO NOTHING RETURNING id",
    )
    .bind(id)
    .bind(&b.action)
    .bind(&b.packages)
    .bind(&me.username)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(job) = job else {
        return Err(ApiError::Conflict(
            "Für diesen Host ist bereits ein Auftrag offen.".into(),
        ));
    };
    live::notify(&mut tx, "patch_job", Some(id), None).await;
    tx.commit().await?;
    let target = format!("{name}: {} {}", b.action, b.packages.join(" "));
    audit::done(
        &st.pool,
        &me,
        "hosts.patch_requested",
        Some(target.trim_end()),
        &ip,
    )
    .await;
    Ok((StatusCode::ACCEPTED, Json(json!({ "id": job }))))
}

/// DELETE /patch-jobs/{id}: withdraw a job its host has not fetched yet.
pub async fn cancel(
    CsrfAuthed(me, _): CsrfAuthed<authz::p::HostsPatch>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    let canceled: Option<(i64, String, String)> = sqlx::query_as(
        "UPDATE patch_jobs j SET status = 'canceled', finished_at = now() FROM hosts h \
         WHERE j.id = $1 AND j.status = 'queued' AND h.id = j.host_id RETURNING h.id, h.name, j.action",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((host, name, action)) = canceled else {
        let known: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM patch_jobs WHERE id = $1)")
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        return Err(if known {
            ApiError::Conflict("Der Auftrag läuft bereits oder ist beendet.".into())
        } else {
            ApiError::NotFound
        });
    };
    live::notify(&mut tx, "patch_job", Some(host), None).await;
    tx.commit().await?;
    let target = format!("{name}: {action}");
    audit::done(&st.pool, &me, "hosts.patch_canceled", Some(&target), &ip).await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- Write agent (bearer token of the host) ----------

#[derive(Deserialize)]
pub struct Offer {
    allow: Vec<String>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct Order {
    id: i64,
    action: String,
    packages: Vec<String>,
}

/// POST /agent/patch/next: the write agent says what it accepts and gets the waiting job. An empty list signs it off: the
/// host is read-only again.
pub async fn next(
    AgentHost(host): AgentHost<600>,
    State(st): State<AppState>,
    Json(offer): Json<Offer>,
) -> ApiResult<Json<Value>> {
    let allow: Vec<&str> = ACTIONS
        .into_iter()
        .filter(|a| offer.allow.iter().any(|o| o == a))
        .collect();
    let allow = (!allow.is_empty()).then_some(allow);
    let mut tx = st.pool.begin().await?;
    let changed: bool = sqlx::query_scalar(
        "WITH old AS (SELECT id, patch_actions FROM hosts WHERE id = $1 FOR UPDATE) \
         UPDATE hosts h SET patch_actions = $2, patch_seen_at = now() FROM old WHERE h.id = old.id \
         RETURNING old.patch_actions IS DISTINCT FROM h.patch_actions",
    )
    .bind(host)
    .bind(&allow)
    .fetch_one(&mut *tx)
    .await?;
    expire(&mut *tx).await?;
    // The agent hands over its result before it asks again: a job still running here never reached it.
    let closed = if allow.is_some() {
        "UPDATE patch_jobs SET status = 'lost', reason = 'no_result', finished_at = now() \
         WHERE host_id = $1 AND status = 'running'"
    } else {
        "UPDATE patch_jobs SET status = 'canceled', reason = 'write_mode_off', finished_at = now() \
         WHERE host_id = $1 AND status = 'queued'"
    };
    let closed = sqlx::query(closed).bind(host).execute(&mut *tx).await?;
    let job: Option<Order> = match allow {
        Some(_) => {
            sqlx::query_as(
                "UPDATE patch_jobs SET status = 'running', started_at = now() \
                 WHERE host_id = $1 AND status = 'queued' RETURNING id, action, packages",
            )
            .bind(host)
            .fetch_optional(&mut *tx)
            .await?
        }
        None => None,
    };
    if changed || closed.rows_affected() > 0 || job.is_some() {
        live::notify(&mut tx, "patch_job", Some(host), None).await;
    }
    tx.commit().await?;
    Ok(Json(json!({ "job": job })))
}

#[derive(Deserialize)]
pub struct Finished {
    ok: bool,
    exit_code: Option<i32>,
    reason: Option<String>,
    detail: Option<String>,
    #[serde(default)]
    output: String,
}

fn clean(text: &str, max: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .take(max)
        .collect()
}

/// POST /agent/patch/{id}/result: how a job ended. Afterwards the agent is asked for a report, so that the list of open
/// updates is right again.
pub async fn result(
    AgentHost(host): AgentHost<600>,
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Json(r): Json<Finished>,
) -> ApiResult<StatusCode> {
    let key = |k: &str| k.len() <= 40 && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    if !r.reason.as_deref().is_none_or(key) {
        return Err(ApiError::BadRequest("reason ungültig".into()));
    }
    let mut tx = st.pool.begin().await?;
    // The host first, as everywhere here: two requests must not wait for each other.
    sqlx::query("SELECT 1 FROM hosts WHERE id = $1 FOR UPDATE")
        .bind(host)
        .execute(&mut *tx)
        .await?;
    // A late result is better than none, so a lost job takes it as well.
    let taken = sqlx::query(
        "UPDATE patch_jobs SET status = CASE WHEN $3 THEN 'done' ELSE 'failed' END, finished_at = now(), \
            exit_code = $4, reason = $5, detail = $6, output = $7 \
         WHERE id = $1 AND host_id = $2 AND status IN ('running', 'lost')",
    )
    .bind(id)
    .bind(host)
    .bind(r.ok)
    .bind(r.exit_code)
    .bind(&r.reason)
    .bind(r.detail.as_deref().map(|d| clean(d, 300)))
    .bind(clean(&r.output, MAX_OUTPUT_CHARS))
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if taken == 0 {
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM patch_jobs WHERE id = $1 AND host_id = $2)",
        )
        .bind(id)
        .bind(host)
        .fetch_one(&mut *tx)
        .await?;
        return Err(if known {
            ApiError::Conflict("Der Auftrag ist bereits abgeschlossen.".into())
        } else {
            ApiError::NotFound
        });
    }
    sqlx::query(
        "UPDATE hosts SET report_requested_at = now(), report_dispatched_at = NULL WHERE id = $1",
    )
    .bind(host)
    .execute(&mut *tx)
    .await?;
    live::notify(&mut tx, "patch_job", Some(host), None).await;
    live::notify(&mut tx, "report_requested", Some(host), None).await;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
