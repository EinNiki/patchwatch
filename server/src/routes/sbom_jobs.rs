//! SBOM-Erzeugung für Docker-Images: Auftrag anlegen und Stand abfragen (Oberfläche), Aufträge abholen und Ergebnis
//! abgeben (SBOM-Worker mit Bearer-Token). Der Server führt nichts aus; er importiert nur das fertige SBOM.
use crate::audit::{self, Outcome};
use crate::authz;
use crate::containers::reference;
use crate::containers::sbom_jobs::{
    self as jobs, JobView, JOB_COLUMNS, MAX_JOBS_PER_HOUR, MAX_QUEUED, RUNNING_TIMEOUT,
};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Authed, ClientIp, CsrfAuthed};
use crate::routes::inventories::{self, Import};
use crate::security;
use crate::state::AppState;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{header, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

/// Größter Rumpf eines Ergebnisses (SBOM-Grenze plus Umschlag).
pub const MAX_RESULT_BODY: usize = crate::sbom::MAX_BODY + 64 * 1024;

#[derive(Deserialize)]
pub struct NewJob {
    host_id: i64,
    /// Containername wie in der Liste.
    name: String,
}

type ContainerRow = (
    String,
    Vec<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// POST /containers/sbom: Erzeugung anstoßen. Nur mit `containers.check` und `hosts.write` (das Ergebnis entsteht als
/// Inventar des Hosts), nie automatisch.
pub async fn create(
    CsrfAuthed(admin, _): CsrfAuthed<authz::p::ContainersCheck>,
    ClientIp(ip): ClientIp,
    State(st): State<AppState>,
    Json(b): Json<NewJob>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if !admin.can(authz::Permission::HostsWrite) {
        return Err(ApiError::Forbidden(
            "Für die SBOM-Erzeugung wird hosts.write benötigt (das Ergebnis wird als Inventar des Hosts gespeichert).",
        ));
    }
    if st.cfg.sbom_worker_token.is_none() {
        return Err(ApiError::Conflict(
            "Die SBOM-Erzeugung ist nicht eingerichtet (kein SBOM-Worker konfiguriert).".into(),
        ));
    }
    st.limiter
        .check(
            &format!("sbom-job:{}", admin.username.to_lowercase()),
            6,
            std::time::Duration::from_secs(60),
        )
        .map_err(|w| ApiError::TooManyRequests {
            retry_after_secs: w.as_secs().max(1),
        })?;
    let row: Option<ContainerRow> = sqlx::query_as(
        "SELECT c.image_ref, c.repo_digests, c.os, c.arch, c.variant FROM host_containers c \
         JOIN hosts h ON h.id = c.host_id WHERE c.host_id = $1 AND c.name = $2 AND h.docker_state = 'ok' \
         AND c.last_seen > now() - interval '7 days' AND c.last_seen >= h.docker_checked_at \
         ORDER BY c.last_seen DESC LIMIT 1",
    )
    .bind(b.host_id)
    .bind(&b.name)
    .fetch_optional(&st.pool)
    .await?;
    let (image_ref, digests, os, arch, variant) = row.ok_or(ApiError::NotFound)?;
    let target = jobs::target_for(
        &image_ref,
        &digests,
        os.as_deref(),
        arch.as_deref(),
        variant.as_deref(),
        &super::registries::hosts(&st.pool).await?,
    )
    .map_err(|why| ApiError::BadRequest(why.into()))?;
    debug_assert!(reference::parse(&image_ref).is_some());
    // Je Host und Image ein Auftrag zur selben Zeit.
    if let Some(active) = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM sbom_jobs WHERE host_id = $1 AND target = $2 AND status IN ('queued', 'running')",
    )
    .bind(b.host_id)
    .bind(&target.target)
    .fetch_optional(&st.pool)
    .await?
    {
        return Ok((StatusCode::OK, Json(json!({ "id": active, "existing": true }))));
    }
    let (queued, last_hour): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE status = 'queued'), count(*) FILTER (WHERE created_at > now() - interval '1 hour') \
         FROM sbom_jobs",
    )
    .fetch_one(&st.pool)
    .await?;
    if queued >= MAX_QUEUED {
        return Err(ApiError::Conflict(format!(
            "Es warten bereits {MAX_QUEUED} Aufträge."
        )));
    }
    if last_hour >= MAX_JOBS_PER_HOUR {
        return Err(ApiError::TooManyRequests {
            retry_after_secs: 600,
        });
    }
    let mut tx = st.pool.begin().await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO sbom_jobs (host_id, container_name, image_ref, target, platform, requested_by) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(b.host_id)
    .bind(&b.name)
    .bind(&image_ref)
    .bind(&target.target)
    .bind(&target.platform)
    .bind(&admin.username)
    .fetch_one(&mut *tx)
    .await?;
    crate::live::notify(&mut tx, "sbom_job", Some(b.host_id), None).await;
    tx.commit().await?;
    audit::record(
        &st.pool,
        Some(admin.id),
        &admin.username,
        "containers.sbom_requested",
        Some(&format!(
            "{}: {} ({})",
            b.name, target.target, target.platform
        )),
        Outcome::Ok,
        &ip,
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "id": id, "existing": false })),
    ))
}

/// GET /containers/sbom/{id}: Stand eines Auftrags (die Oberfläche fragt, solange das Fenster offen ist).
pub async fn get(
    user: Authed<authz::p::ContainersRead>,
    State(st): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    expire_stale(&st).await?;
    let job: Option<JobView> = sqlx::query_as(&format!(
        "SELECT {JOB_COLUMNS} FROM sbom_jobs WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(&st.pool)
    .await?;
    let mut job = job.ok_or(ApiError::NotFound)?;
    if !user.0.can(authz::Permission::CvesRead) {
        job.vulnerable = None;
    }
    let worker = jobs::worker_state(&st.pool, st.cfg.sbom_worker_token.is_some()).await?;
    Ok(Json(json!({ "job": job, "worker": worker })))
}

/// GET /containers/sbom: die letzten SBOM-Aufträge (neueste zuerst, höchstens 100) für die Auftragsübersicht,
/// mit Hostnamen und Zustand des Workers. Ohne `cves.read` ohne Zahl der verwundbaren Komponenten.
pub async fn list(
    user: Authed<authz::p::ContainersRead>,
    State(st): State<AppState>,
) -> ApiResult<Json<Value>> {
    expire_stale(&st).await?;
    let mut items: Vec<JobView> = sqlx::query_as(&format!(
        "SELECT {JOB_COLUMNS} FROM sbom_jobs ORDER BY id DESC LIMIT 100"
    ))
    .fetch_all(&st.pool)
    .await?;
    if !user.0.can(authz::Permission::CvesRead) {
        for j in &mut items {
            j.vulnerable = None;
        }
    }
    let hosts: Vec<(i64, String)> = sqlx::query_as("SELECT id, name FROM hosts")
        .fetch_all(&st.pool)
        .await?;
    let host_names: serde_json::Map<String, Value> = hosts
        .into_iter()
        .map(|(id, name)| (id.to_string(), Value::from(name)))
        .collect();
    let worker = jobs::worker_state(&st.pool, st.cfg.sbom_worker_token.is_some()).await?;
    Ok(Json(
        json!({ "items": items, "hosts": host_names, "worker": worker }),
    ))
}

/// Aufträge, deren Worker verschwunden ist, nicht ewig „läuft“ lassen.
async fn expire_stale(st: &AppState) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE sbom_jobs SET status = 'failed', error = 'Der SBOM-Worker hat nicht geantwortet (Zeitüberschreitung).', \
         finished_at = now() WHERE status = 'running' AND started_at < now() - make_interval(secs => $1)",
    )
    .bind(RUNNING_TIMEOUT.num_seconds() as f64)
    .execute(&st.pool)
    .await?;
    Ok(())
}

// ---------- SBOM-Worker (Bearer-Token) ----------

/// Bearer-Token des Workers. Ohne konfigurierten Token gibt es diese Schnittstelle nicht (404).
pub struct WorkerToken;

impl FromRequestParts<AppState> for WorkerToken {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, ApiError> {
        let want = st
            .cfg
            .sbom_worker_token
            .as_ref()
            .ok_or(ApiError::NotFound)?;
        let got = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(ApiError::Unauthorized)?;
        if security::ct_eq(got, want.expose()) {
            Ok(Self)
        } else {
            Err(ApiError::Unauthorized)
        }
    }
}

/// POST /sbom-worker/claim: nächsten Auftrag abholen (204, wenn keiner wartet). Jeder Aufruf gilt als Lebenszeichen.
pub async fn claim(
    _: WorkerToken,
    State(st): State<AppState>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    sqlx::query(
        "INSERT INTO sbom_worker_seen (id, seen_at) VALUES (1, now()) ON CONFLICT (id) DO UPDATE SET seen_at = now()",
    )
    .execute(&st.pool)
    .await?;
    expire_stale(&st).await?;
    let mut tx = st.pool.begin().await?;
    let job: Option<(i64, i64, String, String)> = sqlx::query_as(
        "UPDATE sbom_jobs SET status = 'running', started_at = now(), step = 'Image wird bei der Registry gelesen' \
         WHERE id = (SELECT id FROM sbom_jobs WHERE status = 'queued' ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1) \
         RETURNING id, host_id, target, platform",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some((id, host_id, target, platform)) = job else {
        return Ok((StatusCode::NO_CONTENT, Json(Value::Null)));
    };
    crate::live::notify(&mut tx, "sbom_job", Some(host_id), None).await;
    tx.commit().await?;
    // Zugangsdaten nur für genau den Host dieses Auftrags (und nur, wenn ein Schlüssel eingerichtet ist).
    let registry = super::registries::credentials_for(&st, &target).await;
    Ok((
        StatusCode::OK,
        Json(json!({ "id": id, "target": target, "platform": platform, "registry": registry })),
    ))
}

#[derive(Deserialize)]
pub struct JobResult {
    ok: bool,
    /// Kurzer Klartext bei Misserfolg (wird gekürzt und bereinigt).
    error: Option<String>,
    sbom: Option<Value>,
}

/// Kürzt und bereinigt eine Fehlermeldung des Workers (keine Steuerzeichen, höchstens 300 Zeichen).
fn clean_error(e: &str) -> String {
    let t: String = e
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(300)
        .collect();
    if t.trim().is_empty() {
        "Unbekannter Fehler beim Erzeugen.".into()
    } else {
        t
    }
}

async fn set_step(st: &AppState, id: i64, host_id: i64, step: &str) {
    if let Ok(mut tx) = st.pool.begin().await {
        let _ = sqlx::query("UPDATE sbom_jobs SET step = $2 WHERE id = $1")
            .bind(id)
            .bind(step)
            .execute(&mut *tx)
            .await;
        crate::live::notify(&mut tx, "sbom_job", Some(host_id), None).await;
        let _ = tx.commit().await;
    }
}

async fn fail(st: &AppState, id: i64, host_id: i64, error: &str) {
    if let Ok(mut tx) = st.pool.begin().await {
        let _ = sqlx::query(
            "UPDATE sbom_jobs SET status = 'failed', error = $2, finished_at = now() WHERE id = $1",
        )
        .bind(id)
        .bind(clean_error(error))
        .execute(&mut *tx)
        .await;
        crate::live::notify(&mut tx, "sbom_job", Some(host_id), None).await;
        let _ = tx.commit().await;
    }
}

/// POST /sbom-worker/{id}/result: Ergebnis abgeben. Der Server antwortet sofort; Import und Prüfung bei OSV laufen danach.
pub async fn result(
    _: WorkerToken,
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Json(r): Json<JobResult>,
) -> ApiResult<StatusCode> {
    let job: Option<(i64, String, String, String, String)> = sqlx::query_as(
        "SELECT host_id, target, image_ref, container_name, status FROM sbom_jobs WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&st.pool)
    .await?;
    let (host_id, target, image_ref, _name, status) = job.ok_or(ApiError::NotFound)?;
    if status != "running" {
        return Err(ApiError::Conflict("Der Auftrag läuft nicht (mehr).".into()));
    }
    let sbom = match (r.ok, r.sbom) {
        (true, Some(s)) => s,
        (_, _) => {
            fail(&st, id, host_id, r.error.as_deref().unwrap_or("")).await;
            return Ok(StatusCode::ACCEPTED);
        }
    };
    tokio::spawn(async move {
        set_step(&st, id, host_id, "SBOM wird importiert").await;
        let key = jobs::inventory_key(&target);
        let input = Import {
            label: image_ref.clone(),
            kind: "container".into(),
            identity: Some(target.clone()),
            sbom,
        };
        if let Err(e) = inventories::store(&st, host_id, &key, input).await {
            let why = match e {
                ApiError::BadRequest(m) | ApiError::Conflict(m) => m,
                _ => "Import fehlgeschlagen.".into(),
            };
            fail(&st, id, host_id, &why).await;
            return;
        }
        let inv: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM software_inventories WHERE host_id = $1 AND inventory_key = $2",
        )
        .bind(host_id)
        .bind(&key)
        .fetch_optional(&st.pool)
        .await
        .ok()
        .flatten();
        let Some(inv) = inv else {
            fail(&st, id, host_id, "Das Inventar wurde nicht gefunden.").await;
            return;
        };
        set_step(&st, id, host_id, "Pakete werden bei OSV geprüft").await;
        // Ohne aktive OSV-Quelle bleibt das SBOM importiert; die Prüfung lässt sich später nachholen.
        let note = match crate::software_scan::scan(&st, inv).await {
            Ok(Json(v)) if v["ok"] == json!(true) => None,
            Ok(Json(v)) => Some(
                v["error"]
                    .as_str()
                    .unwrap_or("OSV-Prüfung unvollständig.")
                    .to_owned(),
            ),
            Err(ApiError::BadRequest(m) | ApiError::Conflict(m)) => Some(m),
            Err(_) => Some("OSV-Prüfung fehlgeschlagen.".into()),
        };
        let counts: Option<(i64, i64)> = sqlx::query_as(
            "SELECT count(*), count(*) FILTER (WHERE assessment = 'vulnerable') FROM software_components WHERE inventory_id = $1",
        )
        .bind(inv)
        .fetch_optional(&st.pool)
        .await
        .ok()
        .flatten();
        let (components, vulnerable) = counts.unwrap_or((0, 0));
        if let Ok(mut tx) = st.pool.begin().await {
            let _ = sqlx::query(
                "UPDATE sbom_jobs SET status = 'done', step = $2, error = $3, finished_at = now(), inventory_id = $4, \
                 components = $5, vulnerable = $6 WHERE id = $1",
            )
            .bind(id)
            .bind(if note.is_some() { "Fertig, OSV-Prüfung offen" } else { "Fertig" })
            .bind(note.as_deref().map(clean_error))
            .bind(inv)
            .bind(components as i32)
            .bind(vulnerable as i32)
            .execute(&mut *tx)
            .await;
            crate::live::notify(&mut tx, "sbom_job", Some(host_id), None).await;
            let _ = tx.commit().await;
        }
    });
    Ok(StatusCode::ACCEPTED)
}
