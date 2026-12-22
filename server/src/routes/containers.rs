//! Docker-Container und Image-Versionen (nur Anzeige). Prüfungen bei den Registries macht der Worker im Hintergrund;
//! der Knopf „Jetzt prüfen“ stößt sie nur früher an. Es wird nie ein Image gezogen oder ein Container verändert.
use crate::authz;
use crate::containers::eval::Verdict;
use crate::containers::view::{self, ContainerView};
use crate::containers::worker::{self, Facts, Key};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Authed, CsrfAuthed};
use crate::schedule;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Mindestabstand zwischen zwei manuellen Prüfungen derselben Referenz.
const MIN_RECHECK: Duration = Duration::minutes(5);

/// Container eines Hosts mit Bewertung. Ohne aktivierte Docker-Erfassung (`docker: null`) gibt es keine Container.
pub async fn host_containers(
    user: Authed<authz::p::ContainersRead>,
    State(st): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    type Head = (
        Option<String>,
        Option<String>,
        Option<chrono::DateTime<Utc>>,
    );
    let head: Option<Head> = sqlx::query_as(
        "SELECT docker_state, docker_reason, docker_checked_at FROM hosts WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&st.pool)
    .await?;
    let (state, reason, checked) = head.ok_or(ApiError::NotFound)?;
    let mut items = view::load(&st.pool, Some(id), Utc::now()).await?;
    hide_findings(&mut items, user.0.can(authz::Permission::CvesRead));
    let outdated = items.iter().filter(|c| c.verdict.is_update()).count();
    Ok(Json(json!({
        "docker": state.map(|s| json!({"state": s, "reason": reason, "checked_at": checked})),
        "items": items,
        "outdated": outdated,
        "sbom_worker": crate::containers::sbom_jobs::worker_state(&st.pool, st.cfg.sbom_worker_token.is_some()).await?,
    })))
}

#[derive(Deserialize)]
pub struct OverviewQuery {
    q: Option<String>,
    /// `1` = nur Container mit neuerem Image oder neuer Version.
    update: Option<u8>,
    /// `1` = nur Container mit bekannten CVEs aus einem zugeordneten SBOM.
    cve: Option<u8>,
    /// `1` = nur laufende Container.
    running: Option<u8>,
    limit: Option<usize>,
    offset: Option<usize>,
}

/// Ohne `cves.read` bleiben die Funde aus dem SBOM verborgen (wie auf der Software-Seite).
fn hide_findings(items: &mut [ContainerView], visible: bool) {
    if !visible {
        for c in items {
            c.sbom = None;
            if let Some(j) = c.sbom_job.as_mut() {
                j.vulnerable = None;
            }
        }
    }
}

/// Alle Container aller Hosts (Probleme zuerst: CVEs, dann neuere Images, dann laufende), mit Zählern für die Köpfe der
/// Seite. Die Zähler gelten für die Suche, nicht für die Filter, damit die Knöpfe ihre Zahl behalten.
pub async fn overview(
    user: Authed<authz::p::ContainersRead>,
    State(st): State<AppState>,
    Query(q): Query<OverviewQuery>,
) -> ApiResult<Json<Value>> {
    let mut all = view::load(&st.pool, None, Utc::now()).await?;
    hide_findings(&mut all, user.0.can(authz::Permission::CvesRead));
    let needle =
        q.q.as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_lowercase);
    all.retain(|c| {
        needle.as_ref().is_none_or(|n| {
            [&c.image, &c.name, &c.host_name]
                .iter()
                .any(|f| f.to_lowercase().contains(n))
        })
    });
    let vulnerable = |c: &ContainerView| c.sbom.as_ref().is_some_and(|s| s.vulnerable > 0);
    let running = |c: &ContainerView| c.state == "running";
    let hosts: BTreeSet<i64> = all.iter().map(|c| c.host_id).collect();
    let counts = json!({
        "all": all.len(),
        "running": all.iter().filter(|c| running(c)).count(),
        "updates": all.iter().filter(|c| c.verdict.is_update()).count(),
        "vulnerable": all.iter().filter(|c| vulnerable(c)).count(),
        "without_sbom": all.iter().filter(|c| c.sbom.is_none()).count(),
        "hosts": hosts.len(),
    });
    all.retain(|c| {
        (q.update != Some(1) || c.verdict.is_update())
            && (q.cve != Some(1) || vulnerable(c))
            && (q.running != Some(1) || running(c))
    });
    all.sort_by_key(|c| {
        (
            std::cmp::Reverse(vulnerable(c)),
            std::cmp::Reverse(c.verdict.is_update()),
            std::cmp::Reverse(running(c)),
        )
    });
    let total = all.len();
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let items: Vec<ContainerView> = all
        .into_iter()
        .skip(q.offset.unwrap_or(0))
        .take(limit)
        .collect();
    let worker =
        crate::containers::sbom_jobs::worker_state(&st.pool, st.cfg.sbom_worker_token.is_some())
            .await?;
    let active_jobs = crate::containers::sbom_jobs::active(&st.pool).await?;
    Ok(Json(json!({
        "items": items,
        "total": total,
        "counts": counts,
        "sbom_worker": worker,
        "active_jobs": active_jobs,
    })))
}

#[derive(Deserialize)]
pub struct CheckBody {
    /// Nur die Images eines Hosts; ohne Angabe alle.
    host_id: Option<i64>,
}

/// Stößt die Prüfung der Image-Versionen jetzt an („angestoßen“; das Ergebnis kommt später). Je Referenz frühestens
/// alle 5 Minuten, insgesamt höchstens 6 Anstöße je Minute und Konto.
pub async fn check(
    CsrfAuthed(admin, _): CsrfAuthed<authz::p::ContainersCheck>,
    State(st): State<AppState>,
    Json(body): Json<CheckBody>,
) -> ApiResult<Json<Value>> {
    st.limiter.check(
        &format!("containers-check:{}", admin.username.to_lowercase()),
        6,
        std::time::Duration::from_secs(60),
    )?;
    let now = Utc::now();
    let all = view::load(&st.pool, body.host_id, now).await?;
    let facts = Facts::load(&st.pool).await?;
    let mut force: BTreeSet<Key> = BTreeSet::new();
    let mut recent = 0usize;
    for c in &all {
        let Some(key) = &c.key else { continue };
        if matches!(
            c.verdict,
            Verdict::Pinned
                | Verdict::Unsupported
                | Verdict::Incomparable
                | Verdict::NoLocalDigest
                | Verdict::NotPublic
        ) {
            continue;
        }
        if facts
            .base(key)
            .is_some_and(|(_, at)| at + MIN_RECHECK > now)
        {
            if !force.contains(key) {
                recent += 1;
            }
            continue;
        }
        force.insert(key.clone());
    }
    let started = force.len();
    if started > 0 {
        let pool = st.pool.clone();
        let regs = st.registries.clone();
        tokio::spawn(async move {
            let hours = schedule::container_interval_hours(&pool).await;
            let result = worker::run_due(
                &pool,
                &regs,
                Utc::now(),
                Duration::hours(hours),
                Some(&force),
            )
            .await;
            if let Err(e) = &result {
                tracing::warn!(error = %e, "Manuelle Image-Prüfung fehlgeschlagen");
            }
            // Live-Ereignis für die Oberfläche: „Wird geprüft“ endet, die Liste lädt neu. Nur Zustand und Anzahl, keine
            // Image-Namen (das Ereignis geht an alle angemeldeten Clients).
            if let Ok(mut conn) = pool.acquire().await {
                crate::live::publish(
                    &mut conn,
                    &json!({
                        "type": "container_check",
                        "state": if result.is_ok() { "done" } else { "failed" },
                        "count": started,
                    }),
                )
                .await;
            }
        });
    }
    Ok(Json(
        json!({ "started": started, "skipped_recent": recent }),
    ))
}
