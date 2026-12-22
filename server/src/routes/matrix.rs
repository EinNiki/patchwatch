use crate::authz;
use crate::cve::reeval;
use crate::error::{ApiError, ApiResult};
use crate::extract::Authed;
use crate::routes::cves::valid_cve_id;
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::Value;
use std::collections::HashMap;

const MAX_HOSTS: usize = 500;
const MAX_CVES: usize = 200;

#[derive(Deserialize)]
pub struct MatrixQuery {
    /// Kommagetrennte CVE-IDs; ohne Angabe die Watchlist.
    cves: Option<String>,
    /// Kommagetrennte Host-IDs; ohne Angabe alle Hosts.
    hosts: Option<String>,
}

#[derive(Serialize)]
struct Matrix<'a> {
    hosts: &'a [Host],
    cves: &'a [String],
    cells: Vec<Cell<'a>>,
}

#[derive(Serialize, sqlx::FromRow)]
struct Host {
    id: i64,
    name: String,
    status: String,
}

/// The cells borrow what they show: a full matrix has 100,000 of them.
#[derive(Serialize)]
struct Cell<'a> {
    host_id: i64,
    cve_id: &'a str,
    status: &'a str,
    reason: &'a str,
    computed_at: Option<DateTime<Utc>>,
    sources: Sources<'a>,
    /// `true`, wenn die Zelle ad hoc berechnet wurde (noch kein gespeicherter Status).
    live: bool,
    /// Manuelle Prüfung für den aktuellen Kernel des Hosts.
    manual_review: Option<&'a Review>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Sources<'a> {
    Stored(&'a RawValue),
    Live(&'a [Value]),
}

#[derive(sqlx::FromRow)]
struct Stored {
    host_id: i64,
    cve_id: String,
    status: String,
    reason: String,
    computed_at: DateTime<Utc>,
    /// Passed on as text, see `tests/answer_memory.rs`.
    sources: sqlx::types::Json<Box<RawValue>>,
}

#[derive(Serialize, sqlx::FromRow)]
struct Review {
    #[serde(skip)]
    host_id: i64,
    #[serde(skip)]
    cve_id: String,
    reviewed_at: DateTime<Utc>,
    reviewed_by: String,
}

/// Zellen für die Matrix-Ansicht. Fehlende Bewertungen werden als `unknown` geliefert, nie als grün.
pub async fn matrix(
    _: Authed<authz::p::HostsRead>,
    State(st): State<AppState>,
    Query(q): Query<MatrixQuery>,
) -> ApiResult<Response> {
    let cve_ids: Vec<String> = match q.cves.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => s.split(',').map(|x| x.trim().to_owned()).collect(),
        None => {
            sqlx::query_scalar("SELECT cve_id FROM cve_watchlist ORDER BY cve_id")
                .fetch_all(&st.pool)
                .await?
        }
    };
    if cve_ids.len() > MAX_CVES || !cve_ids.iter().all(|c| valid_cve_id(c)) {
        return Err(ApiError::BadRequest(format!(
            "cves: höchstens {MAX_CVES} gültige CVE-IDs"
        )));
    }
    let host_filter: Option<Vec<i64>> = match q.hosts.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => Some(
            s.split(',')
                .map(|x| x.trim().parse::<i64>())
                .collect::<Result<_, _>>()
                .map_err(|_| {
                    ApiError::BadRequest("hosts: kommagetrennte Zahlen erwartet".into())
                })?,
        ),
        None => None,
    };
    if host_filter.as_ref().is_some_and(|h| h.len() > MAX_HOSTS) {
        return Err(ApiError::BadRequest(format!(
            "hosts: höchstens {MAX_HOSTS}"
        )));
    }

    let hosts: Vec<Host> = sqlx::query_as(
        "SELECT id, name, status FROM hosts WHERE ($1::bigint[] IS NULL OR id = ANY($1)) ORDER BY name LIMIT 500",
    )
    .bind(&host_filter)
    .fetch_all(&st.pool)
    .await?;
    let host_ids: Vec<i64> = hosts.iter().map(|h| h.id).collect();

    let stored: Vec<Stored> = sqlx::query_as(
        "SELECT host_id, cve_id, status, reason, computed_at, sources FROM host_cve_status \
         WHERE host_id = ANY($1) AND cve_id = ANY($2)",
    )
    .bind(&host_ids)
    .bind(&cve_ids)
    .fetch_all(&st.pool)
    .await?;
    let stored: HashMap<(i64, &str), &Stored> = stored
        .iter()
        .map(|s| ((s.host_id, s.cve_id.as_str()), s))
        .collect();

    // Nicht gespeicherte Zellen (CVE ohne Handlungsbezug, z. B. "behoben") live berechnen.
    let missing_hosts: Vec<i64> = host_ids
        .iter()
        .copied()
        .filter(|h| cve_ids.iter().any(|c| !stored.contains_key(&(*h, c))))
        .collect();
    let live = reeval::evaluate_live(&st.pool, &missing_hosts, &cve_ids).await?;

    // Manuelle Prüfungen gelten nur, solange der Host denselben Kernel läuft.
    let reviews: Vec<Review> = sqlx::query_as(
        "SELECT m.host_id, m.cve_id, m.reviewed_at, m.reviewed_by FROM manual_reviews m \
         JOIN hosts h ON h.id = m.host_id AND h.running_kernel = m.kernel_version \
         WHERE m.host_id = ANY($1) AND m.cve_id = ANY($2)",
    )
    .bind(&host_ids)
    .bind(&cve_ids)
    .fetch_all(&st.pool)
    .await?;
    let reviews: HashMap<(i64, &str), &Review> = reviews
        .iter()
        .map(|r| ((r.host_id, r.cve_id.as_str()), r))
        .collect();

    let now = Utc::now();
    let mut cells = Vec::with_capacity(hosts.len() * cve_ids.len());
    for &host_id in &host_ids {
        for cve_id in &cve_ids {
            let manual_review = reviews.get(&(host_id, cve_id)).copied();
            let cell = if let Some(s) = stored.get(&(host_id, cve_id)) {
                Cell {
                    host_id,
                    cve_id,
                    status: &s.status,
                    reason: &s.reason,
                    computed_at: Some(s.computed_at),
                    sources: Sources::Stored(&s.sources),
                    live: false,
                    manual_review,
                }
            } else if let Some(v) = live.get(&(host_id, cve_id.clone())) {
                Cell {
                    host_id,
                    cve_id,
                    status: v.status.as_str(),
                    reason: &v.reason,
                    computed_at: Some(now),
                    sources: Sources::Live(&v.sources),
                    live: true,
                    manual_review,
                }
            } else {
                Cell {
                    host_id,
                    cve_id,
                    status: "unknown",
                    reason: "Noch nicht bewertet: keine Daten für diesen Host und diese CVE.",
                    computed_at: None,
                    sources: Sources::Live(&[]),
                    live: false,
                    manual_review,
                }
            };
            cells.push(cell);
        }
    }
    let matrix = Matrix {
        hosts: &hosts,
        cves: &cve_ids,
        cells,
    };
    Ok(Json(matrix).into_response())
}
