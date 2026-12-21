//! Bereiche der Oberfläche ein- und ausschalten (Software, Monitoring).
//! Es werden nur Menüpunkte und Reiter ausgeblendet; Daten werden weiter erfasst und bewertet, damit ein
//! Wiedereinschalten sofort den aktuellen Stand zeigt.
use crate::audit::{self, Outcome};
use crate::authz::p::SettingsWrite;
use crate::error::ApiResult;
use crate::extract::{ClientIp, CsrfAuthed, SelfAdmin};
use crate::state::AppState;
use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};

const KEY: &str = "areas";

#[derive(Serialize, Deserialize, Clone, Copy)]
pub struct Areas {
    software: bool,
    monitoring: bool,
}

impl Default for Areas {
    fn default() -> Self {
        Self {
            software: true,
            monitoring: true,
        }
    }
}

async fn load(st: &AppState) -> Areas {
    let v: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
            .bind(KEY)
            .fetch_optional(&st.pool)
            .await
            .ok()
            .flatten();
    v.and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default()
}

/// GET /settings/areas — jedes angemeldete Konto (die Seitenleiste braucht es).
pub async fn get(_: SelfAdmin, State(st): State<AppState>) -> Json<Areas> {
    Json(load(&st).await)
}

/// PUT /settings/areas
pub async fn put(
    CsrfAuthed(admin, _): CsrfAuthed<SettingsWrite>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(b): Json<Areas>,
) -> ApiResult<Json<Areas>> {
    crate::schedule::set(&st.pool, KEY, &serde_json::to_value(b).unwrap_or_default()).await?;
    audit::record(
        &st.pool,
        Some(admin.id),
        &admin.username,
        "settings.areas_changed",
        None,
        Outcome::Ok,
        &ip,
    )
    .await;
    Ok(Json(b))
}
