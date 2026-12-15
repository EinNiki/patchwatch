//! Private Container-Registries: Zugangsdaten anlegen, auflisten (ohne Passwort) und löschen. Nur Administratoren.
//! Das Passwort wird verschlüsselt gespeichert (Registry-Host als Associated Data) und nur dem SBOM-Worker für den
//! einen Auftrag mitgegeben, dessen Image bei genau diesem Host liegt.
use crate::audit::{self, Outcome};
use crate::authz;
use crate::error::{ApiError, ApiResult};
use crate::extract::{Authed, ClientIp, CsrfAuthed};
use crate::notify::crypto;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const MAX_REGISTRIES: i64 = 50;

/// Verschlüsselungs-Kontext: ein Passwort lässt sich nicht für einen anderen Host entschlüsseln.
fn aad(host: &str) -> String {
    format!("registry:{host}")
}

/// Registry-Host wie in Image-Angaben (`registry.example.org`, `10.0.0.5:5000`): nur Kleinbuchstaben, Ziffern, `.`, `-`
/// und ein optionaler Port. Kein Pfad, keine Zugangsdaten, kein Schema.
pub fn valid_host(h: &str) -> bool {
    let (name, port) = match h.rsplit_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (h, None),
    };
    let port_ok = port.is_none_or(|p| {
        !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) && p != "0"
    });
    port_ok
        && (3..=128).contains(&h.len())
        && !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-'))
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.ends_with(|c: char| c.is_ascii_alphanumeric())
        && !name.contains("..")
}

#[derive(Serialize, sqlx::FromRow)]
pub struct RegistryView {
    id: i64,
    host: String,
    username: String,
    created_by: String,
    created_at: DateTime<Utc>,
}

pub async fn list(
    _: Authed<authz::p::RegistriesManage>,
    State(st): State<AppState>,
) -> ApiResult<Json<Vec<RegistryView>>> {
    let rows = sqlx::query_as(
        "SELECT id, host, username, created_by, created_at FROM registries ORDER BY host",
    )
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct NewRegistry {
    host: String,
    username: String,
    password: String,
}

pub async fn create(
    CsrfAuthed(admin, _): CsrfAuthed<authz::p::RegistriesManage>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(b): Json<NewRegistry>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let host = b.host.trim().to_lowercase();
    if !valid_host(&host) {
        return Err(ApiError::BadRequest(
            "Registry-Adresse ungültig (Beispiel: registry.example.org oder 10.0.0.5:5000, ohne https:// und ohne Pfad).".into(),
        ));
    }
    let user = b.username.trim();
    if user.is_empty() || user.len() > 128 || user.chars().any(char::is_control) {
        return Err(ApiError::BadRequest("Benutzername ungültig.".into()));
    }
    if b.password.is_empty() || b.password.len() > 1024 || b.password.chars().any(char::is_control)
    {
        return Err(ApiError::BadRequest("Passwort oder Token ungültig.".into()));
    }
    let key = st.cfg.secret_key.as_ref().ok_or_else(|| {
        ApiError::BadRequest("PATCHWATCH_SECRET_KEY ist nicht gesetzt, Zugangsdaten können nicht gespeichert werden.".into())
    })?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM registries")
        .fetch_one(&st.pool)
        .await?;
    if count >= MAX_REGISTRIES {
        return Err(ApiError::Conflict(format!(
            "Höchstens {MAX_REGISTRIES} Registries."
        )));
    }
    let secret = crypto::encrypt(key.bytes(), &aad(&host), &b.password)
        .map_err(|_| ApiError::BadRequest("Verschlüsselung fehlgeschlagen.".into()))?;
    let id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO registries (host, username, secret, created_by) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (host) DO NOTHING RETURNING id",
    )
    .bind(&host)
    .bind(user)
    .bind(&secret)
    .bind(&admin.username)
    .fetch_optional(&st.pool)
    .await?;
    let id = id.ok_or_else(|| {
        ApiError::Conflict(
            "Für diese Registry gibt es schon Zugangsdaten. Erst löschen, dann neu anlegen.".into(),
        )
    })?;
    audit::record(
        &st.pool,
        Some(admin.id),
        &admin.username,
        "registries.created",
        Some(&host),
        Outcome::Ok,
        &ip,
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

pub async fn delete(
    CsrfAuthed(admin, _): CsrfAuthed<authz::p::RegistriesManage>,
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let host: Option<String> =
        sqlx::query_scalar("DELETE FROM registries WHERE id = $1 RETURNING host")
            .bind(id)
            .fetch_optional(&st.pool)
            .await?;
    let host = host.ok_or(ApiError::NotFound)?;
    audit::record(
        &st.pool,
        Some(admin.id),
        &admin.username,
        "registries.deleted",
        Some(&host),
        Outcome::Ok,
        &ip,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Eingetragene Hosts (für die Prüfung, ob ein Image per SBOM-Worker erreichbar ist).
pub async fn hosts(pool: &sqlx::PgPool) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar("SELECT host FROM registries ORDER BY host")
        .fetch_all(pool)
        .await
}

/// Zugangsdaten für einen Auftrag: nur für genau den Host des Ziels; sonst `None`.
pub async fn credentials_for(st: &AppState, target: &str) -> Option<Value> {
    let host = crate::containers::reference::parse(target.rsplit_once('@')?.0)?.registry;
    let (user, secret): (String, Vec<u8>) =
        sqlx::query_as("SELECT username, secret FROM registries WHERE host = $1")
            .bind(&host)
            .fetch_optional(&st.pool)
            .await
            .ok()??;
    let key = st.cfg.secret_key.as_ref()?;
    let password = crypto::decrypt(key.bytes(), &aad(&host), &secret).ok()?;
    Some(json!({ "host": host, "username": user, "password": password }))
}

#[cfg(test)]
mod tests {
    use super::valid_host;

    #[test]
    fn hosts_are_plain_names_with_optional_port() {
        for ok in [
            "registry.example.org",
            "10.0.0.5:5000",
            "reg-1.lan",
            "localhost:5000",
        ] {
            assert!(valid_host(ok), "{ok}");
        }
        for bad in [
            "https://r.example.org",
            "r.example.org/path",
            "user@r.example.org",
            "R.example.org",
            "r..org",
            "-r.org",
            "r.org:",
            "r.org:0",
            "r.org:123456",
            "r org",
            "ab",
            "",
        ] {
            assert!(!valid_host(bad), "{bad}");
        }
    }
}
