use crate::authz::{Perm, Permission, Role};
use crate::error::ApiError;
use crate::security::{self, SESSION_COOKIE};
use crate::state::AppState;
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, Method};
use std::marker::PhantomData;
use std::net::SocketAddr;

/// Angemeldeter, aktiver Benutzer (gültige Session). Rolle und Status werden bei jeder Anfrage aus der Datenbank gelesen.
pub struct Admin {
    pub id: i64,
    pub username: String,
    pub role: Role,
    /// Wirksame Rechte (Vorlage der Rolle oder eigene Auswahl), bei jeder Anfrage aus der Datenbank gelesen.
    pub permissions: Vec<Permission>,
    pub csrf_token: String,
    pub session_hash: Vec<u8>,
    /// Beginn der Sitzung (für "frische Anmeldung" bei OIDC-Konten).
    pub session_created: chrono::DateTime<chrono::Utc>,
    pub auth_kind: String,
    /// Bekanntes oder erzeugtes Start-Passwort: nur Passwortwechsel und Abmelden erlaubt.
    pub must_change_password: bool,
}

impl Admin {
    pub fn can(&self, p: Permission) -> bool {
        self.permissions.contains(&p)
    }
}

/// Wie [`Admin`], aber auch für Konten, die ihr Passwort noch ändern müssen. Nur für `me`, Abmelden und den
/// Passwortwechsel selbst; alle anderen Endpunkte nehmen `Authed<P>` und lehnen solche Konten ab.
pub struct PendingAdmin(pub Admin);

/// [`PendingAdmin`] mit CSRF-Prüfung.
pub struct PendingCsrfAdmin(pub Admin);

/// Angemeldet mit dem Recht `P` (Lesen). Der einzige Weg zu Datenrouten: ohne Recht 403, ohne Anmeldung 401.
pub struct Authed<P: Perm>(pub Admin, pub PhantomData<P>);

/// Wie [`Authed`] mit CSRF-Prüfung für verändernde Aufrufe.
pub struct CsrfAuthed<P: Perm>(pub Admin, pub PhantomData<P>);

/// Angemeldet, nur das eigene Konto betreffend (Profilbild): kein weiteres Recht nötig, aber aktiv und Passwort geändert.
pub struct SelfAdmin(pub Admin);

/// [`SelfAdmin`] mit CSRF-Prüfung.
pub struct SelfCsrfAdmin(pub Admin);

/// Spalten der Sitzungsabfrage (siehe `load_admin`).
type SessionRow = (
    i64,
    String,
    String,
    String,
    chrono::DateTime<chrono::Utc>,
    String,
    bool,
    Option<Vec<String>>,
);

async fn load_admin(parts: &Parts, state: &AppState) -> Result<Admin, ApiError> {
    let cookie = parts
        .headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| security::cookie_value(c, SESSION_COOKIE))
        .ok_or(ApiError::Unauthorized)?;
    let hash = security::sha256(cookie);
    let row: Option<SessionRow> = sqlx::query_as(
        "SELECT a.id, a.username, a.role, s.csrf_token, s.created_at, a.auth_kind, a.must_change_password, a.permissions \
         FROM sessions s JOIN admin_users a ON a.id = s.admin_id \
         WHERE s.id_hash = $1 AND s.expires_at > now() AND a.status = 'active' AND a.deleted_at IS NULL",
    )
    .bind(&hash)
    .fetch_optional(&state.pool)
    .await?;
    // Zuletzt aktiv (für die Sitzungsübersicht), höchstens einmal pro Minute geschrieben.
    sqlx::query("UPDATE sessions SET last_seen_at = now() WHERE id_hash = $1 AND last_seen_at < now() - interval '1 minute'")
        .bind(&hash)
        .execute(&state.pool)
        .await?;
    let (id, username, role, csrf_token, session_created, auth_kind, must_change_password, stored) =
        row.ok_or(ApiError::Unauthorized)?;
    // Unbekannte Rolle (kann die Prüfregel der Datenbank nicht liefern) gilt als nicht angemeldet.
    let role = Role::parse(&role).ok_or(ApiError::Unauthorized)?;
    let permissions = crate::authz::effective(role, stored.as_deref());
    Ok(Admin {
        id,
        username,
        role,
        permissions,
        csrf_token,
        session_hash: hash,
        session_created,
        auth_kind,
        must_change_password,
    })
}

async fn active(parts: &Parts, state: &AppState) -> Result<Admin, ApiError> {
    let admin = load_admin(parts, state).await?;
    if admin.must_change_password {
        return Err(ApiError::PasswordChangeRequired);
    }
    Ok(admin)
}

fn require(admin: &Admin, p: Permission) -> Result<(), ApiError> {
    if admin.can(p) {
        Ok(())
    } else {
        Err(ApiError::Forbidden("Dafür fehlt dir die Berechtigung"))
    }
}

impl<P: Perm> FromRequestParts<AppState> for Authed<P> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let admin = active(parts, state).await?;
        require(&admin, P::PERMISSION)?;
        Ok(Self(admin, PhantomData))
    }
}

impl<P: Perm> FromRequestParts<AppState> for CsrfAuthed<P> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let admin = active(parts, state).await?;
        check_csrf(parts, &admin)?;
        require(&admin, P::PERMISSION)?;
        Ok(Self(admin, PhantomData))
    }
}

impl FromRequestParts<AppState> for SelfAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        Ok(Self(active(parts, state).await?))
    }
}

impl FromRequestParts<AppState> for SelfCsrfAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let admin = active(parts, state).await?;
        check_csrf(parts, &admin)?;
        Ok(Self(admin))
    }
}

impl FromRequestParts<AppState> for PendingAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        Ok(PendingAdmin(load_admin(parts, state).await?))
    }
}

fn check_csrf(parts: &Parts, admin: &Admin) -> Result<(), ApiError> {
    if !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS) {
        let sent = parts
            .headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !security::ct_eq(sent, &admin.csrf_token) {
            return Err(ApiError::Forbidden("CSRF-Token fehlt oder ist ungültig"));
        }
    }
    Ok(())
}

impl FromRequestParts<AppState> for PendingCsrfAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let admin = load_admin(parts, state).await?;
        check_csrf(parts, &admin)?;
        Ok(PendingCsrfAdmin(admin))
    }
}

/// Client-IP für Rate-Limits; hinter Proxy der letzte `X-Forwarded-For`-Eintrag.
/// Darf der direkte Gegenüber `X-Forwarded-For` setzen? Mit Liste nur deren Adressen/Netze; ohne Liste nur lokale und
/// private Netze (dort stehen Web-Container und Reverse-Proxy). Wer den Server direkt aus dem Internet erreicht (Port für
/// die Agents), kann so keine fremde Adresse vortäuschen und die Anmeldesperre nicht umgehen.
pub fn peer_may_forward(peer: std::net::IpAddr, trusted: &[(std::net::IpAddr, u8)]) -> bool {
    use std::net::IpAddr;
    let ip = crate::monitoring::external::canonical(peer);
    if trusted.is_empty() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
            IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
        };
    }
    trusted
        .iter()
        .any(|(net, bits)| crate::monitoring::external::in_net(ip, *net, *bits))
}

pub fn client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trust_proxy: bool,
    trusted: &[(std::net::IpAddr, u8)],
) -> String {
    if trust_proxy && peer.is_some_and(|p| peer_may_forward(p.ip(), trusted)) {
        if let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return ip.to_owned();
        }
    }
    peer.map_or_else(|| "unknown".to_owned(), |p| p.ip().to_string())
}

pub struct ClientIp(pub String);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0);
        Ok(ClientIp(client_ip(
            &parts.headers,
            peer,
            state.cfg.trust_proxy,
            &state.cfg.trusted_proxies,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_header_only_when_trusted() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "6.6.6.6, 10.0.0.7".parse().unwrap());
        // Direkter Gegenüber im privaten Netz (Web-Container, Reverse-Proxy): letzte Adresse der Kette gilt.
        let proxy: SocketAddr = "172.18.0.4:1234".parse().unwrap();
        assert_eq!(client_ip(&h, Some(proxy), false, &[]), "172.18.0.4");
        assert_eq!(client_ip(&h, Some(proxy), true, &[]), "10.0.0.7");
        assert_eq!(client_ip(&HeaderMap::new(), None, true, &[]), "unknown");
    }

    #[test]
    fn forwarded_header_from_public_peer_is_ignored() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "10.9.9.9".parse().unwrap());
        // Direkt aus dem Internet: die Kopfzeile ist frei wählbar und zählt nicht.
        let direct: SocketAddr = "198.51.100.7:4444".parse().unwrap();
        assert_eq!(client_ip(&h, Some(direct), true, &[]), "198.51.100.7");
        // Mit ausdrücklicher Liste gelten nur deren Absender, auch keine privaten Netze mehr.
        let lan: SocketAddr = "192.168.1.50:4444".parse().unwrap();
        let list = [("10.0.0.5".parse().unwrap(), 32)];
        assert_eq!(client_ip(&h, Some(lan), true, &list), "192.168.1.50");
        let proxy: SocketAddr = "10.0.0.5:80".parse().unwrap();
        assert_eq!(client_ip(&h, Some(proxy), true, &list), "10.9.9.9");
    }
}
