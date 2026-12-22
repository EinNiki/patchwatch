use crate::authz::{Perm, Permission, Role};
use crate::error::ApiError;
use crate::security::{self, SESSION_COOKIE};
use crate::state::AppState;
use axum::body::HttpBody;
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::RequestExt;
use std::future::poll_fn;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;
use tokio::time::timeout;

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

/// The token of `Authorization: Bearer …`.
pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    value.strip_prefix("Bearer ")
}

/// Time to send a body, as long as the longest timeout of an agent. Without a limit a request could be kept open and still
/// be used after its token was revoked.
const BODY_TIME: Duration = Duration::from_secs(300);
/// Time to read the rest of a rejected request.
const DISCARD_TIME: Duration = Duration::from_secs(10);

/// Checks who is asking (`A`) before it reads the body (`B`), so nobody can fill the memory without access.
pub struct AuthFirst<A, B>(pub A, pub B);

impl<A, B> FromRequest<AppState> for AuthFirst<A, B>
where
    A: FromRequestParts<AppState> + Send,
    B: FromRequest<AppState>,
{
    type Rejection = Response;

    async fn from_request(req: Request, st: &AppState) -> Result<Self, Response> {
        let (mut parts, body) = req.into_parts();
        let who = A::from_request_parts(&mut parts, st)
            .await
            .map_err(IntoResponse::into_response);
        let req = Request::from_parts(parts, body);
        match who {
            Ok(who) => match timeout(BODY_TIME, B::from_request(req, st)).await {
                Ok(Ok(body)) => Ok(Self(who, body)),
                Ok(Err(e)) => Err(e.into_response()),
                Err(_) => Err(StatusCode::REQUEST_TIMEOUT.into_response()),
            },
            Err(answer) => {
                let _ = timeout(DISCARD_TIME, discard_body(req)).await;
                Err(answer)
            }
        }
    }
}

/// Reads the body piece by piece and keeps nothing. An agent reads the answer only after it has sent everything: if the
/// server hung up earlier, it would report a lost connection instead of its wrong token.
async fn discard_body(req: Request) {
    let mut body = req.into_limited_body();
    while let Some(Ok(_)) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {}
}

/// Darf der direkte Gegenüber `X-Forwarded-For` setzen? Mit Liste nur deren Adressen/Netze; ohne Liste nur lokale und
/// private Netze (dort stehen Web-Container und Reverse-Proxy). Wer den Server direkt aus dem Internet erreicht (Port für
/// die Agents), kann so keine fremde Adresse vortäuschen und die Anmeldesperre nicht umgehen.
pub fn peer_may_forward(peer: IpAddr, trusted: &[(IpAddr, u8)]) -> bool {
    let ip = peer.to_canonical();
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

/// Client-IP für Rate-Limits und Protokoll; hinter Proxy der letzte `X-Forwarded-For`-Eintrag. The same client always gets
/// the same text (no port, IPv4 never as `::ffff:…`).
pub fn client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trust_proxy: bool,
    trusted: &[(IpAddr, u8)],
) -> String {
    let forwarded = || {
        // The last line counts, too: HAProxy appends one of its own and leaves the line sent by the client as it is.
        let line = headers.get_all("x-forwarded-for").iter().next_back()?;
        let last = line.to_str().ok()?.rsplit(',').next()?.trim();
        let with_port = |_| last.parse().map(|a: SocketAddr| a.ip());
        last.parse::<IpAddr>().or_else(with_port).ok()
    };
    let may_forward = trust_proxy && peer.is_some_and(|p| peer_may_forward(p.ip(), trusted));
    let ip = may_forward.then(forwarded).flatten();
    ip.or(peer.map(|p| p.ip()))
        .map_or_else(|| "unknown".to_owned(), |ip| ip.to_canonical().to_string())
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
    use axum::body::{Body, Bytes};
    use std::convert::Infallible;
    use tokio::time::Instant;

    /// Clients with and without access.
    struct Known;
    struct Unknown;

    impl FromRequestParts<AppState> for Known {
        type Rejection = Infallible;
        async fn from_request_parts(_: &mut Parts, _: &AppState) -> Result<Self, Infallible> {
            Ok(Self)
        }
    }

    impl FromRequestParts<AppState> for Unknown {
        type Rejection = ApiError;
        async fn from_request_parts(_: &mut Parts, _: &AppState) -> Result<Self, ApiError> {
            Err(ApiError::Unauthorized)
        }
    }

    /// Sends a body that never ends. Returns the answer and after how many seconds it came.
    async fn endless<A: FromRequestParts<AppState> + Send>() -> (StatusCode, u64) {
        let pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1/unused").unwrap();
        let cfg = crate::config::Config::from_sources(None, &|_| None).unwrap();
        let st = AppState::new(pool, cfg).unwrap();
        let body = futures_util::stream::pending::<Result<Bytes, Infallible>>();
        let req = Request::new(Body::from_stream(body));
        let start = Instant::now();
        let answer = AuthFirst::<A, Bytes>::from_request(req, &st);
        let answer = timeout(Duration::from_secs(3600), answer).await;
        let Err(answer) = answer.expect("no answer within an hour") else {
            panic!("accepted without a complete body");
        };
        (answer.status(), start.elapsed().as_secs())
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_can_keep_a_request_open_by_never_finishing_its_body() {
        assert_eq!(endless::<Unknown>().await, (StatusCode::UNAUTHORIZED, 10));
        assert_eq!(endless::<Known>().await, (StatusCode::REQUEST_TIMEOUT, 300));
    }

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
    fn only_the_address_added_by_the_proxy_counts() {
        let seen = |lines: &[&str]| {
            let mut h = HeaderMap::new();
            for l in lines {
                h.append("x-forwarded-for", l.parse().unwrap());
            }
            client_ip(&h, Some("172.18.0.4:1234".parse().unwrap()), true, &[])
        };
        // HAProxy does not extend the line of the client, it appends one of its own.
        assert_eq!(seen(&["6.6.6.6", "198.51.100.7"]), "198.51.100.7");
        // Some proxies add the port. With it, every connection would look like a new client.
        assert_eq!(seen(&["198.51.100.7:4444"]), "198.51.100.7");
        assert_eq!(seen(&["[2001:db8::7]:4444"]), "2001:db8::7");
        // The same client always has the same text.
        assert_eq!(seen(&["::ffff:198.51.100.7"]), "198.51.100.7");
        assert_eq!(seen(&["2001:DB8:0::7"]), "2001:db8::7");
        // Not an address: the proxy itself counts.
        assert_eq!(seen(&["unknown"]), "172.18.0.4");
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
