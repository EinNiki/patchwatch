mod agent;
mod areas;
mod auth;
mod containers;
pub mod cves;
mod feeds;
mod grafana;
mod health;
pub mod hosts;
pub mod inventories;
mod ldap;
mod live;
mod matrix;
pub(crate) mod mfa;
mod monitoring;
mod notifications;
mod oidc;
mod packages;
mod passkey;
mod patch;
pub mod registries;
mod report;
mod sbom_jobs;
pub mod settings;
pub mod software;
pub(crate) mod users;

use crate::extract::ClientIp;
use crate::state::AppState;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::Router;
use std::time::Duration;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::error::ApiError;
pub use cves::valid_cve_id;

/// Largest body of a request; the few routes that need more have a limit of their own.
const MAX_BODY: usize = 64 * 1024;
/// Time until a request is answered, including its body. As long as the longest timeout of an agent.
const MAX_TIME: Duration = Duration::from_secs(300);

/// Allgemeines Limit je Client-IP für die ganze API.
async fn api_rate_limit(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    st.limiter
        .check_ip("api", &ip, 600, Duration::from_secs(60))?;
    Ok(next.run(req).await)
}

pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route(
            "/report",
            post(report::post_report).layer(DefaultBodyLimit::max(report::MAX_BODY)),
        )
        .route("/agent/checkin", post(agent::checkin))
        .route("/agent/patch/next", post(patch::next))
        .route(
            "/agent/patch/{id}/result",
            post(patch::result).layer(DefaultBodyLimit::max(patch::MAX_RESULT_BODY)),
        )
        .route(
            "/hosts/{id}/patch-jobs",
            get(patch::list).post(patch::create),
        )
        .route("/patch-jobs/{id}", get(patch::get).delete(patch::cancel))
        .route(
            "/agent/checks",
            post(monitoring::agent_checks).layer(DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        .route("/passive", post(monitoring::passive))
        .route(
            "/monitoring/services",
            get(monitoring::list).post(monitoring::create),
        )
        .route(
            "/monitoring/services/{id}",
            get(monitoring::detail)
                .patch(monitoring::update)
                .delete(monitoring::remove),
        )
        .route(
            "/monitoring/services/{id}/results",
            get(monitoring::results),
        )
        .route(
            "/monitoring/services/{id}/token",
            post(monitoring::rotate_token),
        )
        .route(
            "/monitoring/services/{id}/ack",
            post(monitoring::ack).delete(monitoring::unack),
        )
        .route("/monitoring/metrics/{id}/series", get(monitoring::series))
        .route("/auth/grafana", get(grafana::auth))
        .route(
            "/monitoring/grafana",
            get(grafana::grafana_get).put(grafana::grafana_put),
        )
        .route(
            "/grafana/prom/api/v1/status/buildinfo",
            get(grafana::buildinfo),
        )
        .route("/grafana/prom/api/v1/labels", get(grafana::labels))
        .route(
            "/grafana/prom/api/v1/label/{name}/values",
            get(grafana::label_values),
        )
        .route("/grafana/prom/api/v1/series", get(grafana::series_list))
        .route("/grafana/prom/api/v1/metadata", get(grafana::metadata))
        .route("/grafana/prom/api/v1/query", get(grafana::query))
        .route(
            "/grafana/prom/api/v1/query_range",
            get(grafana::query_range),
        )
        .route(
            "/monitoring/maintenance",
            get(monitoring::maintenance_list).post(monitoring::maintenance_create),
        )
        .route(
            "/monitoring/maintenance/{id}",
            axum::routing::delete(monitoring::maintenance_delete),
        )
        .route(
            "/monitoring/settings",
            get(monitoring::settings_get).put(monitoring::settings_put),
        )
        .route("/auth/login", post(auth::login))
        .route("/auth/login/mfa", post(mfa::login_mfa))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/2fa", get(mfa::status))
        .route("/auth/2fa/setup", post(mfa::setup))
        .route("/auth/2fa/enable", post(mfa::enable))
        .route("/auth/2fa/disable", post(mfa::disable))
        .route("/auth/sessions", get(mfa::sessions))
        .route("/auth/sessions/revoke-all", post(mfa::revoke_all))
        .route("/auth/sessions/{id}", axum::routing::delete(mfa::revoke))
        .route("/auth/me", get(auth::me))
        .route("/auth/providers", get(oidc::providers))
        .route("/auth/oidc/login", get(oidc::login))
        .route("/auth/oidc/callback", get(oidc::callback))
        .route("/auth/password", post(auth::change_password))
        .route("/auth/profile", axum::routing::put(auth::profile_put))
        .route("/auth/passkey/login/start", post(passkey::login_start))
        .route("/auth/passkey/login/finish", post(passkey::login_finish))
        .route("/auth/passkey/confirm/start", post(passkey::confirm_start))
        .route("/auth/passkeys", get(passkey::list))
        .route(
            "/auth/passkeys/register/start",
            post(passkey::register_start),
        )
        .route(
            "/auth/passkeys/register/finish",
            post(passkey::register_finish),
        )
        .route(
            "/auth/passkeys/{id}",
            axum::routing::delete(passkey::remove),
        )
        .route("/auth/password-login", put(passkey::set_password_login))
        .route(
            "/auth/avatar",
            get(auth::avatar_get)
                .put(auth::avatar_put)
                .delete(auth::avatar_delete)
                .layer(DefaultBodyLimit::max(crate::avatar::MAX_BYTES + 1024)),
        )
        .route("/hosts", get(hosts::list).post(hosts::create))
        .route("/settings/areas", get(areas::get).put(areas::put))
        .route("/software", get(software::list))
        .route("/software/by-host", get(software::by_host))
        .route("/software/inventories", get(inventories::list))
        .route("/software/inventories/{id}/scan", post(inventories::scan))
        .route(
            "/hosts/{id}/inventories/{key}",
            put(inventories::put)
                .patch(inventories::edit)
                .delete(inventories::remove)
                .layer(DefaultBodyLimit::max(crate::sbom::MAX_BODY)),
        )
        .route(
            "/agent/inventories/{key}",
            put(inventories::agent_put).layer(DefaultBodyLimit::max(crate::sbom::MAX_BODY)),
        )
        .route("/hosts/request-report", post(hosts::request_report_all))
        .route("/hosts/{id}", get(hosts::detail).delete(hosts::remove))
        .route("/hosts/{id}/request-report", post(hosts::request_report))
        .route("/hosts/{id}/rotate-token", post(hosts::rotate_token))
        .route("/hosts/{id}/history", get(hosts::history))
        .route("/hosts/{id}/cves", get(hosts::cves))
        .route("/hosts/{id}/cves/groups", get(hosts::cve_groups))
        .route("/hosts/{id}/updates", get(hosts::updates))
        .route("/hosts/{id}/packages", get(packages::host_packages))
        .route("/packages", get(packages::overview))
        .route("/hosts/{id}/containers", get(containers::host_containers))
        .route("/containers", get(containers::overview))
        .route("/containers/check", post(containers::check))
        .route(
            "/containers/sbom",
            post(sbom_jobs::create).get(sbom_jobs::list),
        )
        .route("/containers/sbom/{id}", get(sbom_jobs::get))
        .route("/sbom-worker/claim", post(sbom_jobs::claim))
        .route(
            "/sbom-worker/{id}/result",
            post(sbom_jobs::result).layer(DefaultBodyLimit::max(sbom_jobs::MAX_RESULT_BODY)),
        )
        .route(
            "/hosts/{id}/cves/{cve}/review",
            put(hosts::review).delete(hosts::unreview),
        )
        .route("/cves", get(cves::list))
        .route("/cves/scope-count", get(cves::scope_count))
        .route("/cves/{id}", get(cves::detail))
        .route("/watchlist", get(cves::watchlist))
        .route("/watchlist/{id}", put(cves::watch).delete(cves::unwatch))
        .route("/matrix", get(matrix::matrix))
        .route("/notifications", get(notifications::list))
        .route(
            "/notifications/{kind}",
            get(notifications::get_one).put(notifications::put),
        )
        .route("/notifications/{kind}/test", post(notifications::test))
        .route("/settings", get(settings::get).put(settings::put))
        .route(
            "/settings/oidc",
            get(oidc::settings_get).put(oidc::settings_put),
        )
        .route("/settings/oidc/test", post(oidc::settings_test))
        .route(
            "/settings/registries",
            get(registries::list).post(registries::create),
        )
        .route(
            "/settings/registries/{id}",
            axum::routing::delete(registries::delete),
        )
        .route(
            "/settings/ldap",
            get(ldap::settings_get).put(ldap::settings_put),
        )
        .route("/settings/ldap/test", post(ldap::settings_test))
        .route("/live", get(live::live))
        .route("/roles", get(users::roles))
        .route("/users", get(users::list).post(users::create))
        .route(
            "/users/{id}",
            axum::routing::patch(users::update).delete(users::remove),
        )
        .route("/users/{id}/lock", post(users::lock))
        .route("/users/{id}/unlock", post(users::unlock))
        .route("/users/{id}/approve", post(users::approve))
        .route("/users/{id}/reset-password", post(users::reset_password))
        .route("/users/{id}/reset-2fa", post(mfa::admin_reset))
        .route("/audit", get(users::audit_list))
        .route("/feeds", get(feeds::list).post(feeds::create))
        .route("/feeds/refresh", post(feeds::refresh))
        .route("/feeds/runs", get(feeds::runs_list))
        .route("/feeds/{name}/run", post(feeds::run_source))
        .route(
            "/feeds/{name}",
            axum::routing::put(feeds::update).delete(feeds::delete),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            MAX_TIME,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            api_rate_limit,
        ));

    Router::new()
        .route("/healthz", get(health::healthz))
        .route("/readyz", get(health::readyz))
        .nest("/api/v1", api)
        .layer(middleware::from_fn(reject_nul_in_uri))
        .layer(TraceLayer::new_for_http())
        // Äußerste Schicht: ein Panic in irgendeinem Handler oder einer Middleware wird zu einem 500.
        .layer(CatchPanicLayer::custom(panic_response))
        .with_state(state)
}

/// Antwort auf einen abgefangenen Panic. Weder Meldung noch Eingabe werden ausgegeben oder protokolliert (die
/// Panic-Meldung kann Nutzereingaben enthalten); der Ort steht im Panic-Hook (`install_panic_hook`).
pub fn panic_response(_payload: Box<dyn std::any::Any + Send + 'static>) -> Response {
    use axum::response::IntoResponse;
    ApiError::Internal(anyhow::anyhow!("Panic abgefangen")).into_response()
}

/// Panic-Hook ohne Nutzereingaben: protokolliert nur Datei und Zeile, nie die Panic-Meldung.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let loc = info.location().map_or_else(
            || "unbekannt".to_owned(),
            |l| format!("{}:{}", l.file(), l.line()),
        );
        tracing::error!(location = %loc, "Panic in einer Anfrage abgefangen oder aufgetreten");
    }));
}

/// Enthält ein Text aus dem JSON-Body ein NUL (`\u0000`)? Postgres kann es weder in `text` noch in `jsonb` speichern
/// oder vergleichen (sonst 500); Textfelder aus dem Body werden damit vor der Datenbank mit 400 abgelehnt.
pub(crate) fn has_nul(s: &str) -> bool {
    s.contains('\0')
}

/// Pfad oder Query mit kodiertem NUL (`%00`) ist immer ungültig: Postgres-Text kann kein NUL enthalten, die Abfrage
/// würde mit einem Datenbankfehler (500) scheitern. Gilt für alle Routen, auch künftige.
async fn reject_nul_in_uri(req: Request, next: Next) -> Result<Response, ApiError> {
    let has_nul = req
        .uri()
        .path_and_query()
        .is_some_and(|pq| pq.as_str().to_ascii_lowercase().contains("%00"));
    if has_nul {
        return Err(ApiError::BadRequest(
            "ungültige Zeichen in der Adresse".into(),
        ));
    }
    Ok(next.run(req).await)
}
