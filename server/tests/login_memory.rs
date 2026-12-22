//! Memory use of many logins at the same time. Checking a password takes 19 MiB on purpose (Argon2), and the limits per
//! address and per name do not help against many addresses with many names. So all checks together have to get by with a
//! fixed amount of memory.
//!
//! A single test function on purpose, see `common/peak.rs`.

#[path = "common/peak.rs"]
mod peak;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use axum::Extension;
use futures_util::future::join_all;
use patchwatch_server::config::Config;
use patchwatch_server::{admin, AppState};
use peak::peak_mib;
use serde_json::json;
use sqlx::PgPool;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tower::ServiceExt;

const PASSWORD: &str = "TESTWERT-passwort-0001";
/// 40 checks at once would take 760 MiB.
const LOGINS: u32 = 40;
const LIMIT_MIB: usize = 64;

#[sqlx::test(migrations = "./migrations")]
async fn simultaneous_logins_share_a_fixed_amount_of_memory(pool: PgPool) {
    admin::upsert_admin(&pool, "admin", PASSWORD).await.unwrap();
    let cfg = Config::from_sources(None, &|k| {
        (k == "PATCHWATCH_TRUST_PROXY").then(|| "true".to_owned())
    })
    .unwrap();
    // `X-Forwarded-For` only counts from a trusted peer, so the test stands in for a reverse proxy on this machine.
    let proxy = SocketAddr::from(([127, 0, 0, 1], 40_000));
    let app = patchwatch_server::router(AppState::new(pool, cfg).unwrap())
        .layer(Extension(ConnectInfo(proxy)));

    let login = |i: u32| {
        // Every request comes from another address and names another account; only the first one is real.
        let name = if i == 0 {
            "admin".to_owned()
        } else {
            format!("user{i}")
        };
        let req = Request::post("/api/v1/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                "x-forwarded-for",
                Ipv4Addr::from_bits(0x0a09_0000 + i).to_string(),
            )
            .body(Body::from(
                json!({"username": name, "password": PASSWORD}).to_string(),
            ))
            .unwrap();
        let app = app.clone();
        async move { app.oneshot(req).await.unwrap().status() }
    };
    let (answers, peak) = peak_mib(join_all((0..LOGINS).map(login))).await;
    println!("{LOGINS} logins at the same time: {peak} MiB");
    // Waiting for a free place must not change any answer.
    assert_eq!(answers[0], StatusCode::OK);
    assert!(answers[1..].iter().all(|s| *s == StatusCode::UNAUTHORIZED));
    assert!(peak <= LIMIT_MIB, "{peak} MiB");

    // A check that runs goes on when the client hangs up, so its place must not be free before it is done.
    let hanging_up = async {
        for i in LOGINS..2 * LOGINS {
            let _ = tokio::time::timeout(Duration::from_millis(8), login(i)).await;
        }
    };
    let ((), peak) = peak_mib(hanging_up).await;
    println!("{LOGINS} clients that hang up: {peak} MiB");
    assert!(peak <= LIMIT_MIB, "{peak} MiB");
}
