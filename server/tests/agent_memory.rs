//! Memory use of requests with a wrong token. Reports, inventories and check results may have several MiB, so it has to be
//! clear who is asking before the body is read. Otherwise anybody could fill the memory without any access.
//!
//! A single test function on purpose, see `common/peak.rs`.

#[path = "common/peak.rs"]
mod peak;

use axum::body::{Body, Bytes};
use axum::http::{header, Request, StatusCode};
use futures_util::{future::join_all, stream};
use patchwatch_server::config::Config;
use patchwatch_server::{router, AppState};
use peak::peak_mib;
use sqlx::PgPool;
use std::convert::Infallible;
use tower::ServiceExt;

const MIB: usize = 1024 * 1024;
/// Per endpoint; it stops answering with 401 after 20 failed attempts.
const REQUESTS: usize = 15;
const LIMIT_MIB: usize = 4;

/// A body that needs no memory itself: the same static piece again and again.
fn body(len: usize) -> Body {
    static PIECE: [u8; 64 * 1024] = [b' '; 64 * 1024];
    let pieces = std::iter::repeat_n(Bytes::from_static(&PIECE), len / PIECE.len());
    Body::from_stream(stream::iter(pieces.map(Ok::<_, Infallible>)))
}

#[sqlx::test(migrations = "./migrations")]
async fn a_wrong_token_is_rejected_without_storing_the_body(pool: PgPool) {
    let cfg = Config::from_sources(None, &|_| None).unwrap();
    let app = router(AppState::new(pool, cfg).unwrap());
    let mut results = Vec::new();
    // The sizes are the limits of the endpoints.
    for (method, path, len) in [
        ("POST", "report", 8 * MIB),
        ("PUT", "agent/inventories/app", 8 * MIB),
        ("POST", "agent/checks", 4 * MIB),
    ] {
        let requests = (0..REQUESTS).map(|_| {
            let req = Request::builder()
                .method(method)
                .uri(format!("/api/v1/{path}"))
                .header(header::AUTHORIZATION, "Bearer pw_wrong")
                .header(header::CONTENT_TYPE, "application/json")
                .body(body(len))
                .unwrap();
            let app = app.clone();
            async move { app.oneshot(req).await.unwrap().status() }
        });
        let (answers, peak) = peak_mib(join_all(requests)).await;
        println!("{path}: {peak} MiB, {}", answers[0]);
        results.push((path, answers, peak));
    }
    for (path, answers, peak) in results {
        assert_eq!(answers, [StatusCode::UNAUTHORIZED; REQUESTS], "{path}");
        assert!(peak <= LIMIT_MIB, "{path}: {peak} MiB");
    }
}
