//! Memory use of the two answers that contain the judgements with all their sources: they are passed on as text and never
//! become a general tree of values.
//!
//! A single test function on purpose, see `common/peak.rs`.

#[path = "common/peak.rs"]
mod peak;

use axum::body::{Body, Bytes};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use patchwatch_server::config::Config;
use patchwatch_server::{admin, router, AppState};
use peak::peak_mib;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

const PASSWORD: &str = "TESTWERT-passwort-0001";
/// The largest matrix that can be asked for.
const HOSTS: i64 = 500;
const CVES: i64 = 200;
/// The longest page of the CVEs of a host.
const PAGE: i64 = 1000;

async fn get(app: &Router, cookie: &str, uri: &str) -> Bytes {
    let req = Request::get(uri)
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    resp.into_body().collect().await.unwrap().to_bytes()
}

async fn login(app: &Router, pool: &PgPool) -> String {
    admin::upsert_admin(pool, "admin", PASSWORD).await.unwrap();
    let body = json!({"username": "admin", "password": PASSWORD}).to_string();
    let req = Request::post("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp.headers()[header::SET_COOKIE].to_str().unwrap();
    cookie.split(';').next().unwrap().to_owned()
}

#[sqlx::test(migrations = "./migrations")]
async fn judgements_are_answered_without_a_tree_of_values(pool: PgPool) {
    let cfg = Config::from_sources(None, &|_| None).unwrap();
    let app = router(AppState::new(pool.clone(), cfg).unwrap());
    let cookie = login(&app, &pool).await;
    // Two suites per judgement, as with real Debian data.
    let sources = json!(["trixie", "trixie-security"].map(|suite| json!({
        "source": "Debian", "release": "trixie", "package": "linux", "status": "vulnerable", "suite": suite,
        "fix_version": "6.12.117-1", "installed": "6.12.48-1", "updated_at": "2026-12-22T09:49:00Z",
    })));
    for sql in [
        "INSERT INTO hosts (name, token_hash) SELECT 'host' || lpad(i::text, 3, '0'), decode(md5(i::text), 'hex') \
         FROM generate_series(1, $1) i WHERE $2 > 0 AND $3 > 0 AND $4 <> 'null'",
        "INSERT INTO cves (id) SELECT 'CVE-2026-' || (10000 + i) FROM generate_series(1, $3) i WHERE $1 + $2 > 0 AND $4 <> 'null'",
        "INSERT INTO host_cve_status (host_id, cve_id, status, computed_at, reason, sources) \
         SELECT h.id, c.id, 'vulnerable', now(), 'Kernel 6.12.48-1 ist älter als die Fix-Version 6.12.117-1.', $4 \
         FROM hosts h, cves c WHERE c.id <= 'CVE-2026-' || (10000 + $2) OR h.name = 'host001' AND $1 + $3 > 0",
    ] {
        sqlx::query(sql)
            .bind(HOSTS)
            .bind(CVES)
            .bind(PAGE)
            .bind(&sources)
            .execute(&pool)
            .await
            .unwrap();
    }
    let ids: Vec<String> = (1..=CVES)
        .map(|i| format!("CVE-2026-{}", 10000 + i))
        .collect();
    let host: i64 = sqlx::query_scalar("SELECT id FROM hosts WHERE name = 'host001'")
        .fetch_one(&pool)
        .await
        .unwrap();
    // Warm up connections and prepared statements, they are not what this test measures.
    get(&app, &cookie, "/api/v1/matrix?cves=CVE-2026-10001").await;

    let uri = format!("/api/v1/hosts/{host}/cves?limit={PAGE}");
    let (page, page_peak) = peak_mib(get(&app, &cookie, &uri)).await;
    println!("page: {} KiB, {page_peak} MiB", page.len() / 1024);
    let uri = format!("/api/v1/matrix?cves={}", ids.join(","));
    let (matrix, matrix_peak) = peak_mib(get(&app, &cookie, &uri)).await;
    println!("matrix: {} KiB, {matrix_peak} MiB", matrix.len() / 1024);

    let page: Value = serde_json::from_slice(&page).unwrap();
    assert_eq!(page["items"].as_array().unwrap().len() as i64, PAGE);
    assert_eq!(page["items"][0]["sources"], sources);
    assert_eq!(page["items"][0]["fix_version"], "6.12.117-1");
    let matrix: Value = serde_json::from_slice(&matrix).unwrap();
    assert_eq!(
        matrix["cells"].as_array().unwrap().len() as i64,
        HOSTS * CVES
    );
    assert_eq!(matrix["cells"][0]["sources"], sources);
    assert_eq!(matrix["cells"][0]["live"], false);
    assert!(page_peak <= 3, "page: {page_peak} MiB");
    assert!(matrix_peak <= 150, "matrix: {matrix_peak} MiB");
}
