//! Memory use of the software page. It judges every installed package but shows only one page of them, so it must neither
//! hold all advisories nor all packages at once. The web interface asks for it every minute and after every report.
//!
//! A single test function on purpose, see `common/peak.rs`.

#[path = "common/peak.rs"]
mod peak;

use axum::body::Body;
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
const HOSTS: i64 = 12;
/// Two packages come from the same source package.
const PACKAGES: i64 = 500;
/// Advisories per source package and release: 360,000 judgements in total.
const ADVISORIES: i64 = 60;
const LIMIT_MIB: usize = 8;

async fn get(app: &Router, cookie: &str, uri: &str) -> Value {
    let req = Request::get(uri)
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap()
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

/// Hosts with two releases. Every 10th source package has an open advisory, all others are fixed in the installed version.
/// As in real data, one fixed version closes several of them.
async fn fill(pool: &PgPool) {
    for (sql, args) in [
        (
            "INSERT INTO hosts (name, token_hash, os_id, os_codename, last_report_at, packages_reported_at) \
             SELECT 'host' || i, decode(md5(i::text), 'hex'), 'debian', \
                    CASE i % 2 WHEN 0 THEN 'trixie' ELSE 'bookworm' END, now(), now() \
             FROM generate_series(1, $1) i",
            vec![HOSTS],
        ),
        (
            "INSERT INTO host_packages (host_id, name, version, source_name, source_version, last_seen) \
             SELECT h.id, 'pkg' || lpad(i::text, 4, '0'), '2.0-1', 'src' || (i / 2), '2.0-1', h.packages_reported_at \
             FROM hosts h, generate_series(0, $1 - 1) i",
            vec![PACKAGES],
        ),
        (
            "INSERT INTO cves (id) SELECT 'CVE-2026-' || (10000 + i) FROM generate_series(1, $1) i",
            vec![ADVISORIES],
        ),
        (
            "INSERT INTO cve_source_status (cve_id, source, release, package, status, fix_version) \
             SELECT 'CVE-2026-' || (10000 + a), 'debian', r, 'src' || s, \
                    CASE WHEN a = 1 AND s % 10 = 0 THEN 'vulnerable' ELSE 'fixed' END, \
                    CASE WHEN a = 1 AND s % 10 = 0 THEN NULL ELSE '1.' || a % 10 || '-1' END \
             FROM generate_series(1, $1) a, generate_series(0, $2 / 2 - 1) s, unnest(ARRAY['trixie', 'bookworm']) r",
            vec![ADVISORIES, PACKAGES],
        ),
    ] {
        args.into_iter()
            .fold(sqlx::query(sql), |q, a| q.bind(a))
            .execute(pool)
            .await
            .unwrap();
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn software_page_needs_memory_for_one_page_only(pool: PgPool) {
    let cfg = Config::from_sources(None, &|_| None).unwrap();
    let app = router(AppState::new(pool.clone(), cfg).unwrap());
    let cookie = login(&app, &pool).await;
    fill(&pool).await;
    // Warm up connections and prepared statements, they are not what this test measures.
    get(&app, &cookie, "/api/v1/software?limit=1&q=pkg0001").await;

    let (page, peak) = peak_mib(get(&app, &cookie, "/api/v1/software")).await;
    println!("software page: {peak} MiB");

    let packages = HOSTS * PACKAGES;
    let fixed = packages - packages / 10;
    assert_eq!(
        page["counts"],
        json!({"all": packages, "vulnerable": packages - fixed, "fixed": fixed, "unknown": 0, "hosts_vulnerable": HOSTS})
    );
    assert_eq!(page["total"], packages);
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 50);
    for item in items {
        let findings = item["findings"].as_array().unwrap();
        assert_eq!(item["status"], "vulnerable");
        assert_eq!(item["findings_total"], ADVISORIES);
        assert_eq!(findings.len(), 4);
        assert_eq!(findings[0]["status"], "vulnerable");
        assert_eq!(findings[1]["status"], "fixed");
    }
    assert!(peak <= LIMIT_MIB, "{peak} MiB");

    // Filter and paging reach the very last package, sorted by name and then by host.
    let last = format!("/api/v1/software?status=fixed&limit=1&offset={}", fixed - 1);
    let page = get(&app, &cookie, &last).await;
    assert_eq!(page["total"], fixed);
    let item = &page["items"][0];
    assert_eq!(
        json!([item["name"], item["host_name"]]),
        json!(["pkg0499", "host9"])
    );
}
