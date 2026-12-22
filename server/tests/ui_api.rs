//! API für UI v2: CVE-Distributionen und Filter, CVE-Detail, Passwort ändern, Einstellungen.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use patchwatch_server::config::Config;
use patchwatch_server::{admin, router, worker, AppState};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const PASSWORD: &str = "ein-langes-test-passwort";

async fn inventory_package(pool: &PgPool, host_id: i64, name: &str, source: &str, version: &str) {
    sqlx::query(
        "UPDATE hosts SET last_report_at = COALESCE(last_report_at, now()), \
        packages_reported_at = COALESCE(packages_reported_at, last_report_at, now()) WHERE id = $1",
    )
    .bind(host_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO host_packages (host_id, name, version, source_name, source_version, last_seen) \
        SELECT id, $2, '99.0', $3, $4, packages_reported_at FROM hosts WHERE id = $1")
        .bind(host_id).bind(name).bind(source).bind(version).execute(pool).await.unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn software_inventory_maps_source_versions_and_never_confirms_stale_fixes(pool: PgPool) {
    let (app, s) = setup(&pool).await;
    let id = host(&pool, "web1", "noble").await;
    inventory_package(&pool, id, "libexample1", "example", "1.0-1").await;
    src(
        &pool,
        "CVE-2026-99991",
        "ubuntu",
        "noble",
        "example",
        "fixed",
        Some("1.0-2"),
    )
    .await;
    // An unrelated distribution with the same release string must never affect this package.
    src(
        &pool,
        "CVE-2026-99992",
        "debian",
        "noble",
        "example",
        "vulnerable",
        None,
    )
    .await;
    sqlx::query(
        "INSERT INTO host_updates (host_id, name, kind, candidate, security, first_seen, last_seen) \
         VALUES ($1, 'libexample1', 'upgrade', '99.1', true, now(), now())",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let uri = format!("/api/v1/software?host_id={id}");
    let (r, _) = call(&app, Method::GET, &uri, Some(&s), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["items"][0]["status"], "vulnerable");
    assert_eq!(r.json["items"][0]["candidate"], "99.1");
    assert_eq!(r.json["items"][0]["security_update"], true);
    assert_eq!(r.json["items"][0]["findings"].as_array().unwrap().len(), 1);
    sqlx::query("UPDATE host_packages SET source_version = '1.0-2' WHERE host_id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    let (r, _) = call(&app, Method::GET, &uri, Some(&s), None).await;
    assert_eq!(r.json["items"][0]["status"], "known_fixed");
    // A later report without packages retains the inventory but cannot attest to a fix.
    sqlx::query(
        "UPDATE hosts SET last_report_at = last_report_at + interval '1 second' WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let (r, _) = call(&app, Method::GET, &uri, Some(&s), None).await;
    assert_eq!(r.json["items"][0]["stale"], true);
    assert_eq!(r.json["items"][0]["status"], "unknown");
}

#[sqlx::test(migrations = "./migrations")]
async fn software_inventory_prioritizes_findings_for_the_installed_version(pool: PgPool) {
    let (app, s) = setup(&pool).await;
    let id = host(&pool, "web1", "noble").await;
    inventory_package(&pool, id, "example", "example", "2.0-1").await;
    // Advisory order puts resolved findings first. The two fixed source rows
    // must land in different groups after comparing the installed version.
    for (cve, status, fix) in [
        ("CVE-2026-10001", "not_affected", None),
        ("CVE-2026-10002", "fixed", Some("1.0-1")),
        ("CVE-2026-10003", "unknown", None),
        ("CVE-2026-10004", "fixed", Some("3.0-1")),
        ("CVE-2026-10005", "vulnerable", None),
    ] {
        src(&pool, cve, "ubuntu", "noble", "example", status, fix).await;
    }
    inventory_package(&pool, id, "other", "other", "2.0-1").await;
    let uri = format!("/api/v1/software?host_id={id}");
    let (r, _) = call(&app, Method::GET, &uri, Some(&s), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    // The list carries the most important ones and their number.
    let listed = &r.json["items"][0];
    assert_eq!(listed["findings_total"], 5);
    let listed = listed["findings"].as_array().unwrap();
    assert_eq!(listed.len(), 4);
    let (r, _) = call(
        &app,
        Method::GET,
        &format!("{uri}&id=dpkg:{id}:example"),
        Some(&s),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["total"], 1, "only the requested package");
    let findings = r.json["items"][0]["findings"].as_array().unwrap();
    assert_eq!(listed[..], findings[..4]);
    let actual: Vec<_> = findings
        .iter()
        .map(|finding| {
            (
                finding["id"].as_str().unwrap(),
                finding["status"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        actual,
        [
            ("CVE-2026-10004", "vulnerable"),
            ("CVE-2026-10005", "vulnerable"),
            ("CVE-2026-10003", "unknown"),
            ("CVE-2026-10001", "not_affected"),
            ("CVE-2026-10002", "fixed"),
        ]
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn software_inventory_bounds_search_and_missing_assessments(pool: PgPool) {
    let (app, s) = setup(&pool).await;
    let id = host(&pool, "web1", "noble").await;
    let empty_id = host(&pool, "empty", "noble").await;
    inventory_package(&pool, id, "nginx", "nginx", "1.0-1").await;
    inventory_package(&pool, id, "nodejs", "nodejs", "22.0-1").await;
    let (r, _) = call(
        &app,
        Method::GET,
        "/api/v1/software?limit=1",
        Some(&s),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["total"], 2);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    assert_eq!(r.json["items"][0]["status"], "unknown");
    let (r, _) = call(
        &app,
        Method::GET,
        "/api/v1/software?q=NGINX",
        Some(&s),
        None,
    )
    .await;
    assert_eq!(r.json["total"], 1);
    let (r, _) = call(&app, Method::GET, "/api/v1/software?q=%25", Some(&s), None).await;
    assert_eq!(r.json["total"], 0, "search treats percent as a literal");
    let (r, _) = call(
        &app,
        Method::GET,
        &format!("/api/v1/software?host_id={empty_id}"),
        Some(&s),
        None,
    )
    .await;
    assert_eq!(r.json["total"], 0);
    assert_eq!(
        r.json["hosts"].as_array().unwrap().len(),
        2,
        "host selector remains usable"
    );
    let (r, _) = call(
        &app,
        Method::GET,
        "/api/v1/software?offset=-1",
        Some(&s),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let (r, _) = call(
        &app,
        Method::GET,
        "/api/v1/software?host_id=999999",
        Some(&s),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "./migrations")]
async fn software_inventory_checks_permissions_and_hides_advisories(pool: PgPool) {
    let (app, s) = setup(&pool).await;
    let id = host(&pool, "web1", "noble").await;
    inventory_package(&pool, id, "nginx", "nginx", "1.0-1").await;
    src(
        &pool,
        "CVE-2026-99993",
        "ubuntu",
        "noble",
        "nginx",
        "vulnerable",
        None,
    )
    .await;
    let (r, _) = call(&app, Method::GET, "/api/v1/software", None, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    sqlx::query(
        "UPDATE admin_users SET permissions = ARRAY['hosts.read'] WHERE username = 'admin'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (r, _) = call(&app, Method::GET, "/api/v1/software", Some(&s), None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["security_visible"], false);
    assert!(r.json["items"][0]["findings"]
        .as_array()
        .unwrap()
        .is_empty());
    sqlx::query("UPDATE admin_users SET permissions = ARRAY['cves.read'] WHERE username = 'admin'")
        .execute(&pool)
        .await
        .unwrap();
    let (r, _) = call(&app, Method::GET, "/api/v1/software", Some(&s), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "./migrations")]
async fn software_inventory_ignores_disabled_sources_and_missing_source_versions(pool: PgPool) {
    let (app, s) = setup(&pool).await;
    let id = host(&pool, "web1", "noble").await;
    inventory_package(&pool, id, "libfoo", "foo", "1").await;
    src(
        &pool,
        "CVE-2026-99994",
        "ubuntu",
        "noble",
        "foo",
        "fixed",
        Some("2"),
    )
    .await;
    sqlx::query("UPDATE host_packages SET source_version = NULL WHERE host_id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    let (r, _) = call(&app, Method::GET, "/api/v1/software", Some(&s), None).await;
    assert_eq!(
        r.json["items"][0]["status"], "unknown",
        "binary version 99 cannot prove source version >= 2"
    );
    sqlx::query(
        "INSERT INTO cve_sources (id, kind, label, enabled) VALUES ('off', 'ubuntu', 'Off', false)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE cve_source_status SET source_id = 'off'")
        .execute(&pool)
        .await
        .unwrap();
    let (r, _) = call(&app, Method::GET, "/api/v1/software", Some(&s), None).await;
    assert!(r.json["items"][0]["findings"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(r.json["items"][0]["status"], "unknown");
}

#[sqlx::test(migrations = "./migrations")]
async fn software_inventory_works_with_one_database_connection(pool: PgPool) {
    let single = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();
    let (app, s) = setup(&single).await;
    let id = host(&single, "small-pool", "noble").await;
    inventory_package(&single, id, "nginx", "nginx", "1.0-1").await;
    let (r, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        call(&app, Method::GET, "/api/v1/software", Some(&s), None),
    )
    .await
    .expect("inventory must not acquire a second connection inside its snapshot");
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    single.close().await;
}

struct Resp {
    status: StatusCode,
    json: Value,
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    session: Option<&(String, String)>,
    body: Option<Value>,
) -> (Resp, Option<String>) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some((cookie, csrf)) = session {
        b = b.header("cookie", cookie).header("x-csrf-token", csrf);
    }
    let req = match body {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    let cookie = parts
        .headers
        .get(header::SET_COOKIE)
        .map(|c| c.to_str().unwrap().split(';').next().unwrap().to_owned());
    (
        Resp {
            status: parts.status,
            json: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        },
        cookie,
    )
}

async fn login_with(app: &Router, password: &str) -> Option<(String, String)> {
    let (r, cookie) = call(
        app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({"username": "admin", "password": password})),
    )
    .await;
    (r.status == StatusCode::OK).then(|| {
        (
            cookie.unwrap(),
            r.json["csrf_token"].as_str().unwrap().to_owned(),
        )
    })
}

async fn setup(pool: &PgPool) -> (Router, (String, String)) {
    let app = router(
        AppState::new(pool.clone(), Config::from_sources(None, &|_| None).unwrap()).unwrap(),
    );
    admin::upsert_admin(pool, "admin", PASSWORD).await.unwrap();
    let s = login_with(&app, PASSWORD).await.unwrap();
    (app, s)
}

async fn host(pool: &PgPool, name: &str, codename: &str) -> i64 {
    sqlx::query_scalar("INSERT INTO hosts (name, token_hash, os_id, os_codename) VALUES ($1, $2, 'ubuntu', $3) RETURNING id")
        .bind(name).bind(name.as_bytes()).bind(codename).fetch_one(pool).await.unwrap()
}

async fn src(
    pool: &PgPool,
    cve: &str,
    source: &str,
    release: &str,
    package: &str,
    status: &str,
    fix: Option<&str>,
) {
    sqlx::query("INSERT INTO cves (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(cve)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO cve_source_status (cve_id, source, release, package, status, fix_version) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(cve).bind(source).bind(release).bind(package).bind(status).bind(fix).execute(pool).await.unwrap();
}

fn ids(r: &Resp) -> Vec<String> {
    r.json
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap().to_owned())
        .collect()
}

#[sqlx::test(migrations = "./migrations")]
async fn cve_list_shows_my_releases_by_default_and_filters(pool: PgPool) {
    let (app, s) = setup(&pool).await;
    host(&pool, "web1", "noble").await;
    host(&pool, "db1", "bookworm").await;
    // A: Debian fixed on my release, Ubuntu still open on my release.
    src(
        &pool,
        "CVE-2024-0001",
        "debian",
        "bookworm",
        "linux",
        "fixed",
        Some("6.1.99-1"),
    )
    .await;
    src(
        &pool,
        "CVE-2024-0001",
        "debian",
        "trixie",
        "linux",
        "vulnerable",
        None,
    )
    .await;
    src(
        &pool,
        "CVE-2024-0001",
        "ubuntu",
        "noble",
        "linux",
        "vulnerable",
        None,
    )
    .await;
    src(
        &pool,
        "CVE-2024-0001",
        "ubuntu",
        "noble",
        "linux-signed",
        "fix_pending",
        Some("6.8.0-1"),
    )
    .await;
    // B: Ubuntu fixed on noble, Debian open on bookworm (the reverse).
    src(
        &pool,
        "CVE-2024-0002",
        "ubuntu",
        "noble",
        "openssl",
        "fixed",
        Some("3.0.13-1"),
    )
    .await;
    src(
        &pool,
        "CVE-2024-0002",
        "debian",
        "bookworm",
        "openssl",
        "vulnerable",
        None,
    )
    .await;
    // C: only a release no host runs.
    src(
        &pool,
        "CVE-2024-0003",
        "ubuntu",
        "focal",
        "bash",
        "vulnerable",
        None,
    )
    .await;

    let (all, _) = call(
        &app,
        Method::GET,
        "/api/v1/cves?affects=all&releases=all",
        Some(&s),
        None,
    )
    .await;
    assert_eq!(all.status, StatusCode::OK);
    let a = all
        .json
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "CVE-2024-0001")
        .unwrap();
    assert_eq!(
        a["distros"].as_array().unwrap().len(),
        3,
        "debian/bookworm, debian/trixie, ubuntu/noble"
    );

    let (mine, _) = call(
        &app,
        Method::GET,
        "/api/v1/cves?affects=all",
        Some(&s),
        None,
    )
    .await;
    let a = mine
        .json
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "CVE-2024-0001")
        .unwrap();
    let d = a["distros"].as_array().unwrap();
    assert_eq!(d.len(), 2, "trixie läuft auf keinem Host");
    assert_eq!(a["hidden_releases"], 1);
    assert!(d.iter().all(|x| x["mine"] == true));
    let ubuntu = d.iter().find(|x| x["source"] == "ubuntu").unwrap();
    assert_eq!(
        ubuntu["status"], "vulnerable",
        "ungünstigster Status über beide Pakete"
    );
    assert_eq!(ubuntu["packages"], 2);
    // CVEs, die nur Releases ohne Host betreffen, fehlen in der Standardansicht, erscheinen aber mit „Alle Releases“.
    assert!(
        !ids(&mine).contains(&"CVE-2024-0003".to_owned()),
        "CVE ohne Bezug zu deinen Hosts ist ausgeblendet"
    );
    assert!(all
        .json
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == "CVE-2024-0003"));

    let (r, _) = call(
        &app,
        Method::GET,
        "/api/v1/cves?affects=all&split=debian_fixed_ubuntu_open",
        Some(&s),
        None,
    )
    .await;
    assert_eq!(ids(&r), ["CVE-2024-0001"]);
    let (r, _) = call(
        &app,
        Method::GET,
        "/api/v1/cves?affects=all&split=ubuntu_fixed_debian_open",
        Some(&s),
        None,
    )
    .await;
    assert_eq!(ids(&r), ["CVE-2024-0002"]);
    // Combinable per-distro filters: AND between distros, one state per distro.
    for (query, expected) in [
        ("debian=fixed&ubuntu=open", vec!["CVE-2024-0001"]),
        ("ubuntu=fixed&debian=open", vec!["CVE-2024-0002"]),
        ("debian=fixed&ubuntu=fixed", vec![]),
    ] {
        let (r, _) = call(
            &app,
            Method::GET,
            &format!("/api/v1/cves?affects=all&{query}"),
            Some(&s),
            None,
        )
        .await;
        assert_eq!(ids(&r), expected, "{query}");
    }
    // A single filter alone, and an invalid value.
    let (r, _) = call(
        &app,
        Method::GET,
        "/api/v1/cves?affects=all&debian=open",
        Some(&s),
        None,
    )
    .await;
    assert!(ids(&r).contains(&"CVE-2024-0002".to_owned()));
    let (r, _) = call(
        &app,
        Method::GET,
        "/api/v1/cves?ubuntu=maybe",
        Some(&s),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // trixie is not mine: with releases=mine the split ignores it, with all it counts as well.
    let (r, _) = call(
        &app,
        Method::GET,
        "/api/v1/cves?affects=all&distro=ubuntu",
        Some(&s),
        None,
    )
    .await;
    let mut got = ids(&r);
    got.sort();
    assert_eq!(
        got,
        ["CVE-2024-0001", "CVE-2024-0002"],
        "focal ist nicht meins"
    );
    let (r, _) = call(
        &app,
        Method::GET,
        "/api/v1/cves?affects=all&distro=ubuntu&releases=all",
        Some(&s),
        None,
    )
    .await;
    assert_eq!(ids(&r).len(), 3);
    let a = r
        .json
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "CVE-2024-0001")
        .unwrap();
    assert!(
        a["distros"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x["source"] == "ubuntu"),
        "Chips folgen dem Distro-Filter"
    );

    for bad in ["distro=arch", "split=foo", "distro=ubuntu%27%3B--"] {
        let (r, _) = call(
            &app,
            Method::GET,
            &format!("/api/v1/cves?{bad}"),
            Some(&s),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (r, _) = call(&app, Method::GET, "/api/v1/cves", None, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn cve_detail_has_links_last_change_and_hosts(pool: PgPool) {
    let (app, s) = setup(&pool).await;
    let h = host(&pool, "web1", "noble").await;
    src(
        &pool,
        "CVE-2024-1086",
        "ubuntu",
        "noble",
        "linux",
        "fixed",
        Some("6.8.0-35"),
    )
    .await;
    src(
        &pool,
        "CVE-2024-1086",
        "debian",
        "bookworm",
        "linux",
        "vulnerable",
        None,
    )
    .await;
    sqlx::query(
        "UPDATE cve_source_status SET updated_at = '2026-05-01T10:00:00Z' WHERE source = 'ubuntu'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE cve_source_status SET updated_at = '2026-06-02T11:00:00Z' WHERE source = 'debian'",
    )
    .execute(&pool)
    .await
    .unwrap();
    // „Letzte Änderung“ ist das Quelldatum der CVE, nicht der Importzeitpunkt der Einträge (cve_source_status.updated_at).
    sqlx::query("UPDATE cves SET source_updated_at = '2026-01-01T00:00:00Z', last_synced_at = '2026-06-05T08:00:00Z'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO host_cve_status (host_id, cve_id, status, reason) VALUES ($1, 'CVE-2024-1086', 'vulnerable', 'Kernel 6.8.0-1 < 6.8.0-35')")
        .bind(h).execute(&pool).await.unwrap();

    let (r, _) = call(
        &app,
        Method::GET,
        "/api/v1/cves/CVE-2024-1086",
        Some(&s),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["last_change_at"], "2026-01-01T00:00:00Z");
    assert_eq!(r.json["last_synced_at"], "2026-06-05T08:00:00Z");
    let links: Vec<(String, String)> = r.json["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| {
            (
                l["source"].as_str().unwrap().into(),
                l["url"].as_str().unwrap().into(),
            )
        })
        .collect();
    assert_eq!(
        links,
        [
            (
                "debian".to_owned(),
                "https://security-tracker.debian.org/tracker/CVE-2024-1086".to_owned()
            ),
            (
                "ubuntu".to_owned(),
                "https://ubuntu.com/security/CVE-2024-1086".to_owned()
            ),
        ]
    );
    assert_eq!(r.json["distros"].as_array().unwrap().len(), 2);
    assert_eq!(r.json["hosts"][0]["name"], "web1");
    assert_eq!(r.json["hosts"][0]["status"], "vulnerable");
    assert_eq!(r.json["sources"].as_array().unwrap().len(), 2);
    let (r, _) = call(
        &app,
        Method::GET,
        "/api/v1/cves/CVE-1999-9999",
        Some(&s),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let (r, _) = call(&app, Method::GET, "/api/v1/cves/evil", Some(&s), None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn password_change(pool: PgPool) {
    let (app, s) = setup(&pool).await;
    let other = login_with(&app, PASSWORD).await.unwrap();
    let new = "ein-ganz-neues-passwort-42";
    let body = |cur: &str, new: &str| Some(json!({"current_password": cur, "new_password": new}));

    // Without CSRF token or session: refused.
    let (r, _) = call(
        &app,
        Method::POST,
        "/api/v1/auth/password",
        None,
        body(PASSWORD, new),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let cookie_only = (s.0.clone(), String::new());
    let (r, _) = call(
        &app,
        Method::POST,
        "/api/v1/auth/password",
        Some(&cookie_only),
        body(PASSWORD, new),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let (r, _) = call(
        &app,
        Method::POST,
        "/api/v1/auth/password",
        Some(&s),
        body("falsch-falsch-falsch", new),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let (r, _) = call(
        &app,
        Method::POST,
        "/api/v1/auth/password",
        Some(&s),
        body(PASSWORD, "kurz"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let (r, _) = call(
        &app,
        Method::POST,
        "/api/v1/auth/password",
        Some(&s),
        body(PASSWORD, PASSWORD),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(
        login_with(&app, PASSWORD).await.is_some(),
        "Passwort unverändert"
    );

    let (r, _) = call(
        &app,
        Method::POST,
        "/api/v1/auth/password",
        Some(&s),
        body(PASSWORD, new),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(login_with(&app, PASSWORD).await.is_none());
    assert!(login_with(&app, new).await.is_some());
    let (r, _) = call(&app, Method::GET, "/api/v1/auth/me", Some(&s), None).await;
    assert_eq!(r.status, StatusCode::OK, "aktuelle Session bleibt");
    let (r, _) = call(&app, Method::GET, "/api/v1/auth/me", Some(&other), None).await;
    assert_eq!(
        r.status,
        StatusCode::UNAUTHORIZED,
        "andere Sessions werden beendet"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn settings_retention_is_validated_and_used_by_cleanup(pool: PgPool) {
    let (app, s) = setup(&pool).await;
    let (r, _) = call(&app, Method::GET, "/api/v1/settings", Some(&s), None).await;
    assert_eq!(r.json["report_retention_days"], 180);
    for bad in [
        json!({"report_retention_days": 6}),
        json!({"report_retention_days": 4000}),
        json!({"report_retention_days": "x"}),
        json!({"nope": 1}),
    ] {
        let (r, _) = call(
            &app,
            Method::PUT,
            "/api/v1/settings",
            Some(&s),
            Some(bad.clone()),
        )
        .await;
        assert!(r.status.is_client_error(), "{bad}");
    }
    let (r, _) = call(
        &app,
        Method::PUT,
        "/api/v1/settings",
        None,
        Some(json!({"report_retention_days": 30})),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let h = host(&pool, "web1", "noble").await;
    for days in [100, 20, 1] {
        sqlx::query("INSERT INTO reports (host_id, received_at, status, raw) VALUES ($1, now() - make_interval(days => $2), 'ok', '{}')")
            .bind(h).bind(days).execute(&pool).await.unwrap();
    }
    let (r, _) = call(
        &app,
        Method::PUT,
        "/api/v1/settings",
        Some(&s),
        Some(json!({"report_retention_days": 30})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let st = AppState::new(pool.clone(), Config::from_sources(None, &|_| None).unwrap()).unwrap();
    worker::cleanup(&st).await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM reports")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        n, 2,
        "nur der 100 Tage alte Report fliegt raus (UI-Wert 30 schlägt Standard 180)"
    );
}

async fn put_settings(app: &Router, s: &(String, String), body: Value) -> Resp {
    call(app, Method::PUT, "/api/v1/settings", Some(s), Some(body))
        .await
        .0
}

#[sqlx::test(migrations = "./migrations")]
async fn schedule_settings_are_validated_atomically(pool: PgPool) {
    let (app, s) = setup(&pool).await;
    let (r, _) = call(&app, Method::GET, "/api/v1/settings", Some(&s), None).await;
    assert_eq!(r.json["stale_after_hours"], 26);
    assert_eq!(r.json["report_schedule"]["mode"], "off");
    assert!(r.json["checkin_interval_hint"]
        .as_str()
        .unwrap()
        .contains("agent.toml"));
    assert_eq!(r.json["feeds"][0]["interval_minutes"], 60);

    for bad in [
        json!({"stale_after_hours": 0}),
        json!({"stale_after_hours": 721}),
        json!({"feed_intervals": {"ubuntu": 14}}),
        json!({"feed_intervals": {"ubuntu": 1441}}),
        json!({"feed_intervals": {"gibtsnicht": 60}}),
        json!({"feed_intervals": {"x'; DROP TABLE settings;--": 60}}),
        json!({"report_schedule": {"mode": "interval", "every_hours": 0}}),
        json!({"report_schedule": {"mode": "daily", "at": "25:00", "tz": "UTC"}}),
        json!({"report_schedule": {"mode": "daily", "at": "04:00", "tz": "Mars/Base"}}),
        json!({"report_schedule": {"mode": "cron", "expr": "* * * * *"}}),
        // ein ungültiger Teil verwirft die ganze Anfrage
        json!({"stale_after_hours": 48, "feed_intervals": {"ubuntu": 5}}),
    ] {
        let r = put_settings(&app, &s, bad.clone()).await;
        assert!(r.status.is_client_error(), "{bad}");
    }
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM settings WHERE key LIKE 'schedule.%' OR key = 'stale_after_hours'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 0, "abgelehnte Anfragen schreiben nichts");

    let r = put_settings(
        &app,
        &s,
        json!({
            "stale_after_hours": 48,
            "feed_intervals": {"ubuntu": 15},
            "report_schedule": {"mode": "daily", "at": "04:00", "tz": "Europe/Berlin"},
        }),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let (r, _) = call(&app, Method::GET, "/api/v1/settings", Some(&s), None).await;
    assert_eq!(r.json["stale_after_hours"], 48);
    assert_eq!(r.json["report_schedule"]["tz"], "Europe/Berlin");
    let ubuntu = r.json["feeds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["source"] == "ubuntu")
        .unwrap();
    assert_eq!(ubuntu["interval_minutes"], 15);
}

#[sqlx::test(migrations = "./migrations")]
async fn report_schedule_requests_reports_once_per_due_time(pool: PgPool) {
    use chrono::{Duration, Utc};
    use patchwatch_server::schedule;
    let (app, s) = setup(&pool).await;
    let h = host(&pool, "web1", "noble").await;
    let r = put_settings(
        &app,
        &s,
        json!({"report_schedule": {"mode": "interval", "every_hours": 1}}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let st = AppState::new(pool.clone(), Config::from_sources(None, &|_| None).unwrap()).unwrap();

    // Gerade gespeichert: noch nicht fällig, nichts passiert.
    worker::schedule_once(&st).await.unwrap();
    let requested = |pool: PgPool| async move {
        sqlx::query_scalar::<_, bool>(
            "SELECT report_requested_at IS NOT NULL FROM hosts WHERE id = $1",
        )
        .bind(h)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert!(!requested(pool.clone()).await);

    // Letzter Lauf vor 61 Minuten: fällig, setzt die Anforderung genau einmal.
    let old = (Utc::now() - Duration::minutes(61)).to_rfc3339();
    schedule::set(&pool, schedule::REPORTS_LAST_RUN_KEY, &json!(old))
        .await
        .unwrap();
    worker::schedule_once(&st).await.unwrap();
    assert!(requested(pool.clone()).await);
    sqlx::query("UPDATE hosts SET report_requested_at = NULL, last_report_request_at = NULL")
        .execute(&pool)
        .await
        .unwrap();
    worker::schedule_once(&st).await.unwrap();
    assert!(
        !requested(pool.clone()).await,
        "zweiter Durchlauf löst nicht doppelt aus"
    );

    // Der Claim ist atomar: derselbe Zeitpunkt lässt sich nur einmal beanspruchen.
    let due = Utc::now() + Duration::hours(2);
    let now = due + Duration::seconds(1);
    assert!(schedule::claim_report_run(&pool, due, now).await.unwrap());
    assert!(!schedule::claim_report_run(&pool, due, now).await.unwrap());
}

/// The scheduler runs next to the requests and must not wait for a second connection while it holds one.
#[sqlx::test(migrations = "./migrations")]
async fn the_scheduler_needs_only_one_connection(
    options: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = options
        .max_connections(1)
        .connect_with(connect)
        .await
        .unwrap();
    let st = AppState::new(pool, Config::from_sources(None, &|_| None).unwrap()).unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        worker::schedule_once(&st),
    )
    .await
    .expect("waits for a second connection")
    .unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn stale_threshold_from_settings_applies_without_restart(pool: PgPool) {
    let (app, s) = setup(&pool).await;
    let h = host(&pool, "web1", "noble").await;
    sqlx::query(
        "UPDATE hosts SET last_report_at = now() - interval '5 hours', status = 'ok' WHERE id = $1",
    )
    .bind(h)
    .execute(&pool)
    .await
    .unwrap();
    let st = AppState::new(pool.clone(), Config::from_sources(None, &|_| None).unwrap()).unwrap();
    worker::schedule_once(&st).await.unwrap();
    let status = |pool: PgPool| async move {
        sqlx::query_scalar::<_, String>("SELECT status FROM hosts WHERE id = $1")
            .bind(h)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert_eq!(status(pool.clone()).await, "ok", "Standard 26 h");
    assert_eq!(
        put_settings(&app, &s, json!({"stale_after_hours": 2}))
            .await
            .status,
        StatusCode::OK
    );
    worker::schedule_once(&st).await.unwrap();
    assert_eq!(status(pool.clone()).await, "stale", "2 h gilt sofort");
}

/// Die CVE-Liste nennt die betroffenen Hosts namentlich (höchstens 6, alphabetisch); die Gesamtzahl steht in den Zählern.
#[sqlx::test(migrations = "./migrations")]
async fn cve_list_names_affected_hosts_with_a_cap(pool: PgPool) {
    let (app, s) = setup(&pool).await;
    sqlx::query("INSERT INTO cves (id, description) VALUES ('CVE-2026-4242', 'x')")
        .execute(&pool)
        .await
        .unwrap();
    for i in 0..8 {
        let id = host(&pool, &format!("host-{i}"), "trixie").await;
        // host-7 ist nicht betroffen (gefixt): taucht nicht auf.
        let st = if i == 7 { "fixed" } else { "vulnerable" };
        sqlx::query("INSERT INTO host_cve_status (host_id, cve_id, status, reason) VALUES ($1, 'CVE-2026-4242', $2, 'x')")
            .bind(id)
            .bind(st)
            .execute(&pool)
            .await
            .unwrap();
    }
    let (r, _) = call(
        &app,
        Method::GET,
        "/api/v1/cves?affects=all&releases=all&q=CVE-2026-4242",
        Some(&s),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let row = &r.json[0];
    assert_eq!(row["hosts_vulnerable"], 7);
    let names: Vec<&str> = row["affected_hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["host-0", "host-1", "host-2", "host-3", "host-4", "host-5"],
        "höchstens 6 Namen, alphabetisch, ohne gefixte Hosts"
    );
}
