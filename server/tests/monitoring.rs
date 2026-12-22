//! Monitoring: Annahme von Agent- und passiven Ergebnissen, Zustandsmaschine mit Ereignissen, Fristen, Bestätigung,
//! Wartung, Verdichtung, Graphen, Backups, Rechte und ungültige Eingaben (Wegwerf-Datenbank je Test).
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use chrono::{Duration, DurationRound, Utc};
use http_body_util::BodyExt;
use patchwatch_server::config::Config;
use patchwatch_server::monitoring::{self, metrics, settings::Settings};
use patchwatch_server::{admin, AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

const PW: &str = "TESTWERT-passwort-0001";
const TOKEN: &str = "pw_TESTTOKEN-monitoring-0123456789abcdef";

/// `X-Forwarded-For` only counts from a trusted peer, and `oneshot` requests have none. So these tests stand in for a
/// reverse proxy on the loopback address.
fn router(st: AppState) -> Router {
    let proxy = std::net::SocketAddr::from(([127, 0, 0, 1], 40_000));
    patchwatch_server::router(st).layer(axum::Extension(axum::extract::ConnectInfo(proxy)))
}

fn app(pool: PgPool, extra: &'static [(&'static str, &'static str)]) -> Router {
    let cfg = Config::from_sources(None, &|k| {
        if k == "PATCHWATCH_TRUST_PROXY" {
            return Some("true".to_owned());
        }
        extra
            .iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| (*v).to_owned())
    })
    .unwrap();
    router(AppState::new(pool, cfg).unwrap())
}

struct Resp {
    status: StatusCode,
    json: Value,
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Resp {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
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
    Resp {
        status: parts.status,
        json: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

struct Sess {
    cookie: String,
    csrf: String,
}

impl Sess {
    fn h(&self) -> [(&str, &str); 2] {
        [
            ("cookie", self.cookie.as_str()),
            ("x-csrf-token", self.csrf.as_str()),
        ]
    }
}

async fn login(app: &Router, pool: &PgPool, name: &str, role: &str, ip: &str) -> Sess {
    admin::upsert_admin(pool, name, PW).await.unwrap();
    sqlx::query("UPDATE admin_users SET role = $2, status = 'active' WHERE username = $1")
        .bind(name)
        .bind(role)
        .execute(pool)
        .await
        .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/login")
        .header("x-forwarded-for", ip)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"username": name, "password": PW}).to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "Anmeldung {name}");
    let (parts, body) = resp.into_parts();
    let cookie = parts.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let v: Value = serde_json::from_slice(&body.collect().await.unwrap().to_bytes()).unwrap();
    Sess {
        cookie,
        csrf: v["csrf_token"].as_str().unwrap().to_owned(),
    }
}

async fn host(pool: &PgPool, name: &str, token: &str) -> i64 {
    sqlx::query_scalar("INSERT INTO hosts (name, token_hash) VALUES ($1, $2) RETURNING id")
        .bind(name)
        .bind(patchwatch_server::security::sha256(token))
        .fetch_one(pool)
        .await
        .unwrap()
}

fn result(name: &str, exit: i64, output: &str) -> Value {
    json!({"name": name, "exit_code": exit, "output": output, "truncated": false, "timed_out": false,
           "duration_ms": 12, "started_at": Utc::now().timestamp() - 1})
}

fn payload(results: Vec<Value>) -> Value {
    json!({
        "schema_version": 1, "agent_version": "test",
        "defined": [
            {"name": "load", "interval_secs": 60, "timeout_secs": 10, "category": "system"},
            {"name": "disk-root", "interval_secs": 300, "timeout_secs": 20, "category": "system", "max_check_attempts": 3},
            {"name": "backup-home", "interval_secs": 900, "timeout_secs": 10, "category": "backup", "max_check_attempts": 1},
        ],
        "results": results,
    })
}

async fn agent_post(app: &Router, body: Value) -> Resp {
    let auth = format!("Bearer {TOKEN}");
    call(
        app,
        Method::POST,
        "/api/v1/agent/checks",
        &[
            ("authorization", auth.as_str()),
            ("x-forwarded-for", "10.1.0.1"),
        ],
        Some(body),
    )
    .await
}

async fn events(pool: &PgPool) -> Vec<Value> {
    sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'service_notification' ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test]
async fn agent_results_create_services_states_metrics_and_history(pool: PgPool) {
    let app = app(pool.clone(), &[]);
    let hid = host(&pool, "web-01", TOKEN).await;
    let r = agent_post(
        &app,
        payload(vec![
            result(
                "load",
                0,
                "LOAD OK - Last 0.4 | load1=0.42;6;12;0 load5=0.30;6;12;0",
            ),
            result(
                "disk-root",
                1,
                "DISK WARNING - / 85 % | '/'=85GB;80;90;0;100",
            ),
        ]),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    // Die Antwort enthält nur die Zahl, nie Befehle oder Pfade.
    assert_eq!(r.json, json!({"accepted": 2}));

    type Row = (
        String,
        Option<i16>,
        String,
        i16,
        Option<String>,
        Option<i16>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT name, state, state_type, attempt, output, max_attempts FROM monitor_services WHERE host_id = $1 ORDER BY name",
    )
    .bind(hid)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].0, "backup-home");
    assert_eq!(rows[0].1, None, "noch kein Ergebnis");
    assert_eq!(rows[0].5, Some(1));
    assert_eq!(
        (rows[1].1, rows[1].2.as_str(), rows[1].3),
        (Some(1), "soft", 1)
    );
    assert_eq!(rows[1].4.as_deref(), Some("DISK WARNING - / 85 %"));
    assert_eq!((rows[2].1, rows[2].2.as_str()), (Some(0), "hard"));

    let m: Vec<(String, String, f64)> = sqlx::query_as(
        "SELECT m.label, m.unit, m.last_value FROM monitor_metrics m JOIN monitor_services s ON s.id = m.service_id \
         WHERE s.host_id = $1 ORDER BY m.label",
    )
    .bind(hid)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        m[0],
        ("/".into(), "B".into(), 85.0 * 1024.0 * 1024.0 * 1024.0)
    );
    assert_eq!(m[1], ("load1".into(), "".into(), 0.42));
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM monitor_samples")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 3);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM monitor_results")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 2);

    // Nicht mehr definierte Checks werden ausgeblendet, nicht gelöscht; sie kommen zurück, sobald sie wieder definiert sind.
    let mut p = payload(vec![]);
    p["defined"].as_array_mut().unwrap().remove(1);
    assert_eq!(agent_post(&app, p).await.status, StatusCode::OK);
    let retired: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT retired_at FROM monitor_services WHERE name = 'disk-root'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(retired.is_some());
    assert_eq!(
        agent_post(&app, payload(vec![])).await.status,
        StatusCode::OK
    );
    let retired: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT retired_at FROM monitor_services WHERE name = 'disk-root'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(retired.is_none());
}

#[sqlx::test]
async fn agent_endpoint_rejects_bad_tokens_and_bad_payloads(pool: PgPool) {
    let app = app(pool.clone(), &[]);
    host(&pool, "web-01", TOKEN).await;
    let bad = call(
        &app,
        Method::POST,
        "/api/v1/agent/checks",
        &[
            ("authorization", "Bearer pw_falsch"),
            ("x-forwarded-for", "10.1.0.2"),
        ],
        Some(payload(vec![])),
    )
    .await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    let none = call(
        &app,
        Method::POST,
        "/api/v1/agent/checks",
        &[],
        Some(payload(vec![])),
    )
    .await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED);
    // Ergebnis ohne Definition, doppelte Namen, falsche Version, feindlicher Name, zu lange Ausgabe.
    let mut cases = vec![payload(vec![result("unbekannt", 0, "OK")])];
    let mut p = payload(vec![]);
    p["schema_version"] = json!(9);
    cases.push(p);
    let mut p = payload(vec![]);
    p["defined"][0]["name"] = json!("../../etc/passwd");
    cases.push(p);
    cases.push(payload(vec![
        result("load", 0, "OK"),
        result("load", 0, "OK"),
    ]));
    cases.push(payload(vec![result("load", 0, &"x".repeat(60_000))]));
    let mut p = payload(vec![]);
    p["defined"][0]["interval_secs"] = json!(1);
    cases.push(p);
    for c in cases {
        let r = agent_post(&app, c).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM monitor_services")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0, "ungültige Nutzlast ändert nichts");
}

#[sqlx::test]
async fn soft_problems_become_hard_and_notify_once_then_recover(pool: PgPool) {
    let app = app(pool.clone(), &[]);
    host(&pool, "web-01", TOKEN).await;
    for _ in 0..4 {
        let r = agent_post(
            &app,
            payload(vec![result("disk-root", 2, "DISK CRITICAL - / 95 %")]),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK);
    }
    let ev = events(&pool).await;
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(ev[0]["type"], "problem");
    assert_eq!(ev[0]["state"], "CRITICAL");
    assert_eq!(ev[0]["host"], "web-01");
    agent_post(&app, payload(vec![result("disk-root", 0, "DISK OK")])).await;
    let ev = events(&pool).await;
    assert_eq!(ev.len(), 2);
    assert_eq!(ev[1]["type"], "recovery");
    // Timeout und unbekannter Exit-Code sind UNKNOWN; backup-home ist beim ersten Fehler hart (max_check_attempts 1).
    let mut t = result("backup-home", 0, "");
    t["timed_out"] = json!(true);
    t["exit_code"] = Value::Null;
    t["duration_ms"] = json!(10_000);
    agent_post(&app, payload(vec![t])).await;
    let (state, kind, out): (i16, String, String) = sqlx::query_as(
        "SELECT state, state_type, output FROM monitor_services WHERE name = 'backup-home'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((state, kind.as_str()), (3, "hard"));
    assert!(out.contains("Zeitüberschreitung nach 10 s"), "{out}");
    assert_eq!(events(&pool).await.len(), 3);
}

async fn passive_service(app: &Router, s: &Sess, name: &str, fresh: i64) -> (i64, String) {
    let r = call(
        app,
        Method::POST,
        "/api/v1/monitoring/services",
        &s.h(),
        Some(
            json!({"kind": "passive", "name": name, "category": "other", "freshness_secs": fresh, "stale_state": "critical"}),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    (
        r.json["id"].as_i64().unwrap(),
        r.json["token"].as_str().unwrap().to_owned(),
    )
}

async fn passive_post(app: &Router, token: &str, body: Value, ip: &str) -> Resp {
    let auth = format!("Bearer {token}");
    call(
        app,
        Method::POST,
        "/api/v1/passive",
        &[("authorization", auth.as_str()), ("x-forwarded-for", ip)],
        Some(body),
    )
    .await
}

#[sqlx::test]
async fn passive_checks_with_their_own_token(pool: PgPool) {
    let app = app(pool.clone(), &[]);
    let op = login(&app, &pool, "betreiber", "operator", "10.2.0.1").await;
    let (id, token) = passive_service(&app, &op, "nas-backup", 26 * 3600).await;
    assert!(token.starts_with("pwp_"));
    let (_, other) = passive_service(&app, &op, "db-backup", 3600).await;
    let r = passive_post(
        &app,
        &token,
        json!({"exit_code": 0, "output": "OK - Backup fertig | size=12GB duration=345s"}),
        "10.2.0.9",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json, json!({"accepted": true, "state": "OK"}));
    let (state, other_state): (Option<i16>, Option<i16>) = sqlx::query_as(
        "SELECT (SELECT state FROM monitor_services WHERE id = $1), (SELECT state FROM monitor_services WHERE name = 'db-backup')",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (state, other_state),
        (Some(0), None),
        "ein Token meldet nur seinen Service"
    );
    // Falscher Token, Agent-Token, ungültiger Exit-Code, zu lange Ausgabe.
    assert_eq!(
        passive_post(&app, "pwp_falsch", json!({"exit_code": 0}), "10.2.0.9")
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    // The token is checked before the content.
    assert_eq!(
        passive_post(&app, "pwp_falsch", json!("no check result"), "10.2.0.9")
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    host(&pool, "web-01", TOKEN).await;
    assert_eq!(
        passive_post(&app, TOKEN, json!({"exit_code": 0}), "10.2.0.9")
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        passive_post(&app, &other, json!({"exit_code": 300}), "10.2.0.9")
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        passive_post(
            &app,
            &other,
            json!({"exit_code": 0, "output": "x".repeat(20_000)}),
            "10.2.0.9"
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    // Neuer Token: der alte gilt sofort nicht mehr.
    let r = call(
        &app,
        Method::POST,
        &format!("/api/v1/monitoring/services/{id}/token"),
        &op.h(),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let fresh = r.json["token"].as_str().unwrap();
    assert_eq!(
        passive_post(&app, &token, json!({"exit_code": 0}), "10.2.0.9")
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        passive_post(
            &app,
            fresh,
            json!({"exit_code": 2, "output": "CRITICAL - restic: Repository gesperrt"}),
            "10.2.0.9"
        )
        .await
        .status,
        StatusCode::OK
    );
    // Detail: der letzte Erfolg bleibt sichtbar, auch wenn der Check inzwischen kritisch ist.
    let r = call(
        &app,
        Method::GET,
        &format!("/api/v1/monitoring/services/{id}"),
        &op.h(),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["state_name"], "CRITICAL");
    assert!(r.json["last_ok_at"].is_string());
    // Performance-Daten eines passiven Ergebnisses werden zu Messreihen.
    let labels: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT m.label FROM monitor_metrics m JOIN monitor_samples s ON s.metric_id = m.id \
         WHERE m.service_id = $1 ORDER BY 1",
    )
    .bind(id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(labels, ["duration", "size"]);
    // Aktivitätsprotokoll.
    let actions: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_log ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(actions.contains(&"monitoring.service_created".to_owned()));
    assert!(actions.contains(&"monitoring.token_rotated".to_owned()));
}

#[sqlx::test]
async fn missing_reports_become_critical_after_the_deadline(pool: PgPool) {
    let app = app(pool.clone(), &[]);
    let op = login(&app, &pool, "betreiber", "operator", "10.3.0.1").await;
    let (id, token) = passive_service(&app, &op, "nas-backup", 120).await;
    let (never, _) = passive_service(&app, &op, "neu-backup", 120).await;
    passive_post(
        &app,
        &token,
        json!({"exit_code": 0, "output": "OK - fertig"}),
        "10.3.0.9",
    )
    .await;
    assert_eq!(
        monitoring::check_freshness(&pool, Utc::now())
            .await
            .unwrap(),
        0
    );
    // Drei Minuten später: beide über der Frist.
    let later = Utc::now() + Duration::minutes(3);
    assert_eq!(monitoring::check_freshness(&pool, later).await.unwrap(), 2);
    let rows: Vec<(i64, i16, String, String)> =
        sqlx::query_as("SELECT id, state, state_type, output FROM monitor_services ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    let get = |i: i64| rows.iter().find(|r| r.0 == i).unwrap();
    assert_eq!((get(id).1, get(id).2.as_str()), (2, "hard"));
    assert!(
        get(id).3.starts_with("CRITICAL - Keine Meldung seit"),
        "{}",
        get(id).3
    );
    assert!(
        get(never).3.contains("Noch nie gemeldet"),
        "{}",
        get(never).3
    );
    let ev = events(&pool).await;
    assert_eq!(ev.len(), 2, "{ev:?}");
    assert!(ev
        .iter()
        .all(|e| e["type"] == "problem" && e["state"] == "CRITICAL"));
    // Gleich danach nicht noch einmal (die Frist beginnt mit dem erzeugten Ergebnis neu).
    assert_eq!(
        monitoring::check_freshness(&pool, later + Duration::seconds(30))
            .await
            .unwrap(),
        0
    );
    // Der nächste echte Erfolg ist die Entwarnung.
    passive_post(
        &app,
        &token,
        json!({"exit_code": 0, "output": "OK - wieder da"}),
        "10.3.0.9",
    )
    .await;
    assert_eq!(events(&pool).await.last().unwrap()["type"], "recovery");
}

#[sqlx::test]
async fn acknowledge_and_maintenance_silence_notifications(pool: PgPool) {
    let app = app(pool.clone(), &[]);
    let op = login(&app, &pool, "betreiber", "operator", "10.4.0.1").await;
    let viewer = login(&app, &pool, "leser", "viewer", "10.4.0.2").await;
    let (id, token) = passive_service(&app, &op, "nas-backup", 3600).await;
    let ack = |s: &Sess, comment: &str| {
        let h: Vec<(String, String)> = s
            .h()
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect();
        let app = app.clone();
        let comment = comment.to_owned();
        async move {
            let h: Vec<(&str, &str)> = h.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
            call(
                &app,
                Method::POST,
                &format!("/api/v1/monitoring/services/{id}/ack"),
                &h,
                Some(json!({"comment": comment})),
            )
            .await
        }
    };
    // Ohne Problem gibt es nichts zu bestätigen.
    assert_eq!(ack(&op, "x").await.status, StatusCode::CONFLICT);
    passive_post(
        &app,
        &token,
        json!({"exit_code": 2, "output": "CRITICAL - Fehler"}),
        "10.4.0.9",
    )
    .await;
    assert_eq!(events(&pool).await.len(), 1);
    assert_eq!(ack(&viewer, "x").await.status, StatusCode::FORBIDDEN);
    assert_eq!(
        ack(&op, &"x".repeat(501)).await.status,
        StatusCode::BAD_REQUEST
    );
    let r = ack(&op, "Wir kümmern uns").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["ack"]["by"], "betreiber");
    // Wiederholung (Einstellung 240 min) wäre fällig, aber bestätigt: keine Meldung.
    sqlx::query(
        "UPDATE monitor_services SET notified_at = now() - interval '5 hours' WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    passive_post(
        &app,
        &token,
        json!({"exit_code": 2, "output": "CRITICAL - Fehler"}),
        "10.4.0.9",
    )
    .await;
    assert_eq!(events(&pool).await.len(), 1);
    // Wartung für alle Checks: auch der Wechsel zu WARNING (neues hartes Problem, Bestätigung endet) bleibt still.
    let ends = (Utc::now() + Duration::hours(1)).to_rfc3339();
    let r = call(
        &app,
        Method::POST,
        "/api/v1/monitoring/maintenance",
        &op.h(),
        Some(json!({"ends_at": ends, "comment": "Umbau"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    let mid = r.json["id"].as_i64().unwrap();
    passive_post(
        &app,
        &token,
        json!({"exit_code": 1, "output": "WARNING - langsam"}),
        "10.4.0.9",
    )
    .await;
    assert_eq!(events(&pool).await.len(), 1);
    let d = call(
        &app,
        Method::GET,
        &format!("/api/v1/monitoring/services/{id}"),
        &viewer.h(),
        None,
    )
    .await;
    assert_eq!(d.json["in_maintenance"], true);
    assert!(
        d.json["ack"].is_null(),
        "harter Wechsel beendet die Bestätigung"
    );
    // Fenster entfernen: das nächste Ergebnis meldet das Problem.
    let r = call(
        &app,
        Method::DELETE,
        &format!("/api/v1/monitoring/maintenance/{mid}"),
        &op.h(),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    passive_post(
        &app,
        &token,
        json!({"exit_code": 1, "output": "WARNING - langsam"}),
        "10.4.0.9",
    )
    .await;
    let ev = events(&pool).await;
    assert_eq!(ev.len(), 2);
    assert_eq!(ev[1]["state"], "WARNING");
    // Ungültige Fenster.
    for body in [
        json!({"ends_at": (Utc::now() - Duration::hours(1)).to_rfc3339()}),
        json!({"ends_at": (Utc::now() + Duration::days(40)).to_rfc3339()}),
        json!({"ends_at": ends, "host_id": 1, "service_id": id}),
    ] {
        let r = call(
            &app,
            Method::POST,
            "/api/v1/monitoring/maintenance",
            &op.h(),
            Some(body),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
    }
}

#[sqlx::test]
async fn rollup_is_idempotent_and_respects_retention(pool: PgPool) {
    let sid: i64 = sqlx::query_scalar(
        "INSERT INTO monitor_services (kind, name, token_hash) VALUES ('passive', 'x', 'h') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let mid: i64 = sqlx::query_scalar(
        "INSERT INTO monitor_metrics (service_id, label) VALUES ($1, 'v') RETURNING id",
    )
    .bind(sid)
    .fetch_one(&pool)
    .await
    .unwrap();
    let now = Utc::now().duration_trunc(Duration::hours(1)).unwrap() + Duration::minutes(30);
    // Rohwerte über 4 Tage, alle 30 Minuten: Werte 0..; die ältesten liegen jenseits der Aufbewahrung (48 h).
    for i in 0..(4 * 48) {
        sqlx::query("INSERT INTO monitor_samples (metric_id, at, value) VALUES ($1, $2, $3)")
            .bind(mid)
            .bind(now - Duration::minutes(30 * i))
            .bind(i as f64)
            .execute(&pool)
            .await
            .unwrap();
    }
    let set = Settings::default();
    let first = metrics::rollup(&pool, &set, now).await.unwrap();
    assert!(first.hourly > 90 && first.daily >= 4, "{first:?}");
    assert!(first.deleted_raw > 0, "{first:?}");
    let raw_left: i64 = sqlx::query_scalar("SELECT count(*) FROM monitor_samples")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(raw_left <= 2 * 48 + 2, "{raw_left}");
    let hourly: Vec<(i32, f64, f64, f64)> =
        sqlx::query_as("SELECT cnt, sum, min, max FROM monitor_samples_hourly ORDER BY bucket")
            .fetch_all(&pool)
            .await
            .unwrap();
    let total: i64 = hourly.iter().map(|h| i64::from(h.0)).sum();
    assert_eq!(
        total,
        4 * 48,
        "jeder Rohwert steckt genau einmal in den Stundenwerten"
    );
    // Zweiter Lauf ändert nichts an den Stundenwerten.
    metrics::rollup(&pool, &set, now + Duration::minutes(5))
        .await
        .unwrap();
    let again: Vec<(i32, f64, f64, f64)> =
        sqlx::query_as("SELECT cnt, sum, min, max FROM monitor_samples_hourly ORDER BY bucket")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(hourly, again);
    let daily_cnt: i64 = sqlx::query_scalar("SELECT sum(cnt)::bigint FROM monitor_samples_daily")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(daily_cnt, 4 * 48);
    // Graphen: 24 h aus Rohwerten, 7 Tage aus Stundenwerten, 365 Tage aus Tageswerten.
    for (span, res) in [(86_400, "raw"), (7 * 86_400, "hour"), (365 * 86_400, "day")] {
        let (r, _, points) = metrics::series(&pool, mid, span, &set, now).await.unwrap();
        assert_eq!(r, res);
        assert!(!points.is_empty(), "{res}");
        assert!(
            points.iter().all(|p| p.2 <= p.1 && p.1 <= p.3),
            "min <= avg <= max"
        );
    }
}

#[sqlx::test]
async fn ui_routes_rights_and_invalid_input(pool: PgPool) {
    let app = app(
        pool.clone(),
        &[("PATCHWATCH_MONITOR_ALLOWED_TARGETS", "192.168.1.0/24")],
    );
    let op = login(&app, &pool, "betreiber", "operator", "10.5.0.1").await;
    let viewer = login(&app, &pool, "leser", "viewer", "10.5.0.2").await;
    // Lesen darf jeder mit monitoring.read, Einrichten nur mit monitoring.write.
    assert_eq!(
        call(
            &app,
            Method::GET,
            "/api/v1/monitoring/services",
            &viewer.h(),
            None
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        call(&app, Method::GET, "/api/v1/monitoring/services", &[], None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let create = |body: Value| {
        let app = app.clone();
        let h: Vec<(String, String)> = op
            .h()
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect();
        async move {
            let h: Vec<(&str, &str)> = h.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
            call(
                &app,
                Method::POST,
                "/api/v1/monitoring/services",
                &h,
                Some(body),
            )
            .await
        }
    };
    let r = call(
        &app,
        Method::POST,
        "/api/v1/monitoring/services",
        &viewer.h(),
        Some(json!({"kind": "passive", "name": "x"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Externe Ziele: öffentlich ja, intern nur aus der Freigabe, Loopback/Metadaten nie.
    for (target, port, ok) in [
        ("93.184.215.14", Some(443), true),
        ("192.168.1.10", Some(22), true),
        ("192.168.2.10", Some(22), false),
        ("127.0.0.1", Some(22), false),
        ("169.254.169.254", Some(80), false),
        ("bad host!", Some(22), false),
        ("example.org", None, false),
        ("example.org", Some(70_000), false),
    ] {
        let r = create(
            json!({"kind": "external", "name": format!("t-{}", target.len()), "ext_type": "tcp",
                               "target": target, "port": port}),
        )
        .await;
        assert_eq!(r.status == StatusCode::CREATED, ok, "{target}: {}", r.json);
        if ok {
            sqlx::query("DELETE FROM monitor_services WHERE kind = 'external'")
                .execute(&pool)
                .await
                .unwrap();
        }
    }
    for url in [
        "file:///etc/passwd",
        "http://user:pw@example.org/",
        "http://10.0.0.1/",
        "gopher://x",
    ] {
        let r =
            create(json!({"kind": "external", "name": "web", "ext_type": "http", "target": url}))
                .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{url}");
    }
    let r = create(json!({"kind": "external", "name": "web", "ext_type": "http", "target": "https://example.org/health",
                          "interval_secs": 30})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "Intervall unter 60 s");
    let r = create(json!({"kind": "external", "name": "web", "ext_type": "http", "target": "https://example.org/health"})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    assert_eq!(r.json["category"], "reachability");
    assert!(r.json.get("token").is_none());
    let id = r.json["id"].as_i64().unwrap();
    assert_eq!(
        create(
            json!({"kind": "external", "name": "web", "ext_type": "ping", "target": "example.org"})
        )
        .await
        .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        create(json!({"kind": "agent", "name": "x"})).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        create(json!({"kind": "passive", "name": "a b"}))
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    // Ändern: nur bekannte Felder; SQL in der Suche ist nur Text.
    let r = call(
        &app,
        Method::PATCH,
        &format!("/api/v1/monitoring/services/{id}"),
        &op.h(),
        Some(json!({"max_attempts": 5, "notify": false})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(
        (r.json["max_attempts"].as_i64(), r.json["notify"].as_bool()),
        (Some(5), Some(false))
    );
    let r = call(
        &app,
        Method::PATCH,
        &format!("/api/v1/monitoring/services/{id}"),
        &op.h(),
        Some(json!({"token_hash": "x"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = call(
        &app,
        Method::GET,
        "/api/v1/monitoring/services?q=%27%3B%20DROP%20TABLE%20hosts%3B--",
        &viewer.h(),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 0);
    assert_eq!(
        call(
            &app,
            Method::GET,
            "/api/v1/monitoring/services?category=root",
            &viewer.h(),
            None
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &app,
            Method::GET,
            "/api/v1/monitoring/metrics/1/series?range=2h",
            &viewer.h(),
            None
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &app,
            Method::GET,
            "/api/v1/monitoring/metrics/999/series?range=24h",
            &viewer.h(),
            None
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    // Einstellungen: Lesen mit settings.read, Schreiben mit settings.write und gültigen Werten.
    let r = call(
        &app,
        Method::GET,
        "/api/v1/monitoring/settings",
        &viewer.h(),
        None,
    )
    .await;
    assert_eq!(r.json["settings"]["raw_hours"], 48);
    let mut s = r.json["settings"].clone();
    s["raw_hours"] = json!(2);
    assert_eq!(
        call(
            &app,
            Method::PUT,
            "/api/v1/monitoring/settings",
            &op.h(),
            Some(s.clone())
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    s["raw_hours"] = json!(24);
    assert_eq!(
        call(
            &app,
            Method::PUT,
            "/api/v1/monitoring/settings",
            &viewer.h(),
            Some(s.clone())
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &app,
            Method::PUT,
            "/api/v1/monitoring/settings",
            &op.h(),
            Some(s)
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(Settings::load(&pool).await.raw_hours, 24);
    // Löschen.
    assert_eq!(
        call(
            &app,
            Method::DELETE,
            &format!("/api/v1/monitoring/services/{id}"),
            &viewer.h(),
            None
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &app,
            Method::DELETE,
            &format!("/api/v1/monitoring/services/{id}"),
            &op.h(),
            None
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
}

#[sqlx::test]
async fn invalid_allowlist_is_a_startup_error(pool: PgPool) {
    drop(pool);
    let r = Config::from_sources(None, &|k| {
        (k == "PATCHWATCH_MONITOR_ALLOWED_TARGETS").then(|| "10.0.0.0/99".to_owned())
    });
    assert!(r.is_err());
}

/// Die Migration ändert nichts Bestehendes: Hosts und Reports aus dem Stand vor 0029 bleiben unverändert.
#[sqlx::test(migrations = false)]
async fn migration_0029_keeps_existing_rows(pool: PgPool) {
    let all = sqlx::migrate::Migrator::new(std::path::Path::new("./migrations"))
        .await
        .unwrap();
    let mut before = sqlx::migrate::Migrator::new(std::path::Path::new("./migrations"))
        .await
        .unwrap();
    before.migrations = std::borrow::Cow::Owned(
        all.migrations
            .iter()
            .filter(|m| m.version <= 28)
            .cloned()
            .collect(),
    );
    before.run(&pool).await.unwrap();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO hosts (name, token_hash, updates_pending, docker_state) VALUES ('alt', 'h', 3, 'ok') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO settings (key, value) VALUES ('stale_after_hours', '30')")
        .execute(&pool)
        .await
        .unwrap();
    all.run(&pool).await.unwrap();
    let (name, pending, docker): (String, Option<i32>, Option<String>) =
        sqlx::query_as("SELECT name, updates_pending, docker_state FROM hosts WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (name.as_str(), pending, docker.as_deref()),
        ("alt", Some(3), Some("ok"))
    );
    let stale: Value =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'stale_after_hours'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stale, json!(30));
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM monitor_services")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

/// The Grafana data source has its own token: without a configured one the routes do not exist, and neither a user session
/// nor a wrong token is enough.
#[sqlx::test]
async fn grafana_datasource_needs_its_own_token(pool: PgPool) {
    const TOKEN: &str = "TESTWERT-grafana-0123456789abcdef";
    const ROUTES: [&str; 7] = [
        "status/buildinfo",
        "labels",
        "label/host/values",
        "series",
        "metadata",
        "query",
        "query_range",
    ];
    let bearer = format!("Bearer {TOKEN}");
    let off = app(pool.clone(), &[]);
    let on = app(pool.clone(), &[("PATCHWATCH_GRAFANA_TOKEN", TOKEN)]);
    let s = login(&on, &pool, "chef", "admin", "10.9.0.1").await;
    for route in ROUTES {
        let path = format!("/api/v1/grafana/prom/api/v1/{route}");
        let good = [("authorization", bearer.as_str())];
        let wrong = [("authorization", "Bearer TESTWERT-falsch-0123456789abcdefg")];
        let r = call(&off, Method::GET, &path, &good, None).await;
        assert_eq!(
            r.status,
            StatusCode::NOT_FOUND,
            "ohne Token in der Konfiguration: {route}"
        );
        for headers in [&[][..], &wrong[..], &s.h()[..]] {
            let r = call(&on, Method::GET, &path, headers, None).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{route}");
        }
        let r = call(&on, Method::GET, &path, &good, None).await;
        assert_ne!(r.status, StatusCode::UNAUTHORIZED, "{route}");
        assert_ne!(r.status, StatusCode::NOT_FOUND, "{route}");
    }
}
