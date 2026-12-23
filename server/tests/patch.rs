//! Patch management: jobs for hosts with the write agent.
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use patchwatch_server::config::Config;
use patchwatch_server::{admin, router, security, worker, AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

const PASSWORD: &str = "ein-langes-test-passwort";
const ALL: [&str; 5] = [
    "refresh",
    "upgrade_security",
    "upgrade_all",
    "install",
    "remove",
];

struct Api {
    app: Router,
    pool: PgPool,
    session: String,
    csrf: String,
}

impl Api {
    async fn new(pool: PgPool) -> Self {
        let st = AppState::new(pool.clone(), Config::from_sources(None, &|_| None).unwrap());
        let app = router(st.unwrap());
        admin::upsert_admin(&pool, "admin", PASSWORD).await.unwrap();
        let mut api = Self {
            app,
            pool,
            session: String::new(),
            csrf: String::new(),
        };
        let login = json!({"username": "admin", "password": PASSWORD});
        let req = Request::post("/api/v1/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(login.to_string()))
            .unwrap();
        let r = api.app.clone().oneshot(req).await.unwrap();
        let cookie = r.headers()[header::SET_COOKIE].to_str().unwrap();
        api.session = cookie.split(';').next().unwrap().to_owned();
        let body = r.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&body).unwrap();
        api.csrf = body["csrf_token"].as_str().unwrap().to_owned();
        api
    }

    async fn host(&self, name: &str) -> i64 {
        sqlx::query_scalar("INSERT INTO hosts (name, token_hash) VALUES ($1, $2) RETURNING id")
            .bind(name)
            .bind(security::sha256(&format!("pw_{name}")))
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn send(&self, req: axum::http::request::Builder, body: Value) -> (StatusCode, Value) {
        let req = req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let r = self.app.clone().oneshot(req).await.unwrap();
        let status = r.status();
        let body = r.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn admin(&self, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"))
            .header("cookie", &self.session)
            .header("x-csrf-token", &self.csrf);
        self.send(req, body).await
    }

    async fn agent(&self, host: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let req = Request::post(format!("/api/v1/agent/patch/{path}"))
            .header("authorization", format!("Bearer pw_{host}"));
        self.send(req, body).await
    }

    async fn next(&self, host: &str, allow: &[&str]) -> Value {
        let (status, body) = self.agent(host, "next", json!({ "allow": allow })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["job"].clone()
    }

    async fn order(&self, host: i64, action: &str, packages: &[&str]) -> (StatusCode, Value) {
        self.admin(
            Method::POST,
            &format!("/hosts/{host}/patch-jobs"),
            json!({"action": action, "packages": packages, "confirm_password": PASSWORD}),
        )
        .await
    }

    async fn jobs(&self, host: i64) -> Value {
        let path = format!("/hosts/{host}/patch-jobs");
        let (status, body) = self.admin(Method::GET, &path, Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }
}

fn result(ok: bool) -> Value {
    json!({"id": 0, "ok": ok, "exit_code": if ok { 0 } else { 100 }, "reason": null, "detail": null, "output": "Setting up htop\n"})
}

#[sqlx::test(migrations = "./migrations")]
async fn a_read_only_host_takes_no_jobs(pool: PgPool) {
    let api = Api::new(pool).await;
    let id = api.host("web1").await;
    assert_eq!(api.jobs(id).await["allow"], Value::Null);
    let (status, body) = api.order(id, "refresh", &[]).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(api.jobs(id).await["items"], json!([]));
    assert_eq!(
        api.order(999_999, "refresh", &[]).await.0,
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn a_job_is_handed_out_once_and_keeps_its_result(pool: PgPool) {
    let api = Api::new(pool).await;
    let id = api.host("web1").await;
    api.host("web2").await;
    assert_eq!(api.next("web1", &ALL).await, Value::Null);
    assert_eq!(api.next("web2", &ALL).await, Value::Null);
    let (_, host) = api
        .admin(Method::GET, &format!("/hosts/{id}"), Value::Null)
        .await;
    assert_eq!(host["patch_actions"], json!(ALL));

    let (status, body) = api.order(id, "install", &["htop", "htop"]).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let job = body["id"].as_i64().unwrap();
    // One at a time.
    assert_eq!(api.order(id, "refresh", &[]).await.0, StatusCode::CONFLICT);

    // Only its own host gets it.
    assert_eq!(api.next("web2", &ALL).await, Value::Null);
    assert_eq!(
        api.next("web1", &ALL).await,
        json!({"id": job, "action": "install", "packages": ["htop"]})
    );
    assert_eq!(api.jobs(id).await["items"][0]["status"], "running");
    let path = format!("{job}/result");
    assert_eq!(
        api.agent("web2", &path, result(true)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        api.agent("web1", &path, result(true)).await.0,
        StatusCode::NO_CONTENT
    );
    // Sent again because the answer was lost: the agent may forget it.
    assert_eq!(
        api.agent("web1", &path, result(false)).await.0,
        StatusCode::CONFLICT
    );
    let (_, one) = api
        .admin(Method::GET, &format!("/patch-jobs/{job}"), Value::Null)
        .await;
    assert_eq!(one["status"], "done");
    assert_eq!(one["exit_code"], 0);
    assert_eq!(one["requested_by"], "admin");
    assert_eq!(one["output"], "Setting up htop\n");
    let list = api.jobs(id).await;
    assert!(list["items"][0].get("output").is_none(), "{list}");
    // The overview has to show the new state soon.
    let wanted: bool =
        sqlx::query_scalar("SELECT report_requested_at IS NOT NULL FROM hosts WHERE id = $1")
            .bind(id)
            .fetch_one(&api.pool)
            .await
            .unwrap();
    assert!(wanted);
    let audit: String =
        sqlx::query_scalar("SELECT target FROM audit_log WHERE action = 'hosts.patch_requested'")
            .fetch_one(&api.pool)
            .await
            .unwrap();
    assert_eq!(audit, "web1: install htop");
}

#[sqlx::test(migrations = "./migrations")]
async fn only_known_actions_and_real_package_names_are_accepted(pool: PgPool) {
    let api = Api::new(pool).await;
    let id = api.host("web1").await;
    api.next("web1", &["refresh", "install", "rm -rf"]).await;
    assert_eq!(api.jobs(id).await["allow"], json!(["refresh", "install"]));
    // The host's own file does not allow it.
    assert_eq!(
        api.order(id, "remove", &["htop"]).await.0,
        StatusCode::CONFLICT
    );
    let many: Vec<String> = (0..51).map(|i| format!("package{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    for (action, packages) in [
        ("reboot", &[][..]),
        ("install", &[]),
        ("install", &["-o"]),
        ("install", &["htop-"]),
        ("install", &["../x.deb"]),
        ("install", &["htop=1.0"]),
        ("install", &["a b"]),
        ("install", &["h"]),
        ("install", &many),
        ("refresh", &["htop"]),
    ] {
        let (status, body) = api.order(id, action, packages).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{action} {packages:?} {body}"
        );
    }
    assert_eq!(api.jobs(id).await["items"], json!([]));
}

/// The code of the authenticator app confirms as well, but every code only once and no recovery code.
#[sqlx::test(migrations = "./migrations")]
async fn a_job_can_be_confirmed_with_a_two_factor_code(pool: PgPool) {
    use patchwatch_server::totp;
    let api = Api::new(pool).await;
    let id = api.host("web1").await;
    api.next("web1", &ALL).await;
    let (status, setup) = api
        .admin(
            Method::POST,
            "/auth/2fa/setup",
            json!({"confirm_password": PASSWORD}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{setup}");
    let secret = totp::base32_decode(setup["secret"].as_str().unwrap()).unwrap();
    let step = u64::try_from(chrono::Utc::now().timestamp()).unwrap() / totp::STEP_SECS;
    let code = |step| format!("{:06}", totp::code_for_step(&secret, step));
    let (status, on) = api
        .admin(
            Method::POST,
            "/auth/2fa/enable",
            json!({"code": code(step - 1)}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{on}");
    let path = format!("/hosts/{id}/patch-jobs");
    let order = |code: String| {
        let body = json!({"action": "upgrade_all", "confirm_code": code});
        api.admin(Method::POST, &path, body)
    };
    let recovery = on["recovery_codes"][0].as_str().unwrap().to_owned();
    assert_eq!(order(recovery).await.0, StatusCode::FORBIDDEN);
    let (status, body) = order(code(step)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(order(code(step)).await.0, StatusCode::FORBIDDEN);
}

/// Windows names software by the ID of winget, which would be no package name on Linux and the other way round.
#[sqlx::test(migrations = "./migrations")]
async fn a_windows_host_takes_ids_of_winget(pool: PgPool) {
    let api = Api::new(pool).await;
    let (win, linux) = (api.host("pc1").await, api.host("web1").await);
    sqlx::query("UPDATE hosts SET os_id = 'windows' WHERE id = $1")
        .bind(win)
        .execute(&api.pool)
        .await
        .unwrap();
    api.next("pc1", &ALL).await;
    api.next("web1", &ALL).await;
    for (host, name) in [(win, "htop"), (win, "--id.x"), (linux, "7zip.7Zip")] {
        let (status, body) = api.order(host, "install", &[name]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name} {body}");
    }
    let (status, body) = api.order(win, "install", &["Notepad++.Notepad++"]).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let job = api.next("pc1", &ALL).await;
    assert_eq!(job["packages"], json!(["Notepad++.Notepad++"]));
    // Codes of winget are negative.
    let path = format!("{}/result", job["id"]);
    let mut r = result(false);
    r["exit_code"] = json!(-1_978_335_216);
    r["reason"] = json!("no_machine_installer");
    assert_eq!(api.agent("pc1", &path, r).await.0, StatusCode::NO_CONTENT);
    assert_eq!(api.jobs(win).await["items"][0]["exit_code"], -1_978_335_216);
}

/// A stolen session must not be enough to change a host.
#[sqlx::test(migrations = "./migrations")]
async fn a_job_needs_the_own_password(pool: PgPool) {
    let api = Api::new(pool).await;
    let id = api.host("web1").await;
    api.next("web1", &ALL).await;
    let path = format!("/hosts/{id}/patch-jobs");
    for body in [
        json!({"action": "upgrade_all"}),
        json!({"action": "upgrade_all", "confirm_password": "falsch"}),
    ] {
        let (status, _) = api.admin(Method::POST, &path, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    // No passkey, no second factor: neither can be used to get around the password.
    for body in [
        json!({"action": "upgrade_all", "confirm_code": "000000"}),
        json!({"action": "upgrade_all", "confirm_passkey": {"ceremony": "x", "credential": {
            "id": "AA", "rawId": "AA", "type": "public-key",
            "response": {"authenticatorData": "AA", "clientDataJSON": "AA", "signature": "AA"}}}}),
    ] {
        let (status, body) = api.admin(Method::POST, &path, body).await;
        assert!(
            status == StatusCode::FORBIDDEN || status == StatusCode::BAD_REQUEST,
            "{status} {body}"
        );
    }
    let (status, _) = api
        .admin(Method::POST, "/auth/passkey/confirm/start", Value::Null)
        .await;
    assert_ne!(status, StatusCode::OK);
    // Reading the package lists anew changes nothing.
    let (status, _) = api
        .admin(Method::POST, &path, json!({"action": "refresh"}))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_waiting_job_can_be_canceled_a_running_one_not(pool: PgPool) {
    let api = Api::new(pool).await;
    let id = api.host("web1").await;
    api.next("web1", &ALL).await;
    let job = api.order(id, "refresh", &[]).await.1["id"].clone();
    let path = format!("/patch-jobs/{job}");
    let cancel = || api.admin(Method::DELETE, &path, Value::Null);
    assert_eq!(cancel().await.0, StatusCode::NO_CONTENT);
    assert_eq!(cancel().await.0, StatusCode::CONFLICT);
    assert_eq!(api.next("web1", &ALL).await, Value::Null);
    assert_eq!(api.jobs(id).await["items"][0]["status"], "canceled");

    let job = api.order(id, "refresh", &[]).await.1["id"].clone();
    api.next("web1", &ALL).await;
    let path = format!("/patch-jobs/{job}");
    let (status, _) = api.admin(Method::DELETE, &path, Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[sqlx::test(migrations = "./migrations")]
async fn switching_back_to_read_only_drops_waiting_jobs(pool: PgPool) {
    let api = Api::new(pool).await;
    let id = api.host("web1").await;
    api.next("web1", &ALL).await;
    api.order(id, "upgrade_all", &[]).await;
    assert_eq!(api.next("web1", &[]).await, Value::Null);
    let jobs = api.jobs(id).await;
    assert_eq!(jobs["allow"], Value::Null);
    assert_eq!(jobs["items"][0]["status"], "canceled");
    assert_eq!(jobs["items"][0]["reason"], "write_mode_off");
    // Back again: nothing old starts.
    assert_eq!(api.next("web1", &ALL).await, Value::Null);
}

/// The agent hands over its result before it asks again. If it asks although a job is running, it never got that job.
#[sqlx::test(migrations = "./migrations")]
async fn an_unanswered_job_is_lost_and_never_repeated(pool: PgPool) {
    let api = Api::new(pool).await;
    let id = api.host("web1").await;
    api.next("web1", &ALL).await;
    api.order(id, "upgrade_all", &[]).await;
    assert_ne!(api.next("web1", &ALL).await, Value::Null);
    assert_eq!(api.next("web1", &ALL).await, Value::Null);
    let jobs = api.jobs(id).await;
    assert_eq!(jobs["items"][0]["status"], "lost");
    assert_eq!(jobs["items"][0]["reason"], "no_result");

    // The host does not ask any more at all.
    let job = api.order(id, "upgrade_all", &[]).await.1["id"].clone();
    api.next("web1", &ALL).await;
    let job = job.as_i64().unwrap();
    sqlx::query("UPDATE patch_jobs SET started_at = now() - interval '4 hours' WHERE id = $1")
        .bind(job)
        .execute(&api.pool)
        .await
        .unwrap();
    assert_eq!(api.jobs(id).await["items"][0]["status"], "lost");
    // A late result is still better than none.
    let (status, _) = api
        .agent("web1", &format!("{job}/result"), result(true))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(api.jobs(id).await["items"][0]["status"], "done");
}

/// A host that was switched off for a week must not suddenly install something nobody remembers.
#[sqlx::test(migrations = "./migrations")]
async fn a_job_nobody_fetched_expires_after_a_day(pool: PgPool) {
    let api = Api::new(pool).await;
    let id = api.host("web1").await;
    api.next("web1", &ALL).await;
    api.order(id, "upgrade_all", &[]).await;
    sqlx::query("UPDATE patch_jobs SET created_at = now() - interval '25 hours'")
        .execute(&api.pool)
        .await
        .unwrap();
    assert_eq!(api.next("web1", &ALL).await, Value::Null);
    let jobs = api.jobs(id).await;
    assert_eq!(jobs["items"][0]["status"], "canceled");
    assert_eq!(jobs["items"][0]["reason"], "expired");
}

#[sqlx::test(migrations = "./migrations")]
async fn what_an_agent_sends_is_cleaned_and_limited(pool: PgPool) {
    let api = Api::new(pool).await;
    let id = api.host("web1").await;
    api.next("web1", &ALL).await;
    let job = api.order(id, "install", &["htop"]).await.1["id"].clone();
    api.next("web1", &ALL).await;
    let path = format!("{job}/result");
    let mut r = result(false);
    r["reason"] = json!("<b>x</b>");
    assert_eq!(
        api.agent("web1", &path, r.clone()).await.0,
        StatusCode::BAD_REQUEST
    );
    r["reason"] = json!("package_not_found");
    r["detail"] = json!(format!("ht\u{0}op\u{1b}[1m{}", "x".repeat(1000)));
    // The largest output of an agent, with every character escaped in JSON.
    r["output"] = json!("\"".repeat(64 * 1024));
    assert_eq!(
        api.agent("web1", &path, r.clone()).await.0,
        StatusCode::NO_CONTENT
    );
    let (_, one) = api
        .admin(Method::GET, &format!("/patch-jobs/{job}"), Value::Null)
        .await;
    assert_eq!(one["status"], "failed");
    assert_eq!(one["reason"], "package_not_found");
    let detail = one["detail"].as_str().unwrap();
    assert!(detail.starts_with("htop[1mx") && detail.len() == 300);
    assert_eq!(one["output"].as_str().unwrap().len(), 64 * 1024);
}

#[sqlx::test(migrations = "./migrations")]
async fn old_jobs_are_deleted_open_ones_stay(pool: PgPool) {
    let api = Api::new(pool.clone()).await;
    let id = api.host("web1").await;
    sqlx::query(
        "INSERT INTO patch_jobs (host_id, action, status, requested_by, finished_at) VALUES \
         ($1, 'refresh', 'done', 'a', now() - interval '200 days'), \
         ($1, 'refresh', 'done', 'b', now() - interval '10 days'), ($1, 'refresh', 'queued', 'c', NULL)",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let st = AppState::new(pool.clone(), Config::from_sources(None, &|_| None).unwrap());
    worker::cleanup(&st.unwrap()).await.unwrap();
    let left: Vec<String> =
        sqlx::query_scalar("SELECT requested_by FROM patch_jobs ORDER BY requested_by")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(left, ["b", "c"]);
}
