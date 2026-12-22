//! Memory use of what agents and the SBOM worker send. The server reads the text straight into the few fields it needs. A
//! general tree of values in between takes up to 80 times the size of the text, and nobody but the sender decides how much
//! of the text is useful.
//!
//! A single test function on purpose, see `common/peak.rs`.

#[path = "common/peak.rs"]
mod peak;

use axum::body::{Body, Bytes};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use futures_util::{future::join_all, stream};
use patchwatch_server::config::Config;
use patchwatch_server::{router, security, AppState};
use peak::peak_mib;
use sqlx::PgPool;
use std::convert::Infallible;
use std::time::Duration;
use tower::ServiceExt;

const MIB: usize = 1024 * 1024;
const HOSTS: usize = 10;
const WORKER: &str = "TESTWERT-worker-token-0123456789abcdef";

/// Sends the body in pieces, as it arrives over the network.
async fn send(app: Router, route: String, token: String, body: Bytes) -> StatusCode {
    const PIECE: usize = 64 * 1024;
    let pieces = (0..body.len()).step_by(PIECE).map(move |at| {
        let piece = &body[at..body.len().min(at + PIECE)];
        Ok::<_, Infallible>(Bytes::copy_from_slice(piece))
    });
    let (method, path) = route.split_once(' ').unwrap();
    let req = Request::builder()
        .method(method)
        .uri(format!("/api/v1/{path}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream::iter(pieces)))
        .unwrap();
    app.oneshot(req).await.unwrap().status()
}

/// `len` bytes of the same entry again and again.
fn many(entry: &str, len: usize) -> String {
    vec![entry; len / (entry.len() + 1)].join(",")
}

fn report(field: &str) -> String {
    format!(
        r#"{{"schema_version":2,"hostname":"host","os":{{"id":"debian"}},"kernel":{{"running_release":"6.12.0"}},{field}}}"#
    )
}

fn sbom(field: &str) -> String {
    format!(r#"{{"bomFormat":"CycloneDX","specVersion":"1.6",{field}}}"#)
}

fn import(field: &str) -> String {
    let sbom = sbom(field);
    format!(r#"{{"label":"app","kind":"application","sbom":{sbom}}}"#)
}

/// A usual package list: about 400 KB.
fn packages() -> String {
    let one = |i| {
        format!(
            r#"{{"name":"libexample{i}-dev","version":"1.2.{i}-4+deb13u5","arch":"amd64","source":"example{i}","source_version":"1.2.{i}-4+deb13u5"}}"#
        )
    };
    (0..3000).map(one).collect::<Vec<_>>().join(",")
}

/// The largest inventory that is accepted. Most of it are details nobody needs here, as in the output of syft.
fn components() -> String {
    let property = |i: usize| {
        format!(
            r#"{{"name":"syft:location:{i}:path","value":"/usr/share/doc/libexample/copyright"}}"#
        )
    };
    let properties = (0..16).map(property).collect::<Vec<_>>().join(",");
    let one = |i| {
        format!(
            r#"{{"bom-ref":"ref-{i}","type":"library","name":"libexample{i}","version":"1.2.3-4","purl":"pkg:deb/debian/libexample{i}@1.2.3-4?arch=amd64","licenses":[{{"license":{{"id":"MIT"}}}}],"properties":[{properties}]}}"#
        )
    };
    (0..5000).map(one).collect::<Vec<_>>().join(",")
}

#[sqlx::test(migrations = "./migrations")]
async fn requests_are_read_without_a_tree_of_values(pool: PgPool) {
    let cfg = Config::from_sources(None, &|k| {
        (k == "PATCHWATCH_SBOM_WORKER_TOKEN").then(|| WORKER.to_owned())
    });
    let app = router(AppState::new(pool.clone(), cfg.unwrap()).unwrap());
    let token = |i: usize| format!("pw_host-{i}-0123456789abcdef");
    for i in 0..HOSTS {
        sqlx::query("INSERT INTO hosts (name, token_hash) VALUES ($1, $2)")
            .bind(format!("host{i}"))
            .bind(security::sha256(&token(i)).to_vec())
            .execute(&pool)
            .await
            .unwrap();
    }
    let job: i64 = sqlx::query_scalar(
        "INSERT INTO sbom_jobs (host_id, container_name, image_ref, target, platform, status, requested_by) \
         SELECT id, 'c', 'app:1', 'example.org/app@sha256:0', 'linux/amd64', 'running', 'admin' FROM hosts LIMIT 1 \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    let (packages, components) = (packages(), components());
    let junk = |len| format!(r#""x":[{}]"#, many(r#"{"a":0}"#, len));
    let list = |name: &str, entry: &str, len| format!(r#""{name}":[{}]"#, many(entry, len));
    let empty_checks = many(r#"{"name":""}"#, 4 * MIB - 100);
    let (ok, bad) = (StatusCode::OK, StatusCode::BAD_REQUEST);
    let report_route = "POST report";
    let sbom_route = "PUT agent/inventories/app";
    let result_route = format!("POST sbom-worker/{job}/result");
    #[rustfmt::skip]
    let cases = [
        ("ten reports at once", report_route, HOSTS, report(&format!(r#""packages":[{packages}]"#)), StatusCode::NO_CONTENT, 20),
        ("report with an unknown field", report_route, 1, report(&junk(2 * MIB)), StatusCode::NO_CONTENT, 8),
        ("report with too many packages", report_route, 1, report(&list("packages", r#"{"name":"","version":""}"#, 8 * MIB - 200)), bad, 24),
        ("too many check results", "POST agent/checks", 1, format!(r#"{{"schema_version":1,"defined":[],"results":[{empty_checks}]}}"#), bad, 12),
        ("large inventory", sbom_route, 1, import(&format!(r#""components":[{components}]"#)), ok, 24),
        ("inventory with an unknown field", sbom_route, 1, import(&junk(2 * MIB)), ok, 8),
        ("inventory with too many components", sbom_route, 1, import(&list("components", "{}", 2 * MIB)), bad, 8),
        ("inventory of the worker", &result_route, 1, format!(r#"{{"ok":true,"sbom":{}}}"#, sbom(&format!(r#""components":[{components}]"#))), StatusCode::ACCEPTED, 24),
    ];
    let mut results = Vec::new();
    for (name, route, count, body, status, limit) in cases {
        let len = body.len();
        let body = Bytes::from(body);
        let requests = (0..count).map(|i| {
            let token = if route == result_route {
                WORKER.to_owned()
            } else {
                token(i)
            };
            send(app.clone(), route.to_owned(), token, body.clone())
        });
        let run = async {
            let answers = join_all(requests).await;
            // The worker gets its answer before the import.
            let running = "SELECT EXISTS (SELECT 1 FROM sbom_jobs WHERE status = 'running')";
            while route == result_route
                && sqlx::query_scalar::<_, bool>(running)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            answers
        };
        let (answers, peak) = peak_mib(run).await;
        println!(
            "{name}: {count} x {} KiB, {peak} MiB (limit {limit}), {}",
            len / 1024,
            answers[0]
        );
        results.push((name, answers, status, peak, limit));
    }
    for (name, answers, status, peak, limit) in results {
        assert!(answers.iter().all(|a| *a == status), "{name}: {answers:?}");
        assert!(peak <= limit, "{name}: {peak} MiB");
    }
    let job: (String, Option<i32>) = sqlx::query_as("SELECT status, components FROM sbom_jobs")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(job, ("done".into(), Some(5000)));
}
