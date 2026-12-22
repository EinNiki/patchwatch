//! Rules of the CVE import (`cve::ingest`): what is stored, what counts as a change and which events are created.
//! The rules decide whether a host is shown as safe, so they are pinned down here independently of any feed format.

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use patchwatch_server::config::Config;
use patchwatch_server::cve::ingest::{apply, IngestStats};
use patchwatch_server::cve::refresh::{refresh_one, Outcome};
use patchwatch_server::cve::stage::Stage;
use patchwatch_server::cve::{sources, Entry, Record, SourceStatus};
use patchwatch_server::AppState;
use serde_json::{json, Value};
use sqlx::{Connection, PgPool};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::ops::Range;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use SourceStatus::{FixPending, Fixed, NotAffected, Unknown, Vulnerable};

// ---------- Helpers ----------

fn entry(release: &str, package: &str, status: SourceStatus, fix: Option<&str>) -> Entry {
    Entry {
        release: release.into(),
        package: package.into(),
        status,
        fix_version: fix.map(str::to_owned),
        raw: json!({ "status": status.as_str() }),
    }
}

fn record(id: &str, entries: Vec<Entry>) -> Record {
    Record {
        cve_id: id.into(),
        entries,
        ..Record::default()
    }
}

fn at(s: &str) -> Option<DateTime<Utc>> {
    Some(DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc))
}

async fn import_as(
    pool: &PgPool,
    kind: &str,
    id: &str,
    records: &[Record],
    emit_events: bool,
) -> IngestStats {
    let stage = Stage::new(pool.clone());
    stage.put_all(records).await.unwrap();
    let (mut conn, parts) = stage.take().await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    let stats = apply(&mut tx, &parts, kind, id, emit_events).await.unwrap();
    tx.commit().await.unwrap();
    conn.close().await.unwrap();
    stats
}

async fn import(pool: &PgPool, records: &[Record]) -> IngestStats {
    import_as(pool, "debian", "debian", records, true).await
}

/// The first import of a source never creates events; tests about events start behind it.
async fn first_import(pool: &PgPool) {
    let stats = import(
        pool,
        &[record(
            "CVE-2020-0001",
            vec![entry("trixie", "linux", Vulnerable, None)],
        )],
    )
    .await;
    assert_eq!(stats.events, 0);
}

type Row = (String, String, String, Option<String>);

/// (release, package, status, fix_version) of one CVE.
async fn rows(pool: &PgPool, cve: &str) -> Vec<Row> {
    sqlx::query_as(
        "SELECT release, package, status, fix_version FROM cve_source_status WHERE cve_id = $1 \
         ORDER BY release COLLATE \"C\", package COLLATE \"C\"",
    )
    .bind(cve)
    .fetch_all(pool)
    .await
    .unwrap()
}

fn row(release: &str, package: &str, status: &str, fix: Option<&str>) -> Row {
    (
        release.into(),
        package.into(),
        status.into(),
        fix.map(str::to_owned),
    )
}

async fn events(pool: &PgPool) -> Vec<(String, Value)> {
    sqlx::query_as("SELECT kind, payload FROM events ORDER BY payload->>'cve_id'")
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

// ---------- Merging ----------

#[sqlx::test(migrations = "./migrations")]
async fn records_of_one_cve_are_merged_first_value_and_newest_date_win(pool: PgPool) {
    let early = at("2026-01-02T03:04:05Z");
    let late = at("2026-06-07T08:09:10Z");
    let records = [
        Record {
            updated_at: late,
            ..record(
                "CVE-2026-1000",
                vec![entry("trixie", "linux", Fixed, Some("6.12.5-1"))],
            )
        },
        Record {
            description: Some("first".into()),
            priority: Some("low".into()),
            published_at: early,
            updated_at: early,
            ..record(
                "CVE-2026-1000",
                vec![entry("trixie", "linux-6.12", Vulnerable, None)],
            )
        },
        Record {
            description: Some("second".into()),
            priority: Some("high".into()),
            published_at: late,
            ..record("CVE-2026-1000", vec![])
        },
    ];
    let stats = import(&pool, &records).await;
    assert_eq!((stats.new_cves, stats.changed_rows), (1, 2));

    #[allow(clippy::type_complexity)]
    let cve: (
        Option<String>,
        Option<String>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
    ) = sqlx::query_as("SELECT description, priority, published_at, source_updated_at FROM cves")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(cve, (Some("first".into()), Some("low".into()), early, late));
    assert_eq!(
        rows(&pool, "CVE-2026-1000").await,
        [
            row("trixie", "linux", "fixed", Some("6.12.5-1")),
            row("trixie", "linux-6.12", "vulnerable", None),
        ]
    );
}

/// A source may name the same (release, package) twice. The more cautious status must win in any order, otherwise a
/// host could look safe because of the order of a file.
#[sqlx::test(migrations = "./migrations")]
async fn duplicate_entries_keep_the_more_cautious_status(pool: PgPool) {
    let by_caution = [NotAffected, Fixed, FixPending, Unknown, Vulnerable];
    let mut records = Vec::new();
    let mut expected = Vec::new();
    for (i, low) in by_caution.iter().enumerate() {
        for high in &by_caution[i + 1..] {
            for (order, pair) in [(0, [*low, *high]), (1, [*high, *low])] {
                let package = format!("{}-{}-{order}", low.as_str(), high.as_str());
                expected.push((package.clone(), high.as_str().to_owned()));
                // Once within one record and once spread over two records of the same CVE.
                records.push(record(
                    "CVE-2026-1001",
                    pair.map(|s| entry("noble", &package, s, None)).to_vec(),
                ));
                for s in pair {
                    records.push(record(
                        "CVE-2026-1002",
                        vec![entry("noble", &package, s, None)],
                    ));
                }
            }
        }
    }
    let stats = import(&pool, &records).await;
    assert_eq!(stats.changed_rows, expected.len() * 2);
    expected.sort();
    for cve in ["CVE-2026-1001", "CVE-2026-1002"] {
        let got: Vec<(String, String)> = rows(&pool, cve)
            .await
            .into_iter()
            .map(|(_, package, status, _)| (package, status))
            .collect();
        assert_eq!(got, expected, "{cve}");
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn equally_cautious_duplicates_keep_the_first_entry(pool: PgPool) {
    import(
        &pool,
        &[
            record(
                "CVE-2026-1003",
                vec![
                    entry("jammy", "linux", Fixed, Some("5.15.0-1.1")),
                    entry("jammy", "linux", Fixed, Some("5.15.0-9.9")),
                ],
            ),
            record(
                "CVE-2026-1003",
                vec![entry("jammy", "linux", Fixed, Some("5.15.0-5.5"))],
            ),
        ],
    )
    .await;
    assert_eq!(
        rows(&pool, "CVE-2026-1003").await,
        [row("jammy", "linux", "fixed", Some("5.15.0-1.1"))]
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn a_record_without_entries_still_creates_the_cve(pool: PgPool) {
    let stats = import(&pool, &[record("CVE-2026-1004", vec![])]).await;
    assert_eq!((stats.new_cves, stats.changed_rows), (0, 0));
    assert_eq!(count(&pool, "SELECT count(*) FROM cves").await, 1);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM cve_source_status").await,
        0
    );
}

/// A later delivery without description, priority or date must not wipe what is known.
#[sqlx::test(migrations = "./migrations")]
async fn missing_details_never_overwrite_known_ones(pool: PgPool) {
    let date = at("2026-02-03T04:05:06Z");
    import(
        &pool,
        &[Record {
            description: Some("known".into()),
            priority: Some("high".into()),
            published_at: date,
            updated_at: date,
            ..record(
                "CVE-2026-1005",
                vec![entry("trixie", "linux", Vulnerable, None)],
            )
        }],
    )
    .await;
    let stats = import(
        &pool,
        &[record(
            "CVE-2026-1005",
            vec![entry("trixie", "linux", Fixed, Some("6.12.5-1"))],
        )],
    )
    .await;
    assert_eq!((stats.new_cves, stats.changed_rows), (0, 1));
    #[allow(clippy::type_complexity)]
    let cve: (
        Option<String>,
        Option<String>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
    ) = sqlx::query_as("SELECT description, priority, published_at, source_updated_at FROM cves")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(cve, (Some("known".into()), Some("high".into()), date, date));
}

// ---------- What counts as a change ----------

#[sqlx::test(migrations = "./migrations")]
async fn an_unchanged_import_only_moves_the_sync_time(pool: PgPool) {
    let records = [Record {
        updated_at: at("2026-02-03T04:05:06Z"),
        ..record(
            "CVE-2026-1100",
            vec![entry("trixie", "linux", Fixed, Some("6.12.5-1"))],
        )
    }];
    import(&pool, &records).await;
    sqlx::query("UPDATE cves SET last_synced_at = now() - interval '2 days'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE cve_source_status SET updated_at = now() - interval '2 days'")
        .execute(&pool)
        .await
        .unwrap();

    let newer = at("2026-03-04T05:06:07Z");
    let mut again = records.clone();
    again[0].updated_at = newer;
    let stats = import(&pool, &again).await;
    assert_eq!(
        (
            stats.new_cves,
            stats.changed_rows,
            stats.changed_pairs.len(),
            stats.events
        ),
        (0, 0, 0, 0)
    );
    let (fresh, source_date): (bool, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT last_synced_at > now() - interval '1 hour', source_updated_at FROM cves",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(fresh, "the CVE counts as checked");
    assert_eq!(source_date, newer);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM cve_source_status WHERE updated_at < now() - interval '1 day'"
        )
        .await,
        1,
        "the entry itself did not change"
    );
}

/// `changed_pairs` decides which hosts are evaluated again: every changed pair must be in it, and nothing else.
#[sqlx::test(migrations = "./migrations")]
async fn changed_pairs_name_exactly_the_changed_entries(pool: PgPool) {
    let base = [
        entry("trixie", "linux", Vulnerable, None),
        entry("trixie", "openssl", Fixed, Some("3.0-1")),
        entry("bookworm", "openssl", Fixed, Some("3.0-1")),
    ];
    let stats = import(&pool, &[record("CVE-2026-1101", base.to_vec())]).await;
    assert_eq!(stats.changed_pairs.len(), 3);

    let mut next = base.to_vec();
    next[0] = entry("trixie", "linux", Fixed, Some("6.12.5-1"));
    next[2] = entry("bookworm", "openssl", Fixed, Some("3.0-2"));
    next.push(entry("forky", "linux", Unknown, None));
    let stats = import(&pool, &[record("CVE-2026-1101", next)]).await;
    let mut pairs: Vec<(String, String)> = stats.changed_pairs.into_iter().collect();
    pairs.sort();
    let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
    assert_eq!(
        pairs,
        [
            pair("bookworm", "openssl"),
            pair("forky", "linux"),
            pair("trixie", "linux"),
        ]
    );
    assert_eq!(stats.changed_rows, 3);
    assert_eq!(
        rows(&pool, "CVE-2026-1101").await,
        [
            row("bookworm", "openssl", "fixed", Some("3.0-2")),
            row("forky", "linux", "unknown", None),
            row("trixie", "linux", "fixed", Some("6.12.5-1")),
            row("trixie", "openssl", "fixed", Some("3.0-1")),
        ]
    );
}

/// Debian moves package versions between suites all the time. The display must follow, but it is not a change of the
/// CVE status: no event, no new evaluation, no new date.
#[sqlx::test(migrations = "./migrations")]
async fn suites_are_updated_silently(pool: PgPool) {
    let with_raw = |raw: Value| {
        let mut e = entry("trixie", "linux", Vulnerable, None);
        e.raw = raw;
        [record("CVE-2026-1102", vec![e])]
    };
    let old = json!({ "status": "open", "suites": { "trixie": { "version": "6.12.1-1", "status": "vulnerable" } } });
    let new = json!({ "status": "open", "suites": { "trixie": { "version": "6.12.3-1", "status": "vulnerable" } } });
    import(&pool, &with_raw(old)).await;
    sqlx::query("UPDATE cve_source_status SET updated_at = now() - interval '2 days'")
        .execute(&pool)
        .await
        .unwrap();

    let stats = import(&pool, &with_raw(new.clone())).await;
    assert_eq!(
        (stats.changed_rows, stats.changed_pairs.len(), stats.events),
        (0, 0, 0)
    );
    let stored = "SELECT raw, suites, updated_at < now() - interval '1 day' FROM cve_source_status";
    let (raw, suites, untouched): (Value, Option<Value>, bool) =
        sqlx::query_as(stored).fetch_one(&pool).await.unwrap();
    assert_eq!(raw, new);
    assert_eq!(suites, Some(new["suites"].clone()));
    assert!(untouched);

    // An answer without suites says nothing about them: what is known stays.
    import(&pool, &with_raw(json!({ "status": "open" }))).await;
    let (raw, _, _): (Value, Option<Value>, bool) =
        sqlx::query_as(stored).fetch_one(&pool).await.unwrap();
    assert_eq!(raw, new);
}

/// Rows of a deleted source of the same type belong to the new one as soon as it delivers the CVE, even if nothing
/// changed; otherwise they would stay excluded from the evaluation.
#[sqlx::test(migrations = "./migrations")]
async fn rows_of_a_deleted_source_are_adopted(pool: PgPool) {
    let a = record(
        "CVE-2026-1103",
        vec![
            entry("trixie", "linux", Vulnerable, None),
            entry("trixie", "openssl", Vulnerable, None),
        ],
    );
    let b = record(
        "CVE-2026-1104",
        vec![entry("trixie", "linux", Vulnerable, None)],
    );
    import_as(&pool, "debian", "debian-old", &[a.clone(), b], true).await;
    // The new source delivers only one CVE and only one of its two entries.
    let part = record("CVE-2026-1103", vec![a.entries[0].clone()]);
    let stats = import_as(&pool, "debian", "debian-new", &[part], true).await;
    assert_eq!(stats.changed_rows, 0);
    let owners: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT cve_id, package, source_id FROM cve_source_status ORDER BY cve_id, package",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let own = |c: &str, p: &str, s: &str| (c.to_owned(), p.to_owned(), s.to_owned());
    assert_eq!(
        owners,
        [
            own("CVE-2026-1103", "linux", "debian-new"),
            own("CVE-2026-1103", "openssl", "debian-new"),
            own("CVE-2026-1104", "linux", "debian-old"),
        ]
    );
}

/// Two source types report about the same CVE side by side; neither overwrites the entries of the other.
#[sqlx::test(migrations = "./migrations")]
async fn source_types_do_not_touch_each_other(pool: PgPool) {
    let rec = |s, f: Option<&str>| [record("CVE-2026-1105", vec![entry("noble", "linux", s, f)])];
    import_as(&pool, "ubuntu", "ubuntu", &rec(Vulnerable, None), true).await;
    let stats = import_as(&pool, "osv", "osv", &rec(Fixed, Some("6.8.0-1.1")), true).await;
    assert_eq!((stats.new_cves, stats.changed_rows), (0, 1));
    let got: Vec<(String, String)> =
        sqlx::query_as("SELECT source, status FROM cve_source_status ORDER BY source")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        got,
        [
            ("osv".to_owned(), "fixed".to_owned()),
            ("ubuntu".to_owned(), "vulnerable".to_owned()),
        ]
    );
}

// ---------- Events ----------

#[sqlx::test(migrations = "./migrations")]
async fn events_describe_new_and_changed_cves(pool: PgPool) {
    first_import(&pool).await;
    assert_eq!(count(&pool, "SELECT count(*) FROM events").await, 0);

    let stats = import(
        &pool,
        &[
            record(
                "CVE-2020-0001",
                vec![entry("trixie", "linux", Fixed, Some("6.12.5-1"))],
            ),
            record(
                "CVE-2026-1200",
                vec![entry("trixie", "openssl", Vulnerable, None)],
            ),
        ],
    )
    .await;
    assert_eq!((stats.events, stats.new_cves), (2, 1));
    assert_eq!(
        events(&pool).await,
        [
            (
                "cve_status_changed".to_owned(),
                json!({
                    "cve_id": "CVE-2020-0001", "source": "debian", "total_changes": 1,
                    "changes": [{ "release": "trixie", "package": "linux", "from": "vulnerable", "to": "fixed", "fix_version": "6.12.5-1" }]
                })
            ),
            (
                "cve_new".to_owned(),
                json!({
                    "cve_id": "CVE-2026-1200", "source": "debian", "total_changes": 1,
                    "changes": [{ "release": "trixie", "package": "openssl", "from": null, "to": "vulnerable", "fix_version": null }]
                })
            ),
        ]
    );
}

/// The list in an event is cut to twelve entries and sorted bytewise, whatever collation the database uses.
#[sqlx::test(migrations = "./migrations")]
async fn an_event_lists_twelve_sorted_changes_and_the_total(pool: PgPool) {
    first_import(&pool).await;
    let packages = [
        "zlib", "lib-z", "liba", "lib+a", "lib.b", "lib9", "abc", "nginx", "openssl", "curl",
        "bash", "dpkg", "apt", "zstd",
    ];
    let entries: Vec<Entry> = packages
        .iter()
        .flat_map(|p| ["trixie", "bookworm"].map(|r| entry(r, p, Vulnerable, None)))
        .collect();
    import(&pool, &[record("CVE-2026-1201", entries)]).await;

    let all = events(&pool).await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].1["total_changes"], 28);
    let got: Vec<(&str, &str)> = all[0].1["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["release"].as_str().unwrap(),
                c["package"].as_str().unwrap(),
            )
        })
        .collect();
    let mut sorted = packages;
    sorted.sort_unstable();
    let expected: Vec<(&str, &str)> = sorted[..12].iter().map(|p| ("bookworm", *p)).collect();
    assert_eq!(got, expected);
}

#[sqlx::test(migrations = "./migrations")]
async fn at_most_200_events_but_everything_is_stored(pool: PgPool) {
    first_import(&pool).await;
    let records: Vec<Record> = (0..250)
        .map(|i| {
            record(
                &format!("CVE-2026-{}", 5000 + i),
                vec![entry("trixie", "linux", Vulnerable, None)],
            )
        })
        .collect();
    let stats = import(&pool, &records).await;
    assert_eq!(
        (stats.events, stats.new_cves, stats.changed_rows),
        (200, 250, 250)
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM events").await, 200);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM cve_source_status").await,
        251
    );
}

/// Only CVEs on the watchlist lead to a notification, so the limit must not hit them, no matter how old they are.
#[sqlx::test(migrations = "./migrations")]
async fn watched_cves_are_always_among_the_events(pool: PgPool) {
    first_import(&pool).await;
    sqlx::query("INSERT INTO cve_watchlist (cve_id) VALUES ('CVE-2019-0007'), ('CVE-2026-5100')")
        .execute(&pool)
        .await
        .unwrap();
    let ids = (0..250).map(|i| format!("CVE-2026-{}", 5000 + i));
    let records: Vec<Record> = ids
        .chain(["CVE-2019-0007".to_owned()])
        .map(|id| record(&id, vec![entry("trixie", "linux", Vulnerable, None)]))
        .collect();
    assert_eq!(import(&pool, &records).await.events, 200);
    let watched =
        "SELECT count(*) FROM events e JOIN cve_watchlist w ON w.cve_id = e.payload->>'cve_id'";
    assert_eq!(count(&pool, watched).await, 2);
}

/// NVD and CISA KEV only add details; they never report a changed fix state.
#[sqlx::test(migrations = "./migrations")]
async fn enrichment_sources_create_no_events(pool: PgPool) {
    let rec = |s| [record("CVE-2026-1202", vec![entry("*", "*", s, None)])];
    import_as(&pool, "nvd", "nvd", &rec(Unknown), false).await;
    let stats = import_as(&pool, "nvd", "nvd", &rec(Vulnerable), false).await;
    assert_eq!((stats.changed_rows, stats.events), (1, 0));
    assert_eq!(count(&pool, "SELECT count(*) FROM events").await, 0);
}

// ---------- Two imports at once ----------

/// Debian and Ubuntu may store at the same time and mostly know the same CVEs. Both must get through; the order in
/// which they lock the shared rows must not lead to a deadlock.
#[sqlx::test(migrations = "./migrations")]
async fn two_sources_store_the_same_cves_at_the_same_time(pool: PgPool) {
    let records = |release: &str, reverse: bool| {
        let mut out: Vec<Record> = (0..4000)
            .map(|i| {
                record(
                    &format!("CVE-2026-{}", 10_000 + i),
                    vec![entry(release, "linux", Vulnerable, None)],
                )
            })
            .collect();
        if reverse {
            out.reverse();
        }
        out
    };
    // Known CVEs: both imports update rows that exist already.
    import(&pool, &records("trixie", false)).await;
    for round in 0..3 {
        let (debian, ubuntu) = (
            records(&format!("deb{round}"), false),
            records(&format!("ubu{round}"), true),
        );
        let (a, b) = tokio::join!(
            import_as(&pool, "debian", "debian", &debian, false),
            import_as(&pool, "ubuntu", "ubuntu", &ubuntu, false),
        );
        assert_eq!((a.changed_rows, b.changed_rows), (4000, 4000));
    }
}

// ---------- Large files arrive in pieces ----------
//
// The files are stored piece by piece, but a file (or a page) counts as a whole or not at all. The files here are larger
// than one piece, so part of the data has already been processed when the problem shows up.

const MANY: Range<usize> = 20_000..25_000;

/// How an answer ends.
#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    Proper,
    /// The connection breaks after the body.
    Reset,
    /// The body stops, but the connection stays open.
    Hang,
}

#[derive(Default)]
struct Served {
    /// Answers per path; each request takes the next one, the last one stays.
    files: HashMap<&'static str, VecDeque<(Vec<u8>, End)>>,
    requests: u32,
}

#[derive(Clone, Default)]
struct Feeds(Arc<Mutex<Served>>);

impl Feeds {
    fn set(&self, path: &'static str, answers: impl IntoIterator<Item = (Vec<u8>, End)>) {
        let mut g = self.0.lock().unwrap();
        g.files.insert(path, answers.into_iter().collect());
    }

    /// A single file from now on.
    fn put(&self, path: &'static str, body: Vec<u8>) {
        self.set(path, [(body, End::Proper)]);
    }
}

async fn answer(State(f): State<Feeds>, uri: Uri) -> Response {
    let (body, end, modified) = {
        let mut g = f.0.lock().unwrap();
        g.requests += 1;
        // Every answer has its own date, so the stored one shows which file was accepted.
        let modified = format!("Fri, 30 Oct 2026 21:23:{:02} GMT", g.requests);
        let Some(queue) = g.files.get_mut(uri.path()) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let next = if queue.len() > 1 {
            queue.pop_front()
        } else {
            queue.front().cloned()
        };
        let (body, end) = next.unwrap();
        (body, end, modified)
    };
    let pieces: Vec<io::Result<Bytes>> = body
        .chunks(64 * 1024)
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    // The problem comes a moment later, so everything before it has really arrived.
    let tail = futures_util::stream::once(async move {
        match end {
            End::Proper => {}
            End::Reset => tokio::time::sleep(Duration::from_millis(200)).await,
            End::Hang => tokio::time::sleep(Duration::from_secs(3600)).await,
        }
        end
    })
    .filter_map(|end| async move {
        (end != End::Proper).then(|| Err(io::Error::new(io::ErrorKind::ConnectionReset, "broken")))
    });
    (
        [(header::LAST_MODIFIED, modified)],
        Body::from_stream(futures_util::stream::iter(pieces).chain(tail)),
    )
        .into_response()
}

async fn server(pool: &PgPool, feeds: &Feeds, extra_toml: &str) -> AppState {
    let app = Router::new().fallback(answer).with_state(feeds.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let toml = format!(
        "[cve]\nsources = [\"debian\", \"ubuntu\"]\ndebian_url = \"{base}/debian\"\nubuntu_url = \"{base}\"\n\
         ubuntu_oval_url = \"{base}/oval\"\nretry_base_delay_ms = 10\nubuntu_page_pause_ms = 0\n{extra_toml}\n\
         [ntfy]\nurl = \"http://127.0.0.1:9\"\ntopic = \"t\"\n"
    );
    let cfg = Config::from_sources(Some(&toml), &|_| None).unwrap();
    let st = AppState::new(pool.clone(), cfg).unwrap();
    sources::ensure_seeded(&st).await.unwrap();
    st
}

fn cve(i: usize) -> String {
    format!("CVE-2026-{i}")
}

/// Debian's file with a single source package; all its CVEs are open in trixie.
fn debian_file(package: &str, ids: Range<usize>) -> Vec<u8> {
    let cves: serde_json::Map<String, Value> = ids
        .map(|i| {
            let release = json!({ "status": "open", "repositories": { "trixie": "6.12.1-1" }, "urgency": "low" });
            (
                cve(i),
                json!({ "description": format!("Description of number {i}"), "releases": { "trixie": release } }),
            )
        })
        .collect();
    json!({ package: cves }).to_string().into_bytes()
}

/// The data file of one Ubuntu release: every CVE is fixed in `linux`.
fn oval_file(release: &str, ids: Range<usize>) -> Vec<u8> {
    bz2(&oval_xml(release, ids))
}

fn oval_xml(release: &str, ids: Range<usize>) -> String {
    let mut x = String::from("<oval_definitions><definitions>");
    for i in ids {
        let id = cve(i);
        x.push_str(&format!(
            "<definition class=\"vulnerability\"><metadata><reference source=\"CVE\" ref_id=\"{id}\"/>\
             <description>Description of {id}, long enough to fill a few blocks of the archive</description></metadata>\
             <criteria><criterion comment=\"'linux' kernel in {release} was vulnerable but has been fixed (note: '6.8.0-{i}.1').\"/>\
             </criteria></definition>"
        ));
    }
    x.push_str("</definitions></oval_definitions>");
    x
}

fn bz2(text: &str) -> Vec<u8> {
    use std::io::Write;
    let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
    e.write_all(text.as_bytes()).unwrap();
    e.finish().unwrap()
}

/// One page of Ubuntu's CVE list, newest first.
fn ubuntu_page(cves: Vec<Value>) -> Vec<u8> {
    json!({ "total_results": 1000, "cves": cves })
        .to_string()
        .into_bytes()
}

fn ubuntu_cve(i: usize) -> Value {
    json!({
        "id": cve(i), "description": format!("Description of number {i}"), "priority": "high",
        "published": "2026-09-25T00:00:00", "updated_at": "2026-10-01T00:00:00",
        "packages": [{ "name": "linux", "statuses": [{ "release_codename": "noble", "status": "needed", "description": "" }] }]
    })
}

const PAGE: &str = "/security/cves.json";
const NOBLE: &str = "/oval/com.ubuntu.noble.cve.oval.xml.bz2";
const JAMMY: &str = "/oval/com.ubuntu.jammy.cve.oval.xml.bz2";

async fn entries_of(pool: &PgPool, release: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM cve_source_status WHERE release = $1")
        .bind(release)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// What the failed attempt delivered must not show up in the data of the successful one.
#[sqlx::test(migrations = "./migrations")]
async fn a_broken_download_leaves_nothing_behind(pool: PgPool) {
    let feeds = Feeds::default();
    let st = server(&pool, &feeds, "retries = 2\nrequest_timeout_secs = 1").await;
    for (end, good) in [(End::Reset, 1300..1301), (End::Hang, 1301..1302)] {
        let id = cve(good.start);
        feeds.set(
            "/debian",
            [
                (debian_file("linux", MANY), end),
                (debian_file("linux", good), End::Proper),
            ],
        );
        let out = refresh_one(&st, "debian").await;
        assert!(
            matches!(
                out,
                Outcome::Updated {
                    changed_rows: 1,
                    ..
                }
            ),
            "{end:?}: {out:?}"
        );
        assert_eq!(rows(&pool, &id).await.len(), 1, "{end:?}");
    }
    assert_eq!(count(&pool, "SELECT count(*) FROM cves").await, 2);
}

/// A file that is cut off, has something behind its end or lacks the kernel is not trusted at all.
#[sqlx::test(migrations = "./migrations")]
async fn an_unusable_debian_file_changes_nothing(pool: PgPool) {
    let feeds = Feeds::default();
    let st = server(&pool, &feeds, "retries = 1").await;
    feeds.put("/debian", debian_file("linux", 1310..1311));
    let out = refresh_one(&st, "debian").await;
    assert!(matches!(out, Outcome::Updated { .. }), "{out:?}");
    let modified = "SELECT last_modified FROM feed_state WHERE source = 'debian'";
    let before: Option<String> = sqlx::query_scalar(modified).fetch_one(&pool).await.unwrap();
    assert!(before.is_some());

    let whole = debian_file("linux", MANY);
    let cut = whole[..whole.len() - 1].to_vec();
    let garbage = [whole, b" ]".to_vec()].concat();
    let foreign = debian_file("openssl", MANY);
    for (what, body) in [
        ("cut off", cut),
        ("garbage at the end", garbage),
        ("no kernel", foreign),
    ] {
        feeds.put("/debian", body);
        let out = refresh_one(&st, "debian").await;
        let Outcome::Failed(msg) = &out else {
            panic!("{what}: {out:?}");
        };
        assert!(msg.starts_with("unerwartetes Format: "), "{what}: {msg}");
        assert_eq!(count(&pool, "SELECT count(*) FROM cves").await, 1, "{what}");
        assert_eq!(
            count(&pool, "SELECT count(*) FROM cve_source_status").await,
            1,
            "{what}"
        );
        let after: Option<String> = sqlx::query_scalar(modified).fetch_one(&pool).await.unwrap();
        assert_eq!(
            after, before,
            "{what}: the file must be fetched again next time"
        );
    }
}

/// Each release has its own file. A broken one is dropped completely, the others count, and it is made up for later.
#[sqlx::test(migrations = "./migrations")]
async fn a_broken_data_file_of_one_release_does_not_touch_the_others(pool: PgPool) {
    let feeds = Feeds::default();
    let st = server(
        &pool,
        &feeds,
        "retries = 1\nubuntu_mode = \"hybrid\"\nubuntu_bulk_releases = [\"jammy\", \"noble\"]",
    )
    .await;
    feeds.put(PAGE, ubuntu_page(vec![]));
    feeds.put(NOBLE, oval_file("noble", 1320..1322));
    let whole = oval_file("jammy", MANY);
    let half = whole[..whole.len() / 2].to_vec();
    for (what, body, end) in [
        ("connection lost", half.clone(), End::Reset),
        ("cut off", half, End::Proper),
    ] {
        feeds.set(JAMMY, [(body, end)]);
        let out = refresh_one(&st, "ubuntu").await;
        assert!(matches!(out, Outcome::Updated { .. }), "{what}: {out:?}");
        assert_eq!(entries_of(&pool, "noble").await, 2, "{what}");
        assert_eq!(entries_of(&pool, "jammy").await, 0, "{what}");
        assert_eq!(count(&pool, "SELECT count(*) FROM cves").await, 2, "{what}");
        let result: Option<String> = sqlx::query_scalar(
            "SELECT bulk->'releases'->'jammy'->>'last_result' FROM feed_state WHERE source = 'ubuntu'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(result.as_deref(), Some("error"), "{what}");
        // Do not wait for the pause after an error.
        sqlx::query("UPDATE feed_state SET bulk = jsonb_set(bulk, '{releases,jammy,next_attempt_at}', 'null') WHERE source = 'ubuntu'")
            .execute(&pool)
            .await
            .unwrap();
    }

    feeds.put(JAMMY, whole);
    let out = refresh_one(&st, "ubuntu").await;
    assert!(matches!(out, Outcome::Updated { .. }), "{out:?}");
    assert_eq!(entries_of(&pool, "jammy").await, MANY.len() as i64);
    assert_eq!(entries_of(&pool, "noble").await, 2);
}

/// The saved progress names complete pages. Entries of a page that turned out to be broken later on must not be stored.
#[sqlx::test(migrations = "./migrations")]
async fn a_page_is_taken_completely_or_not_at_all(pool: PgPool) {
    let feeds = Feeds::default();
    let st = server(&pool, &feeds, "retries = 1\nubuntu_mode = \"api\"").await;
    let mut second: Vec<Value> = (1360..1380).map(ubuntu_cve).collect();
    second[10]["updated_at"] = json!("never");
    feeds.set(
        PAGE,
        [
            (
                ubuntu_page((1340..1360).map(ubuntu_cve).collect()),
                End::Proper,
            ),
            // Requests in between estimate the number of pages; they get the broken page and end the estimate.
            (ubuntu_page(second), End::Proper),
        ],
    );
    let out = refresh_one(&st, "ubuntu").await;
    assert!(
        matches!(
            out,
            Outcome::Incomplete {
                changed_rows: 20,
                ..
            }
        ),
        "{out:?}"
    );
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM cves ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(ids, (1340..1360).map(cve).collect::<Vec<_>>());
}

/// Puts a NUL character, which Postgres rejects, into the description of one CVE.
fn nul(body: Vec<u8>, i: usize) -> Vec<u8> {
    let text = String::from_utf8(body).unwrap();
    let wanted = format!("Description of number {i}\"");
    assert!(text.contains(&wanted));
    text.replace(&wanted, "Description \\u0000\"").into_bytes()
}

/// Wherever in the data it shows up, the run fails as a whole, says why, and the next one works again.
#[sqlx::test(migrations = "./migrations")]
async fn data_the_database_rejects_fails_the_run_and_changes_nothing(pool: PgPool) {
    let feeds = Feeds::default();
    let st = server(
        &pool,
        &feeds,
        "retries = 1\nubuntu_mode = \"hybrid\"\nubuntu_bulk_releases = [\"noble\"]",
    )
    .await;
    let middle = MANY.start + MANY.len() / 2;
    let debian = debian_file("linux", MANY);
    let oval = oval_xml("noble", MANY);
    let page = ubuntu_page(vec![ubuntu_cve(1380)]);
    let bad_oval = oval.replace(&format!("Description of {},", cve(middle)), "\0");
    let cases = [
        ("debian", "/debian", debian.clone(), nul(debian, middle)),
        ("ubuntu", NOBLE, bz2(&oval), bz2(&bad_oval)),
        ("ubuntu", PAGE, page.clone(), nul(page, 1380)),
    ];
    for (_, path, good, _) in &cases {
        feeds.put(path, good.clone());
    }
    for (source, path, good, bad) in &cases {
        feeds.put(path, bad.clone());
        let out = refresh_one(&st, source).await;
        feeds.put(path, good.clone());
        let Outcome::Failed(msg) = &out else {
            panic!("{path}: {out:?}");
        };
        assert!(
            msg.starts_with("Speichern fehlgeschlagen: "),
            "{path}: {msg}"
        );
        let last_error: Option<String> = sqlx::query_scalar(
            "SELECT last_error FROM feed_state WHERE source = $1 AND consecutive_failures > 0",
        )
        .bind(source)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(last_error.as_ref(), Some(msg), "{path}");
        assert_eq!(count(&pool, "SELECT count(*) FROM cves").await, 0, "{path}");
    }

    for source in ["debian", "ubuntu"] {
        let out = refresh_one(&st, source).await;
        assert!(matches!(out, Outcome::Updated { .. }), "{source}: {out:?}");
    }
    assert_eq!(entries_of(&pool, "trixie").await, MANY.len() as i64);
    assert_eq!(entries_of(&pool, "noble").await, MANY.len() as i64 + 1);
}

/// Unlike a lost connection, a page that cannot be stored is no reason to keep the pages before it and to go on from
/// there next time: the run fails, and the next one starts over.
#[sqlx::test(migrations = "./migrations")]
async fn a_later_page_the_database_rejects_fails_the_run(pool: PgPool) {
    let feeds = Feeds::default();
    let st = server(&pool, &feeds, "retries = 1\nubuntu_mode = \"api\"").await;
    let first = ubuntu_page((1400..1420).map(ubuntu_cve).collect());
    let second = ubuntu_page((1420..1440).map(ubuntu_cve).collect());
    feeds.set(
        PAGE,
        [
            (first.clone(), End::Proper),
            (nul(second, 1430), End::Proper),
        ],
    );
    let out = refresh_one(&st, "ubuntu").await;
    let Outcome::Failed(msg) = &out else {
        panic!("{out:?}");
    };
    assert!(msg.starts_with("Speichern fehlgeschlagen: "), "{msg}");
    let progress = "SELECT count(*) FROM feed_state WHERE source = 'ubuntu' AND (backfill IS NOT NULL OR cursor IS NOT NULL)";
    assert_eq!(count(&pool, progress).await, 0);
    assert_eq!(count(&pool, "SELECT count(*) FROM cves").await, 0);

    feeds.set(
        PAGE,
        [(first, End::Proper), (ubuntu_page(vec![]), End::Proper)],
    );
    let out = refresh_one(&st, "ubuntu").await;
    assert!(matches!(out, Outcome::Updated { .. }), "{out:?}");
    assert_eq!(entries_of(&pool, "noble").await, 20);
}
