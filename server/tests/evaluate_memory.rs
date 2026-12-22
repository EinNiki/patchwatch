//! Memory use and duration of the evaluation of a host. A distribution kernel has tens of thousands of advisories, and the
//! evaluation runs after every report, often for several hosts at the same time.
//!
//! A single test function on purpose, see `common/peak.rs`.

#[path = "common/peak.rs"]
mod peak;

use chrono::Duration;
use patchwatch_server::cve::reeval::evaluate_host;
use peak::peak_mib;
use sqlx::PgPool;
use std::time::Instant;

const ADVISORIES: i64 = 20_000;
/// Every 10th advisory is open, all others are fixed in the running kernel.
const OPEN: i64 = ADVISORIES / 10;
const LIMIT_MIB: usize = 6;
/// An evaluation takes 1 to 3 s in a debug build. With a plan that compares all rows with each other it was 23 to 31 s.
const LIMIT_SECS: u64 = 15;

async fn fill(pool: &PgPool) -> i64 {
    // The state right after the first import: Postgres has no statistics yet and easily chooses such a plan.
    for table in ["cve_source_status", "host_cve_status"] {
        sqlx::query(&format!(
            "ALTER TABLE {table} SET (autovacuum_enabled = false)"
        ))
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO cves (id) SELECT 'CVE-2026-' || (10000 + i) FROM generate_series(1, $1) i",
    )
    .bind(ADVISORIES)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO cve_source_status (cve_id, source, release, package, status, fix_version) \
         SELECT 'CVE-2026-' || (10000 + i), 'debian', 'trixie', 'linux', \
                CASE i % 10 WHEN 0 THEN 'vulnerable' ELSE 'fixed' END, \
                CASE i % 10 WHEN 0 THEN NULL ELSE '6.12.' || i % 40 || '-1' END \
         FROM generate_series(1, $1) i",
    )
    .bind(ADVISORIES)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query_scalar(
        "INSERT INTO hosts (name, token_hash, os_id, os_codename, running_kernel, kernel_package, \
                            kernel_package_version, kernel_source, last_report_at) \
         VALUES ('web1', '\\x01', 'debian', 'trixie', '6.12.48+deb13-amd64', 'linux-image-6.12.48+deb13-amd64', \
                 '6.12.48-1', 'linux', now()) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "./migrations")]
async fn evaluating_a_host_needs_no_memory_for_all_its_advisories(pool: PgPool) {
    let host = fill(&pool).await;
    // Returned is the number of changes that need attention. A new kernel version changes the text of all fixed ones.
    for (run, kernel, changes) in [
        ("first evaluation", "6.12.48-1", OPEN),
        ("nothing changed", "6.12.48-1", 0),
        ("new kernel", "6.12.57-1", 0),
    ] {
        sqlx::query("UPDATE hosts SET kernel_package_version = $1")
            .bind(kernel)
            .execute(&pool)
            .await
            .unwrap();

        let start = Instant::now();
        let (n, peak) = peak_mib(evaluate_host(&pool, host, Duration::hours(26))).await;
        let took = start.elapsed();
        println!("{run}: {peak} MiB, {} ms", took.as_millis());

        assert_eq!(n.unwrap() as i64, changes, "{run}");
        let stored: (i64, i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE status = 'vulnerable'), count(*) FILTER (WHERE status = 'fixed'), \
                    count(*) FILTER (WHERE reason LIKE '%Kernel ' || $1 || ' %') FROM host_cve_status",
        )
        .bind(kernel)
        .fetch_one(&pool)
        .await
        .unwrap();
        let fixed = ADVISORIES - OPEN;
        assert_eq!(stored, (OPEN, fixed, fixed), "{run}");
        assert!(peak <= LIMIT_MIB, "{run}: {peak} MiB");
        assert!(took.as_secs() < LIMIT_SECS, "{run}: {took:?}");
    }
}
