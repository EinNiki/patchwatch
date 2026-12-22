//! Feed-Daten speichern, Änderungen erkennen und Events erzeugen.
//!
//! The comparison runs inside Postgres on the tables of [`super::stage`]. Loading the stored and the delivered entries
//! into the server for it took up to 2.5 GB with Debian alone.

use anyhow::Result;
use sqlx::{Executor, PgConnection};
use std::collections::HashSet;

const MAX_EVENTS: i64 = 200;
const MAX_CHANGES_PER_EVENT: i64 = 12;

#[derive(Debug, Default)]
pub struct IngestStats {
    pub new_cves: usize,
    pub changed_rows: usize,
    /// (Release, Paket)-Paare mit neuen oder geänderten Einträgen; bestimmen, welche Hosts neu bewertet werden.
    pub changed_pairs: HashSet<(String, String)>,
    pub events: usize,
}

/// Übernimmt die Teile `parts` der Zwischenablage als Stand einer Quelle. Läuft in der Transaktion des Aufrufers, damit
/// Daten und Feed-Zustand gemeinsam übernommen oder verworfen werden; `conn` muss die Verbindung aus
/// [`super::stage::Stage::take`] sein. Der allererste Import einer Quelle erzeugt keine Events. `emit_events = false`
/// für Anreicherungsquellen (NVD, CISA KEV): deren Einträge ändern keinen Fix-Stand und sollen keine
/// "CVE-Status geändert"-Meldungen auslösen.
pub async fn apply(
    conn: &mut PgConnection,
    parts: &[i32],
    source: &str,
    source_id: &str,
    emit_events: bool,
) -> Result<IngestStats> {
    // Sources share the rows of `cves`. Without this lock two imports can lock them in a different order and end in a
    // deadlock (Debian and Ubuntu are allowed to run at the same time).
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('patchwatch.cve-apply', 0))")
        .execute(&mut *conn)
        .await?;
    let initial: bool =
        sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM cve_source_status WHERE source = $1)")
            .bind(source)
            .fetch_one(&mut *conn)
            .await?;

    reduce_stage(conn, parts).await?;
    find_changes(conn, source).await?;
    write_cves(conn).await?;
    let changed_rows = write_entries(conn, source, source_id).await?;

    let changed_pairs: HashSet<(String, String)> =
        sqlx::query_as("SELECT DISTINCT release, package FROM pw_delta WHERE NOT quiet")
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .collect();
    let (changed_cves, new_cves): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE NOT known) FROM pw_delivered WHERE changed",
    )
    .fetch_one(&mut *conn)
    .await?;
    let events = if !initial && emit_events {
        if changed_cves > MAX_EVENTS {
            tracing::warn!(
                source,
                cves = changed_cves,
                "mehr Änderungen als Events, Rest ohne Event gespeichert"
            );
        }
        write_events(conn, source).await?
    } else {
        0
    };
    Ok(IngestStats {
        new_cves: usize::try_from(new_cves)?,
        changed_rows,
        changed_pairs,
        events,
    })
}

/// Removes everything from the stage that does not count: rows of parts that were not kept, and all but one row per
/// (CVE, release, package). If they contradict each other, the most cautious status wins, then the first one. This has
/// to happen before the comparison with the stored data: otherwise a "fixed" could win over a "vulnerable" that merely
/// did not change.
async fn reduce_stage(conn: &mut PgConnection, parts: &[i32]) -> Result<()> {
    for sql in [
        "DELETE FROM pw_stage_cves WHERE part <> ALL ($1)",
        "DELETE FROM pw_stage_entries WHERE part <> ALL ($1)",
    ] {
        sqlx::query(sql).bind(parts).execute(&mut *conn).await?;
    }
    sqlx::query(
        "DELETE FROM pw_stage_entries WHERE seq IN (SELECT seq FROM (SELECT seq, \
           row_number() OVER (PARTITION BY cve_id, release, package ORDER BY caution DESC, seq) AS n \
           FROM pw_stage_entries) ranked WHERE n > 1)",
    )
    .execute(&mut *conn)
    .await?;
    // Autovacuum never sees temporary tables; without statistics Postgres would have to guess the join order.
    conn.execute("ANALYZE pw_stage_cves; ANALYZE pw_stage_entries")
        .await?;
    Ok(())
}

/// Fills `pw_delta` with the entries that have to be written and `pw_delivered` with one row per delivered CVE.
async fn find_changes(conn: &mut PgConnection, source: &str) -> Result<()> {
    // `quiet`: only the suites differ (Debian: archive/security). They are updated, but do not count as a change.
    conn.execute(
        "CREATE TEMP TABLE pw_delta (seq bigint NOT NULL, cve_id text NOT NULL, release text NOT NULL, \
           package text NOT NULL, status text NOT NULL, fix_version text, old_status text, quiet boolean NOT NULL); \
         CREATE TEMP TABLE pw_delivered (cve_id text NOT NULL, updated_at timestamptz, known boolean NOT NULL, \
           changed boolean NOT NULL)",
    )
    .await?;
    sqlx::query(
        "INSERT INTO pw_delta (seq, cve_id, release, package, status, fix_version, old_status, quiet) \
         SELECT e.seq, e.cve_id, e.release, e.package, e.status, e.fix_version, t.status, \
           t.cve_id IS NOT NULL AND t.status = e.status AND t.fix_version IS NOT DISTINCT FROM e.fix_version \
         FROM pw_stage_entries e LEFT JOIN cve_source_status t \
           ON t.source = $1 AND t.cve_id = e.cve_id AND t.release = e.release AND t.package = e.package \
         WHERE t.cve_id IS NULL OR t.status <> e.status OR t.fix_version IS DISTINCT FROM e.fix_version \
           OR ((e.raw -> 'suites') IS NOT NULL AND (e.raw -> 'suites') IS DISTINCT FROM t.suites)",
    )
    .bind(source)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO pw_delivered (cve_id, updated_at, known, changed) \
         SELECT s.cve_id, s.updated_at, c.id IS NOT NULL, d.cve_id IS NOT NULL \
         FROM (SELECT cve_id, max(updated_at) AS updated_at FROM pw_stage_cves GROUP BY cve_id) s \
           LEFT JOIN cves c ON c.id = s.cve_id \
           LEFT JOIN (SELECT DISTINCT cve_id FROM pw_delta WHERE NOT quiet) d ON d.cve_id = s.cve_id",
    )
    .execute(&mut *conn)
    .await?;
    conn.execute("ANALYZE pw_delta; ANALYZE pw_delivered")
        .await?;
    Ok(())
}

async fn write_cves(conn: &mut PgConnection) -> Result<()> {
    // CVE-Stammdaten nur für neue oder geänderte CVEs schreiben (FK von cve_source_status). Mehrere Records derselben CVE
    // (Debian: `linux` und `linux-6.12`): je Feld zählt die erste Angabe.
    // `source_updated_at` ist ausschließlich das Datum der Quelle (nie der Importzeitpunkt); mehrere Quellen: das neueste
    // gewinnt (`GREATEST` ignoriert NULL). Fehlt es überall, bleibt es NULL = „unbekannt“. Der Importzeitpunkt steht
    // getrennt in `last_synced_at`.
    sqlx::query(
        "INSERT INTO cves (id, description, priority, published_at, source_updated_at, last_synced_at) \
         SELECT s.cve_id, (array_agg(s.description ORDER BY s.seq) FILTER (WHERE s.description IS NOT NULL))[1], \
           (array_agg(s.priority ORDER BY s.seq) FILTER (WHERE s.priority IS NOT NULL))[1], \
           (array_agg(s.published_at ORDER BY s.seq) FILTER (WHERE s.published_at IS NOT NULL))[1], \
           max(s.updated_at), now() \
         FROM pw_stage_cves s JOIN pw_delivered v ON v.cve_id = s.cve_id \
         WHERE v.changed OR NOT v.known GROUP BY s.cve_id \
         ON CONFLICT (id) DO UPDATE SET description = COALESCE(EXCLUDED.description, cves.description), \
           priority = COALESCE(EXCLUDED.priority, cves.priority), \
           published_at = COALESCE(EXCLUDED.published_at, cves.published_at), \
           source_updated_at = GREATEST(cves.source_updated_at, EXCLUDED.source_updated_at), last_synced_at = now()",
    )
    .execute(&mut *conn)
    .await?;
    // Unveränderte, bekannte CVEs: nur der Abgleichzeitpunkt und ein neu gelieferter Quellzeitpunkt (füllt Altzeilen nach).
    sqlx::query(
        "UPDATE cves SET last_synced_at = now(), source_updated_at = GREATEST(cves.source_updated_at, v.updated_at) \
         FROM pw_delivered v WHERE cves.id = v.cve_id AND v.known AND NOT v.changed",
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Returns the number of new or changed rows.
async fn write_entries(conn: &mut PgConnection, source: &str, source_id: &str) -> Result<usize> {
    // Rows left behind by a deleted source of the same type (same status, so they are not part of the delta) are adopted
    // by the current source; otherwise they would stay excluded from evaluation.
    sqlx::query(
        "UPDATE cve_source_status t SET source_id = $2 FROM pw_delivered v \
         WHERE t.source = $1 AND t.cve_id = v.cve_id AND t.source_id IS DISTINCT FROM $2",
    )
    .bind(source)
    .bind(source_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE cve_source_status t SET raw = e.raw FROM pw_delta d JOIN pw_stage_entries e ON e.seq = d.seq \
         WHERE d.quiet AND t.source = $1 AND t.cve_id = d.cve_id AND t.release = d.release AND t.package = d.package",
    )
    .bind(source)
    .execute(&mut *conn)
    .await?;
    let written = sqlx::query(
        "INSERT INTO cve_source_status (cve_id, source, release, package, status, fix_version, raw, source_id) \
         SELECT d.cve_id, $1, d.release, d.package, d.status, d.fix_version, e.raw, $2 \
         FROM pw_delta d JOIN pw_stage_entries e ON e.seq = d.seq WHERE NOT d.quiet \
         ON CONFLICT (cve_id, source, release, package) DO UPDATE SET status = EXCLUDED.status, \
           fix_version = EXCLUDED.fix_version, raw = EXCLUDED.raw, source_id = EXCLUDED.source_id, updated_at = now()",
    )
    .bind(source)
    .bind(source_id)
    .execute(&mut *conn)
    .await?;
    Ok(usize::try_from(written.rows_affected())?)
}

/// One event per new or changed CVE. If there are too many, those on the watchlist come first because only they lead to a
/// notification, then the newest. Returns the number of events.
async fn write_events(conn: &mut PgConnection, source: &str) -> Result<usize> {
    let written = sqlx::query(
        "WITH chosen AS (SELECT cve_id, known FROM pw_delivered d WHERE changed \
           ORDER BY EXISTS (SELECT 1 FROM cve_watchlist w WHERE w.cve_id = d.cve_id) DESC, \
             substr(cve_id, 5, 4) DESC, length(cve_id) DESC, cve_id DESC LIMIT $2), \
         ranked AS (SELECT d.*, c.known, count(*) OVER (PARTITION BY d.cve_id) AS total, \
             row_number() OVER (PARTITION BY d.cve_id ORDER BY d.release COLLATE \"C\", d.package COLLATE \"C\") AS n \
           FROM pw_delta d JOIN chosen c ON c.cve_id = d.cve_id WHERE NOT d.quiet) \
         INSERT INTO events (kind, payload) \
         SELECT CASE WHEN known THEN 'cve_status_changed' ELSE 'cve_new' END, \
           jsonb_build_object('cve_id', cve_id, 'source', $1::text, 'total_changes', max(total), 'changes', \
             jsonb_agg(jsonb_build_object('release', release, 'package', package, 'from', old_status, 'to', status, \
               'fix_version', fix_version) ORDER BY n)) \
         FROM ranked WHERE n <= $3 GROUP BY cve_id, known",
    )
    .bind(source)
    .bind(MAX_EVENTS)
    .bind(MAX_CHANGES_PER_EVENT)
    .execute(&mut *conn)
    .await?;
    sqlx::query("SELECT pg_notify('pw_events', '')")
        .execute(&mut *conn)
        .await?;
    Ok(usize::try_from(written.rows_affected())?)
}
