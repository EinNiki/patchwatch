//! Bewertung von Hosts gegen CVEs, Persistenz in `host_cve_status`, Events bei Statuswechsel.

use super::eval::{self, CveStatus, HostKernel, SourceRow, Verdict};
use super::{HostRef, SourceStatus};
use crate::hostops;
use crate::state::AppState;
use anyhow::Result;
use chrono::{Duration, Utc};
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool};
use std::collections::{BTreeSet, HashMap, HashSet};

const MAX_EVENTS_PER_RUN: usize = 50;
/// CVEs that are loaded, judged and stored at a time. A host has tens of thousands of them, and several hosts can report
/// at the same moment, so they must never all be in memory.
///
/// Queries with such a list of ids are not `persistent`: Postgres hashes the list only if it plans the query with the
/// actual values. A cached plan searches the whole list for every row.
const CHUNK: usize = 2000;

#[derive(sqlx::FromRow)]
struct HostRow {
    os_id: Option<String>,
    os_version: Option<String>,
    os_codename: Option<String>,
    running_kernel: Option<String>,
    kernel_package: Option<String>,
    kernel_package_version: Option<String>,
    kernel_source: Option<String>,
    newest_kernel_version: Option<String>,
}

impl HostRow {
    fn kernel(&self) -> HostKernel {
        HostKernel {
            distro_id: self.os_id.clone().unwrap_or_default(),
            codename: self.os_codename.clone(),
            running_release: self.running_kernel.clone(),
            package: self.kernel_package.clone(),
            package_version: self.kernel_package_version.clone(),
            source: self.kernel_source.clone(),
            newest_version: self.newest_kernel_version.clone(),
        }
    }
}

const HOST_COLS: &str =
    "os_id, os_version, os_codename, running_kernel, kernel_package, kernel_package_version, \
                         kernel_source, newest_kernel_version";

async fn load_host(conn: &mut PgConnection, host_id: i64) -> sqlx::Result<Option<HostRow>> {
    sqlx::query_as(&format!(
        "SELECT {HOST_COLS} FROM hosts WHERE id = $1 AND running_kernel IS NOT NULL"
    ))
    .bind(host_id)
    .fetch_optional(conn)
    .await
}

/// Release and source package under which the sources list a kernel.
struct Listed<'a> {
    release: &'a str,
    package: String,
}

impl<'a> Listed<'a> {
    /// `None` if no source has usable data for this kernel (Proxmox, unknown release or package).
    fn of(k: &'a HostKernel) -> Option<Self> {
        if eval::is_proxmox_kernel(k) {
            return None;
        }
        Some(Self {
            release: k.codename.as_deref()?,
            package: eval::tracker_package(&k.distro_id, k.source.as_deref())?,
        })
    }
}

#[derive(sqlx::FromRow)]
struct RowDb {
    cve_id: String,
    source: String,
    release: String,
    package: String,
    status: String,
    fix_version: Option<String>,
}

async fn load_rows(
    conn: &mut PgConnection,
    cves: &[String],
    listed: Option<&Listed<'_>>,
) -> sqlx::Result<HashMap<String, Vec<SourceRow>>> {
    let Some(listed) = listed else {
        return Ok(HashMap::new());
    };
    let rows: Vec<RowDb> = sqlx::query_as(
        "SELECT cve_id, source, release, package, status, fix_version FROM cve_source_status \
         WHERE cve_id = ANY($1) AND release = $2 AND package = $3 \
         AND NOT EXISTS (SELECT 1 FROM cve_sources d WHERE d.id = cve_source_status.source_id \
              AND (NOT d.enabled OR d.deleted_at IS NOT NULL))",
    )
    .bind(cves)
    .bind(listed.release)
    .bind(&listed.package)
    .persistent(false)
    .fetch_all(conn)
    .await?;
    let mut map: HashMap<String, Vec<SourceRow>> = HashMap::new();
    for r in rows {
        map.entry(r.cve_id).or_default().push(SourceRow {
            source: r.source,
            release: r.release,
            package: r.package,
            status: SourceStatus::parse(&r.status),
            fix_version: r.fix_version,
        });
    }
    Ok(map)
}

/// Welche CVEs für diesen Host zu bewerten sind: Watchlist plus alle CVEs mit Daten für (Release, Paket).
/// Those on the watchlist come first because the number of events is limited and only they lead to a notification. The
/// fixed order also keeps two evaluations of one host from blocking each other.
async fn candidates(
    conn: &mut PgConnection,
    listed: Option<&Listed<'_>>,
) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT cve_id FROM (SELECT cve_id, true AS watched FROM cve_watchlist UNION ALL \
                             SELECT cve_id, false FROM cve_source_status WHERE release = $1 AND package = $2) c \
         GROUP BY cve_id ORDER BY bool_or(watched) DESC, cve_id DESC",
    )
    .bind(listed.map(|l| l.release))
    .bind(listed.map(|l| &l.package))
    .fetch_all(conn)
    .await
}

/// Stored status and reason of these CVEs.
async fn load_stored(
    conn: &mut PgConnection,
    host_id: i64,
    cves: &[String],
) -> sqlx::Result<HashMap<String, (String, String)>> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT cve_id, status, reason FROM host_cve_status WHERE host_id = $1 AND cve_id = ANY($2)",
    )
    .bind(host_id)
    .bind(cves)
    .persistent(false)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|(c, s, r)| (c, (s, r))).collect())
}

async fn store(
    conn: &mut PgConnection,
    host_id: i64,
    verdicts: &[(&String, Verdict)],
) -> sqlx::Result<()> {
    if verdicts.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO host_cve_status (host_id, cve_id, status, computed_at, reason, sources) \
         SELECT $1, c, s, now(), r, src FROM UNNEST($2::text[], $3::text[], $4::text[], $5::jsonb[]) AS t(c, s, r, src) \
         ON CONFLICT (host_id, cve_id) DO UPDATE SET status = EXCLUDED.status, reason = EXCLUDED.reason, \
           sources = EXCLUDED.sources, computed_at = EXCLUDED.computed_at",
    )
    .bind(host_id)
    .bind(verdicts.iter().map(|(c, _)| c.as_str()).collect::<Vec<_>>())
    .bind(verdicts.iter().map(|(_, v)| v.status.as_str()).collect::<Vec<_>>())
    .bind(verdicts.iter().map(|(_, v)| v.reason.as_str()).collect::<Vec<_>>())
    .bind(verdicts.iter().map(|(_, v)| Json(&v.sources)).collect::<Vec<_>>())
    .execute(conn)
    .await?;
    Ok(())
}

/// Handlungsbezug: offen, Fix angekündigt, Neustart nötig oder unbekannt. `fixed` und `not_affected` werden
/// ebenfalls gespeichert (für die Host-Ansicht "gefixt"/"nicht betroffen"), lösen aber keine Ereignisse aus.
fn actionable(s: CveStatus) -> bool {
    matches!(
        s,
        CveStatus::Vulnerable
            | CveStatus::FixPending
            | CveStatus::FixedInstalledRebootRequired
            | CveStatus::Unknown
    )
}

/// Ob ein Wechsel `old -> new` ein Ereignis ist. Wie bisher nur, wenn dabei ein Zustand mit Handlungsbezug im Spiel
/// ist: ein neu auftauchendes "gefixt" oder der Wechsel zwischen "gefixt" und "nicht betroffen" ist keines.
fn is_event(old: Option<&str>, new: CveStatus) -> bool {
    match old {
        None => actionable(new),
        Some(o) => o != new.as_str() && (actionable(CveStatus::parse(o)) || actionable(new)),
    }
}

/// Bewertet einen Host neu, speichert Änderungen, erzeugt Events und berechnet den Host-Status.
/// Gibt die Zahl geänderter CVE-Status zurück.
pub async fn evaluate_host(pool: &PgPool, host_id: i64, stale_after: Duration) -> Result<usize> {
    let mut tx = pool.begin().await?;
    let Some(host) = load_host(&mut tx, host_id).await? else {
        return Ok(0);
    };
    let kernel = host.kernel();
    let listed = Listed::of(&kernel);
    let cves = candidates(&mut tx, listed.as_ref()).await?;
    let initial: bool =
        sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM host_cve_status WHERE host_id = $1)")
            .bind(host_id)
            .fetch_one(&mut *tx)
            .await?;
    // Quelle unvollständig, veraltet oder Release ohne Import: daraus entsteht nie ein NEUES "gefixt" oder
    // "nicht betroffen" (bereits bekannte Einträge bleiben stehen).
    let source_missing = hostops::hosts_without_cve_source(&mut tx, &[host_id], Utc::now())
        .await?
        .contains(&host_id);

    let mut changes = 0;
    let mut events: Vec<(&String, Option<String>, CveStatus)> = Vec::new();
    for chunk in cves.chunks(CHUNK) {
        let rows = load_rows(&mut tx, chunk, listed.as_ref()).await?;
        let mut stored = load_stored(&mut tx, host_id, chunk).await?;
        let mut new = Vec::new();
        for cve in chunk {
            let v = eval::evaluate(&kernel, rows.get(cve).map_or(&[][..], Vec::as_slice));
            let (old, reason) = stored.remove(cve).unzip();
            let settled = matches!(v.status, CveStatus::Fixed | CveStatus::NotAffected);
            if settled && old.is_none() && source_missing {
                continue;
            }
            if old.as_deref() == Some(v.status.as_str()) && reason.as_ref() == Some(&v.reason) {
                continue;
            }
            if is_event(old.as_deref(), v.status) {
                changes += 1;
                if events.len() < MAX_EVENTS_PER_RUN {
                    events.push((cve, old, v.status));
                }
            }
            new.push((cve, v));
        }
        store(&mut tx, host_id, &new).await?;
    }
    // CVEs that are no longer candidates. Without a join on purpose: with missing or old statistics Postgres would compare
    // every stored row with every candidate.
    sqlx::query("DELETE FROM host_cve_status WHERE host_id = $1 AND cve_id <> ALL($2)")
        .bind(host_id)
        .bind(&cves)
        .persistent(false)
        .execute(&mut *tx)
        .await?;

    // Erste Bewertung eines Hosts erzeugt keine Event-Flut; danach je Statuswechsel ein Event.
    if !initial && !events.is_empty() {
        for (cve, from, to) in events {
            sqlx::query(
                "INSERT INTO events (kind, payload) SELECT 'host_cve_status_changed', jsonb_build_object( \
                   'host_id', id, 'host', name, 'cve_id', $2::text, 'from', $3::text, 'to', $4::text, \
                   'watched', EXISTS (SELECT 1 FROM cve_watchlist WHERE cve_id = $2)) FROM hosts WHERE id = $1",
            )
            .bind(host_id)
            .bind(cve)
            .bind(from)
            .bind(to.as_str())
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("SELECT pg_notify('pw_events', '')")
            .execute(&mut *tx)
            .await?;
    }

    hostops::recompute_host(&mut tx, host_id, stale_after, Utc::now()).await?;
    tx.commit().await?;
    Ok(changes)
}

/// Live-Bewertung für Zellen ohne gespeicherten Status (Matrix): `(host_id, cve_id) -> Verdict`.
pub async fn evaluate_live(
    pool: &PgPool,
    host_ids: &[i64],
    cve_ids: &[String],
) -> Result<HashMap<(i64, String), Verdict>> {
    let mut conn = pool.acquire().await?;
    let mut out = HashMap::new();
    for &hid in host_ids {
        let Some(host) = load_host(&mut conn, hid).await? else {
            continue;
        };
        let kernel = host.kernel();
        let rows = load_rows(&mut conn, cve_ids, Listed::of(&kernel).as_ref()).await?;
        for c in cve_ids {
            out.insert(
                (hid, c.clone()),
                eval::evaluate(&kernel, rows.get(c).map_or(&[][..], Vec::as_slice)),
            );
        }
    }
    Ok(out)
}

#[derive(sqlx::FromRow)]
struct HostKey {
    id: i64,
    os_id: Option<String>,
    os_codename: Option<String>,
    kernel_source: Option<String>,
}

/// Hosts, deren Kernel zu den geänderten (Release, Paket)-Paaren passt, neu bewerten.
pub async fn reevaluate_affected(
    state: &AppState,
    pairs: &HashSet<(String, String)>,
) -> Result<usize> {
    let hosts: Vec<HostKey> = sqlx::query_as(
        "SELECT id, os_id, os_codename, kernel_source FROM hosts WHERE running_kernel IS NOT NULL",
    )
    .fetch_all(&state.pool)
    .await?;
    let hit = hosts.into_iter().filter_map(|h| {
        let package =
            eval::tracker_package(h.os_id.as_deref().unwrap_or(""), h.kernel_source.as_deref())?;
        pairs.contains(&(h.os_codename?, package)).then_some(h.id)
    });
    Ok(evaluate_hosts(state, hit.collect()).await)
}

/// Alle Hosts einer Distribution neu bewerten (z. B. wenn deren CVE-Quelle wieder nutzbar wird).
pub async fn reevaluate_kind(state: &AppState, kind: &str) -> Result<usize> {
    let ids: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM hosts WHERE running_kernel IS NOT NULL AND os_id = $1")
            .bind(kind)
            .fetch_all(&state.pool)
            .await?;
    Ok(evaluate_hosts(state, ids).await)
}

/// Alle Hosts neu bewerten (z. B. nach Änderung der Watchlist).
pub async fn reevaluate_all(state: &AppState) -> Result<usize> {
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM hosts WHERE running_kernel IS NOT NULL")
        .fetch_all(&state.pool)
        .await?;
    Ok(evaluate_hosts(state, ids).await)
}

/// Bewertet Hosts nacheinander; ein Fehler bei einem hält die anderen nicht auf. Gibt die Zahl der bewerteten zurück.
async fn evaluate_hosts(state: &AppState, ids: Vec<i64>) -> usize {
    // The value from the settings, as for every report: with another one hosts would change to "stale" and back.
    let stale_after = crate::schedule::stale_after(&state.pool, state.cfg.stale_after_hours).await;
    let mut n = 0;
    for id in ids {
        match evaluate_host(&state.pool, id, stale_after).await {
            Ok(_) => n += 1,
            Err(e) => tracing::error!(host = id, error = %e, "Neubewertung fehlgeschlagen"),
        }
    }
    n
}

/// Host-Kernels für Quellen mit versionsbezogener Abfrage (OSV); Proxmox-Kernel werden ausgelassen.
pub async fn host_refs(pool: &PgPool) -> Result<Vec<HostRef>> {
    let rows: Vec<HostRow> = sqlx::query_as(&format!(
        "SELECT {HOST_COLS} FROM hosts WHERE running_kernel IS NOT NULL AND kernel_package_version IS NOT NULL"
    ))
    .fetch_all(pool)
    .await?;
    let mut out = BTreeSet::new(); // sorted: OSV recognises unchanged queries by it
    for r in rows {
        let k = r.kernel();
        if eval::is_proxmox_kernel(&k) {
            continue;
        }
        if let (Some(codename), Some(version), Some(os_version), Some(package)) = (
            r.os_codename.clone(),
            r.kernel_package_version.clone(),
            r.os_version.clone(),
            eval::tracker_package(&k.distro_id, k.source.as_deref()),
        ) {
            out.insert(HostRef {
                distro_id: k.distro_id,
                os_version,
                codename,
                package,
                version,
            });
        }
    }
    Ok(out.into_iter().collect())
}
