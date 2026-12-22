use crate::authz;
use crate::cve::eval::CveStatus;
use crate::cve::{is_kernel_source, SourceStatus};
use crate::error::{ApiError, ApiResult};
use crate::extract::Authed;
use crate::hostops::hosts_without_cve_source;
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as SqlJson;
use sqlx::PgConnection;
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Deserialize)]
pub struct SoftwareQuery {
    host_id: Option<i64>,
    #[serde(default)]
    q: String,
    limit: Option<i64>,
    offset: Option<i64>,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    status: String,
    /// "" | "updates" (Kandidat vorhanden) | "security" (Sicherheitsupdate)
    #[serde(default)]
    updates: String,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct InventoryHost {
    id: i64,
    name: String,
    packages_reported_at: Option<DateTime<Utc>>,
    last_report_at: Option<DateTime<Utc>>,
}

/// An installed package or a component of an imported inventory. Columns that are not part of the answer only serve the
/// verdict; everything from `source_old` on is filled in after loading.
#[derive(Serialize, sqlx::FromRow)]
pub struct SoftwareItem {
    id: String,
    host_id: i64,
    host_name: String,
    name: String,
    version: Option<String>,
    ecosystem: String,
    source_name: Option<String>,
    source_version: Option<String>,
    last_seen: DateTime<Utc>,
    candidate: Option<String>,
    security_update: bool,
    inventory_id: Option<i64>,
    context_label: Option<String>,
    context_kind: Option<String>,
    identity: Option<String>,
    purl: Option<String>,
    location: Option<String>,
    assessed_at: Option<DateTime<Utc>>,
    #[serde(skip)]
    os_id: Option<String>,
    #[serde(skip)]
    os_codename: Option<String>,
    #[serde(skip)]
    last_report_at: Option<DateTime<Utc>>,
    #[serde(skip)]
    component_id: Option<i64>,
    #[serde(skip)]
    component_vulnerable: bool,
    #[serde(skip)]
    assessment: Option<String>,
    #[serde(skip)]
    scan_error: Option<String>,
    #[serde(skip)]
    source_enabled: bool,
    /// The CVE source of this host is missing or outdated.
    #[serde(skip)]
    #[sqlx(skip)]
    source_old: bool,
    #[sqlx(skip)]
    stale: bool,
    #[sqlx(skip)]
    status: &'static str,
    #[sqlx(skip)]
    reason: &'static str,
    #[sqlx(skip)]
    findings: Vec<Finding>,
}

#[derive(Deserialize, Serialize)]
pub struct Finding {
    id: String,
    status: String,
    source: String,
    fix_version: Option<String>,
    reason: String,
    url: Option<String>,
}

const SCOPE: &str = "SELECT p.*, h.name AS host_name, h.os_id, h.os_codename, h.last_report_at, \
       u.candidate, COALESCE(u.security, false) AS security_update \
     FROM ( \
       SELECT 'dpkg:' || hp.host_id || ':' || hp.name AS id, hp.host_id, hp.name, hp.version, hp.source_name, \
              hp.source_version, hp.last_seen, 'deb'::text AS ecosystem, NULL::bigint AS inventory_id, \
              NULL::text AS context_label, NULL::text AS context_kind, NULL::text AS identity, NULL::text AS purl, \
              NULL::text AS location, NULL::bigint AS component_id, false AS component_vulnerable, \
              NULL::text AS assessment, NULL::timestamptz AS assessed_at, NULL::text AS scan_error, true AS source_enabled \
       FROM host_packages hp \
       UNION ALL \
       SELECT 'sbom:' || c.id, i.host_id, c.name, c.version, NULL, NULL, i.imported_at, COALESCE(c.ecosystem, 'unknown'), \
              i.id, i.label, i.kind, i.identity, c.purl, c.location, c.id, c.findings @> '[{\"status\": \"vulnerable\"}]', \
              c.assessment, c.assessed_at, i.scan_error, \
              EXISTS (SELECT 1 FROM cve_sources d \
                      WHERE d.id = i.scan_source_id AND d.kind = 'osv' AND d.enabled AND d.deleted_at IS NULL) \
       FROM software_components c JOIN software_inventories i ON i.id = c.inventory_id \
     ) p \
     JOIN hosts h ON h.id = p.host_id \
     LEFT JOIN host_updates u \
       ON p.component_id IS NULL AND u.host_id = p.host_id AND u.name = p.name AND u.kind <> 'remove' \
     WHERE ($1::bigint IS NULL OR h.id = $1) \
       AND ($2 = '' OR strpos(lower(concat_ws(' ', p.name, p.source_name, h.name, p.context_label, p.identity, p.purl)), $2) > 0) \
       AND ($3 = '' OR ($3 = 'system' AND p.component_id IS NULL) OR p.context_kind = $3) \
     ORDER BY p.name, h.name, p.id LIMIT $4";

/// Upper bound of rows that are assessed per request; keeps counts and the status filter exact below it.
const SCOPE_CAP: usize = 5000;

#[derive(Serialize)]
pub struct SoftwareResponse {
    items: Vec<SoftwareItem>,
    total: usize,
    limit: usize,
    offset: usize,
    security_visible: bool,
    hosts: Vec<InventoryHost>,
    /// Totals over the whole filtered scope (before the status filter and paging).
    counts: Counts,
    /// True when the scope exceeded `SCOPE_CAP` rows and the counts cover only the first rows.
    capped: bool,
}

#[derive(Serialize)]
pub struct Counts {
    all: usize,
    vulnerable: usize,
    fixed: usize,
    unknown: usize,
    hosts_vulnerable: usize,
}

impl Counts {
    fn of(items: &[SoftwareItem]) -> Self {
        let n = |status| items.iter().filter(|i| bucket(i.status) == status).count();
        Self {
            all: items.len(),
            vulnerable: n("vulnerable"),
            fixed: n("fixed"),
            unknown: n("unknown"),
            hosts_vulnerable: items
                .iter()
                .filter(|i| i.status == "vulnerable")
                .map(|i| i.host_id)
                .collect::<HashSet<_>>()
                .len(),
        }
    }
}

/// Order of the list and of the findings within an item.
fn rank(status: &str) -> u8 {
    match status {
        "vulnerable" => 0,
        "unknown" => 1,
        _ => 2,
    }
}

fn bucket(status: &str) -> &'static str {
    ["vulnerable", "unknown", "fixed"][usize::from(rank(status))]
}

fn one_of(value: &str, allowed: &[&str], message: &str) -> ApiResult<()> {
    if value.is_empty() || allowed.contains(&value) {
        return Ok(());
    }
    Err(ApiError::BadRequest(message.into()))
}

/// A bounded, searchable inventory. Findings are computed from current source rows,
/// so disabled feeds, package removals and version changes cannot leave stale verdicts.
pub async fn list(
    user: Authed<authz::p::HostsRead>,
    State(st): State<AppState>,
    Query(q): Query<SoftwareQuery>,
) -> ApiResult<Json<SoftwareResponse>> {
    let limit = q.limit.unwrap_or(50).clamp(1, 200) as usize;
    let offset = q.offset.unwrap_or(0);
    let needle = q.q.trim().to_lowercase();
    one_of(
        &q.kind,
        &["system", "application", "container", "manual"],
        "Unbekannte Inventarart.",
    )?;
    one_of(
        &q.status,
        &["vulnerable", "fixed", "unknown"],
        "Unbekannter Status.",
    )?;
    one_of(
        &q.updates,
        &["updates", "security"],
        "Unbekannter Update-Filter.",
    )?;
    if !(0..=1_000_000).contains(&offset) || needle.len() > 200 {
        return Err(ApiError::BadRequest("ungültiger Software-Filter".into()));
    }
    let offset = offset as usize;
    let security_visible = user.0.can(authz::Permission::CvesRead);
    let stale_after = crate::schedule::stale_after(&st.pool, st.cfg.stale_after_hours).await;
    let mut tx = st.pool.begin().await?;
    // Counts, page and assessment use the same snapshot during concurrent reports.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await?;
    let hosts: Vec<InventoryHost> = sqlx::query_as(
        "SELECT id, name, packages_reported_at, last_report_at FROM hosts \
         ORDER BY name, id",
    )
    .fetch_all(&mut *tx)
    .await?;
    if q.host_id
        .is_some_and(|id| !hosts.iter().any(|h| h.id == id))
    {
        return Err(ApiError::NotFound);
    }
    let mut items: Vec<SoftwareItem> = sqlx::query_as(SCOPE)
        .bind(q.host_id)
        .bind(&needle)
        .bind(&q.kind)
        .bind(SCOPE_CAP as i64 + 1)
        .fetch_all(&mut *tx)
        .await?;
    let capped = items.len() > SCOPE_CAP;
    items.truncate(SCOPE_CAP);
    mark_stale(&mut items, stale_after);
    if security_visible {
        assess(&mut tx, &mut items).await?;
    } else {
        for i in &mut items {
            i.assessed_at = None;
            (i.status, i.reason) = (
                "unknown",
                "Für Sicherheitsbewertungen fehlt das Recht cves.read.",
            );
        }
    }
    // Counts and the status filter cover the whole scope; paging happens after the verdicts are known.
    let counts = Counts::of(&items);
    items.retain(|i| {
        (q.status.is_empty() || bucket(i.status) == q.status)
            && match q.updates.as_str() {
                "updates" => i.candidate.is_some(),
                "security" => i.security_update,
                _ => true,
            }
    });
    // Vulnerable first, then unclear, then settled; the SQL order (name, host) is kept within a group.
    items.sort_by_key(|i| rank(i.status));
    let total = items.len();
    let mut items: Vec<SoftwareItem> = items.into_iter().skip(offset).take(limit).collect();
    if security_visible {
        add_findings(&mut tx, &mut items).await?;
    }
    tx.commit().await?;
    Ok(Json(SoftwareResponse {
        items,
        total,
        limit,
        offset,
        security_visible,
        hosts,
        counts,
        capped,
    }))
}

impl SoftwareItem {
    /// Source package and its installed version. The version of a binary package cannot stand in for that of a source
    /// package with another name.
    fn source(&self) -> (&str, Option<&str>) {
        let name = self.source_name.as_deref().unwrap_or(&self.name);
        let binary = self.version.as_deref().filter(|_| name == self.name);
        (name, self.source_version.as_deref().or(binary))
    }

    /// Distribution, release and source package under which the sources list this package. The running kernel is judged
    /// on the page of its host.
    fn key(&self) -> Option<(String, String, String)> {
        let (name, _) = self.source();
        if self.component_id.is_some() || is_kernel_source(name) {
            return None;
        }
        Some((self.os_id.clone()?, self.os_codename.clone()?, name.into()))
    }
}

fn mark_stale(items: &mut [SoftwareItem], stale_after: Duration) {
    let now = Utc::now();
    for i in items {
        let missing_in_report =
            i.component_id.is_none() && i.last_report_at.is_none_or(|t| i.last_seen < t);
        i.stale = missing_in_report || now - i.last_seen > stale_after;
    }
}

struct Advisory {
    cve_id: String,
    status: SourceStatus,
    fix: Option<String>,
}

/// What the sources say, by `SoftwareItem::key`.
type Advisories = HashMap<(String, String, String), Vec<Advisory>>;

/// Advisories for these packages, `cve_id` is the first column of the query.
async fn advisories(
    conn: &mut PgConnection,
    items: &[SoftwareItem],
    cve_id: &str,
) -> sqlx::Result<Advisories> {
    let (mut releases, mut packages) = (BTreeSet::new(), BTreeSet::new());
    for (_, release, package) in items.iter().filter_map(SoftwareItem::key) {
        releases.insert(release);
        packages.insert(package);
    }
    let rows: Vec<(String, String, String, String, String, Option<String>)> =
        sqlx::query_as(&format!(
            "SELECT {cve_id}, source, release, package, status, fix_version FROM cve_source_status c \
             WHERE release = ANY($1) AND package = ANY($2) AND source IN ('debian', 'ubuntu') \
             AND NOT EXISTS (SELECT 1 FROM cve_sources d WHERE d.id = c.source_id \
                 AND (NOT d.enabled OR d.deleted_at IS NOT NULL)) ORDER BY 1"
        ))
        .bind(Vec::from_iter(releases))
        .bind(Vec::from_iter(packages))
        .fetch_all(conn)
        .await?;
    let mut out = Advisories::new();
    for (cve_id, source, release, package, status, fix) in rows {
        let status = SourceStatus::parse(&status);
        out.entry((source, release, package))
            .or_default()
            .push(Advisory {
                cve_id,
                status,
                fix,
            });
    }
    Ok(out)
}

/// Verdict for every item. Thousands of CVEs of a package share a few combinations of status and fix version, and only
/// these are read here: the scope has up to `SCOPE_CAP` packages, the answer shows one page of them.
async fn assess(conn: &mut PgConnection, items: &mut [SoftwareItem]) -> sqlx::Result<()> {
    let known = advisories(conn, items, "DISTINCT ''").await?;
    let hosts: HashSet<i64> = items.iter().map(|i| i.host_id).collect();
    let without_source = hosts_without_cve_source(conn, &Vec::from_iter(hosts), Utc::now()).await?;
    for i in items {
        (i.status, i.reason) = if i.component_id.is_some() {
            component_verdict(i)
        } else {
            i.source_old = without_source.contains(&i.host_id);
            package_verdict(i.source().0, &findings(i, &known))
        };
    }
    Ok(())
}

/// Every CVE of these items.
async fn add_findings(conn: &mut PgConnection, items: &mut [SoftwareItem]) -> sqlx::Result<()> {
    let known = advisories(conn, items, "cve_id").await?;
    let components: Vec<i64> = items
        .iter()
        .filter(|i| i.source_enabled)
        .filter_map(|i| i.component_id)
        .collect();
    let rows: Vec<(i64, SqlJson<Vec<Finding>>)> =
        sqlx::query_as("SELECT id, findings FROM software_components WHERE id = ANY($1)")
            .bind(components)
            .fetch_all(conn)
            .await?;
    let mut imported: HashMap<i64, SqlJson<Vec<Finding>>> = rows.into_iter().collect();
    for i in items {
        i.findings = match i.component_id {
            Some(id) => imported.remove(&id).map_or_else(Vec::new, |f| f.0),
            None => findings(i, &known),
        };
    }
    Ok(())
}

/// The advisories for a package, measured against the installed version: open ones first, then unclear, then settled.
fn findings(item: &SoftwareItem, known: &Advisories) -> Vec<Finding> {
    let (_, installed) = item.source();
    let Some(key) = item.key() else {
        return Vec::new();
    };
    let mut out: Vec<Finding> = Vec::new();
    for a in known.get(&key).into_iter().flatten() {
        let fix = a.fix.as_deref();
        let (mut status, mut reason) = crate::software::evaluate(installed, a.status, fix);
        if (item.stale || item.source_old)
            && matches!(status, CveStatus::Fixed | CveStatus::NotAffected)
        {
            // Nie „sicher“ bei veralteten Daten (Grundregel); der Hinweis sagt aber, was die Quelle meldet und was
            // fehlt, damit das nicht wie ein Widerspruch zur CVE-Seite („behoben“) aussieht.
            reason = stale_reason(&key.0, status, fix, installed, item.stale, item.source_old);
            status = CveStatus::Unknown;
        }
        out.push(Finding {
            id: a.cve_id.clone(),
            status: status.as_str().to_owned(),
            source: key.0.clone(),
            fix_version: a.fix.clone(),
            reason,
            url: None,
        });
    }
    // Prioritize the verdict for this installed version, not the advisory ID or
    // upstream status: a published fix can still leave this package vulnerable.
    out.sort_by_key(|f| rank(&f.status));
    out
}

/// `findings` in the order of `findings()`: the first one decides.
fn package_verdict(source: &str, findings: &[Finding]) -> (&'static str, &'static str) {
    match findings.first().map(|f| f.status.as_str()) {
        Some("vulnerable") => (
            "vulnerable",
            "Mindestens eine bekannte Schwachstelle betrifft diese Paketversion.",
        ),
        Some("unknown") => (
            "unknown",
            "Mindestens eine Bewertung ist unklar oder die Daten sind veraltet.",
        ),
        Some(_) => ("known_fixed", "Die zugeordneten Meldungen sind für diese installierte Version erledigt. Laufende Prozesse wurden nicht geprüft."),
        None if is_kernel_source(source) => (
            "unknown",
            "Den laufenden Kernel und nötige Neustarts bewertet die Host-Seite.",
        ),
        None => ("unknown", "Keine passende Sicherheitsbewertung vorhanden; das ist kein Nachweis für Sicherheit."),
    }
}

fn component_verdict(c: &SoftwareItem) -> (&'static str, &'static str) {
    let fresh = c
        .assessed_at
        .is_some_and(|at| Utc::now() - at < Duration::hours(crate::software_scan::FRESH_HOURS));
    if c.source_enabled && c.component_vulnerable {
        (
            "vulnerable",
            "OSV meldet mindestens eine bekannte Schwachstelle für diese Paketversion.",
        )
    } else if c.purl.is_none() || c.version.is_none() {
        (
            "unknown",
            "Für eine eindeutige Prüfung fehlen Package URL oder Version.",
        )
    } else if crate::sbom::osv_ecosystem(&c.ecosystem).is_none() {
        ("unknown", "Dieses Ökosystem benötigt eine weitere Quelle oder Distributionsangaben; es wurde nicht bei OSV geprüft.")
    } else if !c.source_enabled {
        (
            "unknown",
            "Noch keine Prüfung mit einer aktiven OSV-Quelle vorhanden.",
        )
    } else if c.scan_error.is_some() {
        (
            "unknown",
            "Die letzte OSV-Prüfung war unvollständig oder ist fehlgeschlagen.",
        )
    } else if !fresh || c.stale {
        (
            "unknown",
            "Inventar oder Sicherheitsabgleich ist veraltet oder wurde noch nicht geprüft.",
        )
    } else if c.assessment.as_deref() == Some("no_known_findings") {
        ("no_known_findings", "OSV liefert für diese Paketversion keine bekannten Meldungen. Das ist kein Nachweis für vollständige Sicherheit.")
    } else {
        ("unknown", "Keine passende OSV-Prüfung vorhanden; möglicherweise ist die Quelle auf ein anderes Ökosystem beschränkt.")
    }
}

/// Hinweis für „laut Quelle behoben/nicht betroffen, aber Daten veraltet“: nennt Quelle, Fix- und installierte Version
/// und welcher Teil veraltet ist.
fn stale_reason(
    source: &str,
    status: CveStatus,
    fix: Option<&str>,
    installed: Option<&str>,
    list_old: bool,
    source_old: bool,
) -> String {
    let said = match (status, fix) {
        (CveStatus::Fixed, Some(f)) => format!(
            "Laut {source} behoben ab {f} (installiert {})",
            installed.unwrap_or("?")
        ),
        (CveStatus::Fixed, None) => format!("Laut {source} behoben"),
        _ => format!("Laut {source} nicht betroffen"),
    };
    let what = match (list_old, source_old) {
        (true, true) => "Paketliste und Sicherheitsquelle veraltet sind",
        (true, false) => "die Paketliste veraltet ist",
        _ => "die Sicherheitsquelle veraltet ist",
    };
    format!("{said}; nicht abschließend, weil {what}.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_reason_names_source_versions_and_missing_part() {
        assert_eq!(
            stale_reason("debian", CveStatus::Fixed, Some("0.7.21"), Some("3.0.4"), true, false),
            "Laut debian behoben ab 0.7.21 (installiert 3.0.4); nicht abschließend, weil die Paketliste veraltet ist."
        );
        assert_eq!(
            stale_reason("debian", CveStatus::NotAffected, None, None, false, true),
            "Laut debian nicht betroffen; nicht abschließend, weil die Sicherheitsquelle veraltet ist."
        );
    }
}
