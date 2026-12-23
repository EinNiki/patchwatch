use crate::authz;
use crate::cve::eval::CveStatus;
use crate::cve::{is_kernel_source, SourceStatus};
use crate::error::{ApiError, ApiResult};
use crate::extract::Authed;
use crate::hostops::hosts_without_cve_source;
use crate::software_scan::FRESH_HOURS;
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgArguments, PgRow};
use sqlx::query::QueryAs;
use sqlx::{FromRow, PgConnection, Postgres};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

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
    /// Only the item with this id, together with all of its findings.
    #[serde(default)]
    id: String,
}

#[derive(Serialize, FromRow)]
pub struct InventoryHost {
    id: i64,
    name: String,
    packages_reported_at: Option<DateTime<Utc>>,
    last_report_at: Option<DateTime<Utc>>,
}

/// An installed package or a component of an imported inventory.
#[derive(Serialize, FromRow)]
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
    stale: bool,
    /// Names the `Group` with the verdict.
    #[serde(skip)]
    facts: String,
    #[sqlx(skip)]
    status: &'static str,
    #[sqlx(skip)]
    reason: &'static str,
    /// The most important ones, all of them if the query names this item.
    #[sqlx(json)]
    findings: Vec<Finding>,
    #[sqlx(skip)]
    findings_total: usize,
}

/// Findings per item in the list. A browser package has thousands, a page with all of them would have megabytes.
const FIRST_FINDINGS: usize = 4;

#[derive(Clone, Deserialize, Serialize)]
pub struct Finding {
    id: String,
    status: String,
    source: String,
    fix_version: Option<String>,
    reason: String,
    url: Option<String>,
}

/// Everything installed that matches the filter. `facts` holds all that a verdict depends on, so rows with the same `facts`
/// share one: the 15,000 packages of ten hosts have about 3,000 different ones. It is the quoted text form of a row, no
/// package can pass for another one.
const SCOPE: &str = r#"WITH scope AS (
  SELECT *, ROW(os_id, os_codename, source, installed, stale, source_old, ecosystem,
                names_release, osv)::text COLLATE "C" AS facts
  FROM (
    SELECT 'dpkg:' || p.host_id || ':' || p.name AS id, p.host_id, h.name AS host_name, p.name, p.version,
           CASE h.os_id WHEN 'windows' THEN 'windows' ELSE 'deb' END AS ecosystem, p.source_name, p.source_version, seen AS last_seen, u.candidate,
           COALESCE(u.security, false) AS security_update, NULL::bigint AS inventory_id, NULL AS context_label,
           NULL AS context_kind, NULL AS identity, NULL AS purl, NULL AS location, NULL::timestamptz AS assessed_at,
           '[]'::jsonb AS findings, h.last_report_at IS NULL OR seen < GREATEST(h.last_report_at, $4) AS stale,
           h.os_id, h.os_codename, COALESCE(p.source_name, p.name) AS source,
           -- The version of a binary package cannot stand in for that of a source package with another name.
           COALESCE(p.source_version, CASE WHEN COALESCE(p.source_name, p.name) = p.name THEN p.version END) AS installed,
           h.id = ANY($6) AS source_old, false AS names_release, NULL AS osv
    FROM host_packages p JOIN hosts h ON h.id = p.host_id
    -- An unchanged list is confirmed as a whole.
    CROSS JOIN LATERAL (SELECT COALESCE(h.packages_reported_at, p.last_seen) AS seen) l
    LEFT JOIN host_updates u ON u.host_id = p.host_id AND u.name = p.name AND u.kind <> 'remove'
    UNION ALL
    SELECT 'sbom:' || c.id, i.host_id, h.name, c.name, c.version, COALESCE(c.ecosystem, 'unknown'), NULL, NULL,
           i.imported_at, NULL, false, i.id, i.label, i.kind, i.identity, c.purl, c.location, c.assessed_at,
           CASE WHEN o.active THEN c.findings ELSE '[]' END, i.imported_at < $4, NULL, NULL, NULL, NULL, false,
           -- Same condition as in `software_scan::osv_query`.
           COALESCE(c.purl ~ '^pkg:(apk/alpine/.*[?&]distro=alpine-\d+\.\d|deb/debian/.*[?&]distro=debian-\d)', false),
           CASE WHEN o.active AND c.findings @> '[{"status": "vulnerable"}]' THEN 'vulnerable'
                WHEN c.purl IS NULL OR c.version IS NULL THEN 'unidentified'
                WHEN NOT o.active THEN 'unchecked'
                WHEN i.scan_error IS NOT NULL THEN 'failed'
                WHEN i.imported_at < $4 OR c.assessed_at IS NULL OR c.assessed_at <= $5 THEN 'old'
                WHEN c.assessment = 'no_known_findings' THEN 'clean'
                ELSE 'no match' END
    FROM software_components c JOIN software_inventories i ON i.id = c.inventory_id JOIN hosts h ON h.id = i.host_id
    CROSS JOIN LATERAL (SELECT EXISTS (SELECT 1 FROM cve_sources d WHERE d.id = i.scan_source_id AND d.kind = 'osv'
                                       AND d.enabled AND d.deleted_at IS NULL) AS active) o
  ) s
  WHERE ($1::bigint IS NULL OR host_id = $1)
    AND ($2 = '' OR strpos(lower(concat_ws(' ', name, source_name, host_name, context_label, identity, purl)), $2) > 0)
    AND ($3 = '' OR ($3 = 'system' AND inventory_id IS NULL) OR context_kind = $3)
    AND ($7 = '' OR id = $7)
)"#;

/// The parameters of `SCOPE`.
struct Scope<'a> {
    host_id: Option<i64>,
    needle: &'a str,
    kind: &'a str,
    /// Package lists and inventories from before are stale.
    reported_since: DateTime<Utc>,
    /// OSV checks from before are stale.
    checked_since: DateTime<Utc>,
    /// Hosts whose CVE source is missing or outdated.
    without_source: Vec<i64>,
    id: &'a str,
}

impl Scope<'_> {
    /// `sql` starts with `SCOPE`, its own parameters are `$8` and up.
    fn query<'q, T>(&'q self, sql: &'q str) -> QueryAs<'q, Postgres, T, PgArguments>
    where
        T: for<'r> FromRow<'r, PgRow>,
    {
        // Planned for these values every time. A plan for any values would read all packages even for a single host.
        sqlx::query_as(sql)
            .persistent(false)
            .bind(self.host_id)
            .bind(self.needle)
            .bind(self.kind)
            .bind(self.reported_since)
            .bind(self.checked_since)
            .bind(&self.without_source)
            .bind(self.id)
    }
}

/// Rows with the same `facts` and their verdict.
#[derive(FromRow)]
struct Group {
    facts: String,
    os_id: Option<String>,
    os_codename: Option<String>,
    /// Source package and its installed version, `None` for components.
    source: Option<String>,
    installed: Option<String>,
    stale: bool,
    /// The CVE source of the host is missing or outdated.
    source_old: bool,
    ecosystem: String,
    /// A distribution package that OSV can be asked about, because its package URL names the release.
    names_release: bool,
    /// Result of the OSV check, `None` for packages.
    osv: Option<String>,
    rows: i64,
    updates: i64,
    security: i64,
    hosts: Vec<i64>,
    #[sqlx(skip)]
    status: &'static str,
    #[sqlx(skip)]
    reason: &'static str,
}

const GROUPS: &str = "SELECT facts, min(os_id) AS os_id, min(os_codename) AS os_codename, min(source) AS source, \
       min(installed) AS installed, bool_or(stale) AS stale, bool_or(source_old) AS source_old, \
       min(ecosystem) AS ecosystem, bool_or(names_release) AS names_release, min(osv) AS osv, \
       count(*) AS rows, count(candidate) AS updates, count(*) FILTER (WHERE security_update) AS security, array_agg(host_id) AS hosts \
     FROM scope GROUP BY facts";

impl Group {
    /// Distribution, release and source package under which the sources list it. The running kernel is judged on the page of
    /// its host.
    fn key(&self) -> Option<(String, String, String)> {
        let source = self.source.as_ref().filter(|s| !is_kernel_source(s))?;
        Some((
            self.os_id.clone()?,
            self.os_codename.clone()?,
            source.clone(),
        ))
    }

    /// Number of rows that pass the update filter.
    fn matching(&self, updates: &str) -> i64 {
        match updates {
            "updates" => self.updates,
            "security" => self.security,
            _ => self.rows,
        }
    }
}

#[derive(Serialize)]
pub struct SoftwareResponse {
    items: Vec<SoftwareItem>,
    total: i64,
    limit: i64,
    offset: i64,
    security_visible: bool,
    hosts: Vec<InventoryHost>,
    /// Totals over the whole filtered scope (before the status filter, the update filter and paging).
    counts: Counts,
}

#[derive(Serialize)]
pub struct Counts {
    all: i64,
    vulnerable: i64,
    fixed: i64,
    unknown: i64,
    hosts_vulnerable: usize,
}

impl Counts {
    fn of(groups: &[Group]) -> Self {
        let rows = |status| {
            let same = groups.iter().filter(|g| bucket(g.status) == status);
            same.map(|g| g.rows).sum::<i64>()
        };
        let (vulnerable, fixed, unknown) = (rows("vulnerable"), rows("fixed"), rows("unknown"));
        let open = groups.iter().filter(|g| bucket(g.status) == "vulnerable");
        let hosts: HashSet<i64> = open.flat_map(|g| g.hosts.iter().copied()).collect();
        Self {
            all: vulnerable + fixed + unknown,
            vulnerable,
            fixed,
            unknown,
            hosts_vulnerable: hosts.len(),
        }
    }
}

/// The values of the status filter in the order of the list.
const BUCKETS: [&str; 3] = ["vulnerable", "unknown", "fixed"];

/// Order of the list and of the findings within an item.
fn rank(status: &str) -> usize {
    match status {
        "vulnerable" => 0,
        "unknown" => 1,
        _ => 2,
    }
}

fn bucket(status: &str) -> &'static str {
    BUCKETS[rank(status)]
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
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.unwrap_or(0);
    let needle = q.q.trim().to_lowercase();
    one_of(
        &q.kind,
        &["system", "application", "container", "manual"],
        "Unbekannte Inventarart.",
    )?;
    one_of(&q.status, &BUCKETS, "Unbekannter Status.")?;
    one_of(
        &q.updates,
        &["updates", "security"],
        "Unbekannter Update-Filter.",
    )?;
    if !(0..=1_000_000).contains(&offset) || needle.len() > 200 {
        return Err(ApiError::BadRequest("ungültiger Software-Filter".into()));
    }
    let security_visible = user.0.can(authz::Permission::CvesRead);
    let stale_after = crate::schedule::stale_after(&st.pool, st.cfg.stale_after_hours).await;
    let mut tx = st.pool.begin().await?;
    // Verdicts, counts and page use the same snapshot during concurrent reports.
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
    let now = Utc::now();
    let mut without_source = Vec::new();
    if security_visible {
        let ids: Vec<i64> = hosts.iter().map(|h| h.id).collect();
        without_source.extend(hosts_without_cve_source(&mut tx, &ids, now).await?);
    }
    let scope = Scope {
        host_id: q.host_id,
        needle: &needle,
        kind: &q.kind,
        reported_since: now - stale_after,
        checked_since: now - Duration::hours(FRESH_HOURS),
        without_source,
        id: &q.id,
    };
    let mut groups: Vec<Group> = scope
        .query(&format!("{SCOPE} {GROUPS}"))
        .fetch_all(&mut *tx)
        .await?;
    if security_visible {
        assess(&mut tx, &mut groups).await?;
    } else {
        for g in &mut groups {
            (g.status, g.reason) = (
                "unknown",
                "Für Sicherheitsbewertungen fehlt das Recht cves.read.",
            );
        }
    }
    let counts = Counts::of(&groups);
    let (mut items, total) = page(&mut tx, &scope, &groups, &q, limit, offset).await?;
    // From here on only the groups of this page are needed.
    let shown: HashSet<&str> = items.iter().map(|i| i.facts.as_str()).collect();
    groups.retain(|g| shown.contains(g.facts.as_str()));
    let known = if security_visible {
        advisories(&mut tx, &groups, "cve_id").await?
    } else {
        Advisories::new()
    };
    tx.commit().await?;
    let first = if q.id.is_empty() {
        FIRST_FINDINGS
    } else {
        usize::MAX
    };
    for g in &groups {
        let mut found = findings(g, &known);
        let total = found.len();
        found.truncate(first);
        for i in items.iter_mut().filter(|i| i.facts == g.facts) {
            (i.status, i.reason) = (g.status, g.reason);
            if !security_visible {
                i.assessed_at = None;
                i.findings.clear();
            } else if g.osv.is_some() {
                i.findings_total = i.findings.len();
                i.findings.truncate(first);
            } else {
                i.findings_total = total;
                i.findings.clone_from(&found);
            }
        }
    }
    Ok(Json(SoftwareResponse {
        items,
        total,
        limit,
        offset,
        security_visible,
        hosts,
        counts,
    }))
}

/// Vulnerable items of one host.
#[derive(Serialize)]
pub struct HostFindings {
    host_id: i64,
    /// Packages of the distribution, without the running kernel.
    system: i64,
    /// Components of containers and applications.
    components: i64,
}

/// GET /software/by-host: how many vulnerable items each host has, by the same verdicts as the list. Hosts without any are
/// left out; without the right to see CVEs the list is empty.
pub async fn by_host(
    user: Authed<authz::p::HostsRead>,
    State(st): State<AppState>,
) -> ApiResult<Json<Vec<HostFindings>>> {
    if !user.0.can(authz::Permission::CvesRead) {
        return Ok(Json(Vec::new()));
    }
    let stale_after = crate::schedule::stale_after(&st.pool, st.cfg.stale_after_hours).await;
    let now = Utc::now();
    let mut tx = st.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await?;
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM hosts")
        .fetch_all(&mut *tx)
        .await?;
    let scope = Scope {
        host_id: None,
        needle: "",
        kind: "",
        reported_since: now - stale_after,
        checked_since: now - Duration::hours(FRESH_HOURS),
        without_source: hosts_without_cve_source(&mut tx, &ids, now)
            .await?
            .into_iter()
            .collect(),
        id: "",
    };
    let mut groups: Vec<Group> = scope
        .query(&format!("{SCOPE} {GROUPS}"))
        .fetch_all(&mut *tx)
        .await?;
    assess(&mut tx, &mut groups).await?;
    tx.commit().await?;
    let mut hosts: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
    for g in groups.iter().filter(|g| bucket(g.status) == "vulnerable") {
        // One entry per item, so a host appears as often as it has one.
        for host in &g.hosts {
            let n = hosts.entry(*host).or_default();
            *(if g.osv.is_none() { &mut n.0 } else { &mut n.1 }) += 1;
        }
    }
    Ok(Json(
        hosts
            .into_iter()
            .map(|(host_id, (system, components))| HostFindings {
                host_id,
                system,
                components,
            })
            .collect(),
    ))
}

/// One page of the items that pass the status and the update filter, and their total number: vulnerable ones first, then
/// unclear, then settled ones, each sorted by name and host.
async fn page(
    conn: &mut PgConnection,
    scope: &Scope<'_>,
    groups: &[Group],
    q: &SoftwareQuery,
    limit: i64,
    offset: i64,
) -> sqlx::Result<(Vec<SoftwareItem>, i64)> {
    let sql = format!(
        "{SCOPE} SELECT * FROM scope WHERE facts = ANY($8) \
         AND ($9 = '' OR ($9 = 'updates' AND candidate IS NOT NULL) OR ($9 = 'security' AND security_update)) \
         ORDER BY name, host_name, id LIMIT $10 OFFSET $11"
    );
    let (mut items, mut total, mut skip) = (Vec::new(), 0, offset);
    for status in BUCKETS {
        if !q.status.is_empty() && q.status != status {
            continue;
        }
        let (mut facts, mut rows) = (Vec::new(), 0);
        for g in groups.iter().filter(|g| bucket(g.status) == status) {
            let n = g.matching(&q.updates);
            if n > 0 {
                facts.push(g.facts.as_str());
                rows += n;
            }
        }
        let room = limit - items.len() as i64;
        if skip < rows && room > 0 {
            let found: Vec<SoftwareItem> = scope
                .query(&sql)
                .bind(facts)
                .bind(&q.updates)
                .bind(room)
                .bind(skip)
                .fetch_all(&mut *conn)
                .await?;
            items.extend(found);
        }
        total += rows;
        skip = (skip - rows).max(0);
    }
    Ok((items, total))
}

struct Advisory {
    cve_id: String,
    status: SourceStatus,
    fix: Option<String>,
}

/// What the sources say, by `Group::key`.
type Advisories = HashMap<(String, String, String), Vec<Advisory>>;

/// Advisories for these packages, `cve_id` is the first column of the query.
async fn advisories(
    conn: &mut PgConnection,
    groups: &[Group],
    cve_id: &str,
) -> sqlx::Result<Advisories> {
    let (mut releases, mut packages) = (BTreeSet::new(), BTreeSet::new());
    for (_, release, package) in groups.iter().filter_map(Group::key) {
        releases.insert(release);
        packages.insert(package);
    }
    // `NOT EXISTS` would be more common, but Postgres has no statistics for the tiny table `cve_sources`, expects far too few
    // rows and sorts them on disk instead of hashing them.
    let rows: Vec<(String, String, String, String, String, Option<String>)> =
        sqlx::query_as(&format!(
            "SELECT {cve_id}, source, release, package, status, fix_version FROM cve_source_status \
             WHERE release = ANY($1) AND package = ANY($2) AND source IN ('debian', 'ubuntu') \
             AND (source_id IS NULL OR source_id NOT IN \
                 (SELECT id FROM cve_sources WHERE NOT enabled OR deleted_at IS NOT NULL)) ORDER BY 1"
        ))
        .persistent(false)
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

/// Verdict for every group. Thousands of CVEs of a package share a few combinations of status and fix version, and only these
/// are read here.
async fn assess(conn: &mut PgConnection, groups: &mut [Group]) -> sqlx::Result<()> {
    let known = advisories(conn, groups, "DISTINCT ''").await?;
    for g in groups {
        (g.status, g.reason) = match (&g.osv, &g.source) {
            (Some(osv), _) => component_verdict(osv, &g.ecosystem, g.names_release),
            (None, source) => {
                package_verdict(source.as_deref().unwrap_or_default(), &findings(g, &known))
            }
        };
    }
    Ok(())
}

/// The advisories for a package, measured against the installed version: open ones first, then unclear, then settled.
fn findings(g: &Group, known: &Advisories) -> Vec<Finding> {
    let installed = g.installed.as_deref();
    let Some(key) = g.key() else {
        return Vec::new();
    };
    let mut out: Vec<Finding> = Vec::new();
    for a in known.get(&key).into_iter().flatten() {
        let fix = a.fix.as_deref();
        let (mut status, mut reason) = crate::software::evaluate(installed, a.status, fix);
        if (g.stale || g.source_old) && matches!(status, CveStatus::Fixed | CveStatus::NotAffected)
        {
            // Nie „sicher“ bei veralteten Daten (Grundregel); der Hinweis sagt aber, was die Quelle meldet und was
            // fehlt, damit das nicht wie ein Widerspruch zur CVE-Seite („behoben“) aussieht.
            reason = stale_reason(&key.0, status, fix, installed, g.stale, g.source_old);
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

/// `osv` is the column of the same name in `SCOPE`.
fn component_verdict(
    osv: &str,
    ecosystem: &str,
    names_release: bool,
) -> (&'static str, &'static str) {
    let supported = names_release || crate::sbom::osv_ecosystem(ecosystem).is_some();
    match osv {
        "vulnerable" => (
            "vulnerable",
            "OSV meldet mindestens eine bekannte Schwachstelle für diese Paketversion.",
        ),
        "unidentified" => (
            "unknown",
            "Für eine eindeutige Prüfung fehlen Package URL oder Version.",
        ),
        _ if !supported => (
            "unknown",
            "Dieses Ökosystem benötigt eine weitere Quelle oder Distributionsangaben; es wurde nicht bei OSV geprüft.",
        ),
        "unchecked" => (
            "unknown",
            "Noch keine Prüfung mit einer aktiven OSV-Quelle vorhanden.",
        ),
        "failed" => (
            "unknown",
            "Die letzte OSV-Prüfung war unvollständig oder ist fehlgeschlagen.",
        ),
        "old" => (
            "unknown",
            "Inventar oder Sicherheitsabgleich ist veraltet oder wurde noch nicht geprüft.",
        ),
        "clean" => (
            "no_known_findings",
            "OSV liefert für diese Paketversion keine bekannten Meldungen. Das ist kein Nachweis für vollständige Sicherheit.",
        ),
        _ => (
            "unknown",
            "Keine passende OSV-Prüfung vorhanden; möglicherweise ist die Quelle auf ein anderes Ökosystem beschränkt.",
        ),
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
