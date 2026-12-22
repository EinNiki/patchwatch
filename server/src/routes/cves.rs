use crate::authz;
use crate::error::{ApiError, ApiResult};
use crate::extract::{Authed, CsrfAuthed};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};

/// CVE-ID wie `CVE-2024-1086`.
pub fn valid_cve_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, num)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.chars().all(|c| c.is_ascii_digit())
        && (4..=7).contains(&num.len())
        && num.chars().all(|c| c.is_ascii_digit())
}

#[derive(Deserialize)]
pub struct ListQuery {
    watchlist: Option<bool>,
    q: Option<String>,
    /// `mine` (Standard): nur Releases, die auf mindestens einem Host laufen; `all`: alle.
    releases: Option<String>,
    /// Nur CVEs mit Eintrag dieser Quelle (`debian`, `ubuntu`, `osv`).
    distro: Option<String>,
    /// Alt-URL: `debian_fixed_ubuntu_open` oder `ubuntu_fixed_debian_open` (Alias für `debian`/`ubuntu`).
    split: Option<String>,
    /// Fix-Stand je Distribution: `fixed` oder `open` (verwundbar oder Fix angekündigt); UND zwischen den Distributionen.
    debian: Option<String>,
    ubuntu: Option<String>,
    /// „Betrifft“: `mine` (Standard): mindestens ein Host ist verwundbar, hat nur einen angekündigten Fix oder braucht
    /// einen Neustart (`AFFECTING_STATUSES`); `all`: auch CVEs, die keinen deiner Hosts betreffen.
    affects: Option<String>,
    /// Sortierung: `hosts` (Standard: betroffene Hosts, dann Level, dann Veröffentlichung), `latest` (Veröffentlichung),
    /// `level` (Priorität 10→0) oder `updated` (Änderung laut Quelle).
    sort: Option<String>,
    /// Richtung: `desc` (Standard) oder `asc`.
    dir: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct CveRow {
    id: String,
    description: Option<String>,
    priority: Option<String>,
    /// Priorität als Stufe 0–10 (0 = unbekannt), abgeleitet aus `priority`.
    #[sqlx(skip)]
    level: u8,
    published_at: Option<DateTime<Utc>>,
    /// Letzte Änderung laut Quelle (bei mehreren Quellen die neueste); `null`, wenn keine Quelle ein Datum liefert.
    /// Nie der Importzeitpunkt (der steht in `last_synced_at`).
    updated_at: Option<DateTime<Utc>>,
    /// Zuletzt mit einer Quelle abgeglichen; `null`, solange keine Quelle die CVE geliefert hat.
    last_synced_at: Option<DateTime<Utc>>,
    watched: bool,
    note: Option<String>,
    /// In der CISA-KEV-Liste (aktiv ausgenutzt).
    exploited: bool,
    hosts_vulnerable: i64,
    hosts_fix_pending: i64,
    /// Fix installiert, läuft erst nach dem Neustart.
    hosts_reboot: i64,
    hosts_unknown: i64,
    /// Namen der betroffenen Hosts (verwundbar, Fix angekündigt, Neustart nötig), höchstens `AFFECTED_NAMES`; nur in der
    /// Liste gefüllt. Die Gesamtzahl steht in den `hosts_*`-Zählern.
    #[sqlx(default)]
    affected_hosts: Vec<String>,
}

/// Höchstzahl der Hostnamen je CVE in der Liste (Chips; der Rest steht als „+N“).
const AFFECTED_NAMES: i64 = 6;

#[derive(Serialize)]
pub struct CveOut {
    #[serde(flatten)]
    cve: CveRow,
    distros: Vec<Distro>,
    /// Anzahl Releases, die wegen `releases=mine` nicht in `distros` stehen.
    hidden_releases: usize,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct SourceRow {
    source: String,
    release: String,
    package: String,
    status: String,
    fix_version: Option<String>,
    updated_at: DateTime<Utc>,
}

/// Ein Chip je (Quelle, Release): der ungünstigste Status über alle Pakete.
#[derive(Serialize, Clone, sqlx::FromRow)]
pub struct Distro {
    #[serde(skip)]
    cve_id: String,
    source: String,
    release: String,
    status: String,
    package: String,
    fix_version: Option<String>,
    updated_at: DateTime<Utc>,
    /// Release läuft auf mindestens einem Host.
    mine: bool,
    /// Anzahl Pakete dieser Quelle/Release.
    packages: i64,
    /// Debian: Status und Version je Suite (Archiv, Security); `null`, wenn noch nicht importiert.
    suites: Option<Value>,
}

/// Status des Chips: Debian führt EINEN Status je Release ("resolved" mit Fix-Version). Steckt diese Version weder im
/// Archiv noch in Security (nur z. B. in einem Zwischenarchiv), ist der Fix für Hosts noch nicht erreichbar: offen.
/// Ohne Suiten-Angabe (ältere Zeilen) bleibt der Status des Trackers. Anzeige und Filter lesen beide dies.
const EFFECTIVE_STATUS_SQL: &str = "CASE WHEN s.source = 'debian' AND s.status = 'fixed' AND NOT jsonb_path_exists(s.suites, '$.*.status ? (@ == \"fixed\")') THEN 'vulnerable' ELSE s.status END";
/// Rang für „ungünstigster Status zuerst“ (SQL; Chip-Status = kleinster Rang aller Pakete).
fn severity_sql() -> String {
    format!("CASE ({EFFECTIVE_STATUS_SQL}) WHEN 'vulnerable' THEN 0 WHEN 'fix_pending' THEN 1 WHEN 'unknown' THEN 2 WHEN 'fixed' THEN 3 ELSE 4 END")
}
/// Zustände, in denen ein Host von einer CVE „betroffen“ ist (verwundbar, Fix nur angekündigt, Neustart nötig).
/// „Unbekannt“ (z. B. Proxmox), „gefixt“ und „nicht betroffen“ zählen nicht. Filter „Betrifft“ und Sortierung lesen dies.
const AFFECTING_STATUSES: &str = "'vulnerable','fix_pending','fixed_installed_reboot_required'";
/// Release läuft auf mindestens einem Host (Umfang „meine Releases“).
const MINE_SQL: &str =
    "s.release IN (SELECT os_codename FROM hosts WHERE os_codename IS NOT NULL AND os_codename <> '')";

/// Die EINE Definition, welche Zeilen zu den Chips (Quelle, Release) einer CVE gehören: Anzeige (`chips_for`) und Filter
/// (`chip_filter`) lesen beide dieses SQL, damit ein Chip, der „gefixt“ zeigt, vom Filter „gefixt“ gefunden wird (und
/// umgekehrt).
///
/// Ein Chip fasst alle Pakete der Quelle/Release zusammen: der ungünstigste Status gewinnt (Rang `severity_sql`, bei
/// Gleichstand das erste Paket alphabetisch). Für Releases, die auf einem Host laufen, zählen nur die Pakete, auf die
/// sich die Bewertung der Hosts stützt (`host_cve_status.sources`); sonst färbt z. B. `linux-nvidia` den Chip rot,
/// obwohl der Host `linux` nutzt. Anreicherungsquellen (NVD, CISA KEV) führen Release `*` und haben keinen Chip.
/// `s_cond` und `hs_cond` schränken nur die Menge ein, nie die Definition.
fn chip_rows(s_cond: &str, hs_cond: &str) -> String {
    format!(
        "FROM cve_source_status s \
         LEFT JOIN (SELECT hs.cve_id, u->>'source' AS source, u->>'release' AS release, array_agg(DISTINCT u->>'package') AS pkgs \
                    FROM host_cve_status hs CROSS JOIN LATERAL jsonb_array_elements(hs.sources) u {hs_cond} GROUP BY 1, 2, 3) ud \
                ON ud.cve_id = s.cve_id AND ud.source = s.source AND ud.release = s.release \
         WHERE s.release <> '*' AND {s_cond} AND NOT ({MINE_SQL} AND ud.pkgs IS NOT NULL AND NOT (s.package = ANY(ud.pkgs)))"
    )
}

/// Condition for `c.id`: the CVE has a chip of this source (in one of the user's releases, unless `all_releases`) that is
/// `open`, `fixed` or, without a state, any. It runs over the whole table, so it reads only what decides that; building
/// the chips as they are shown took ten times as long.
fn chip_filter(source: &str, state: Option<&str>, all_releases: bool) -> String {
    let rows = chip_rows(&format!("s.source = '{source}'"), "");
    let scope = if all_releases {
        String::new()
    } else {
        format!(" AND {MINE_SQL}")
    };
    let state = match state {
        None => String::new(),
        // The two worst ranks: a single such package makes the chip open.
        Some("open") => format!(" AND ({EFFECTIVE_STATUS_SQL}) IN ('vulnerable','fix_pending')"),
        // Fixed only if no package of the release is worse.
        Some(_) => format!(
            " GROUP BY s.cve_id, s.release HAVING min({}) = 3",
            severity_sql()
        ),
    };
    format!("c.id IN (SELECT s.cve_id {rows}{scope}{state})")
}

/// Chips der angegebenen CVEs (siehe `chip_rows`), je CVE nach Quelle und Release sortiert.
async fn chips_for(st: &AppState, ids: &[String]) -> ApiResult<HashMap<String, Vec<Distro>>> {
    let sql = format!(
        "SELECT DISTINCT ON (s.cve_id, s.source, s.release) s.cve_id, s.source, s.release, s.package, {EFFECTIVE_STATUS_SQL} AS status, \
         s.fix_version, s.suites, max(s.updated_at) OVER w AS updated_at, ({MINE_SQL}) AS mine, (count(*) OVER w)::int8 AS packages \
         {} \
         WINDOW w AS (PARTITION BY s.cve_id, s.source, s.release) \
         ORDER BY s.cve_id, s.source, s.release, {}, s.package",
        chip_rows("s.cve_id = ANY($1)", "WHERE hs.cve_id = ANY($1)"),
        severity_sql()
    );
    let rows: Vec<Distro> = sqlx::query_as(&sql).bind(ids).fetch_all(&st.pool).await?;
    let mut out: HashMap<String, Vec<Distro>> = HashMap::new();
    for d in rows {
        out.entry(d.cve_id.clone()).or_default().push(d);
    }
    Ok(out)
}

/// Quellen-Links je Quelle (feste Vorlagen; die CVE-ID ist vorher validiert).
fn source_link(source: &str, id: &str) -> Option<String> {
    match source {
        "ubuntu" => Some(format!("https://ubuntu.com/security/{id}")),
        "debian" => Some(format!("https://security-tracker.debian.org/tracker/{id}")),
        "osv" => Some(format!("https://osv.dev/vulnerability/{id}")),
        _ => None,
    }
}

/// SQL-Gegenstück zu `priority_level` (für die Sortierung); `c` ist die Tabelle `cves`.
const LEVEL_SQL: &str =
    "CASE c.priority WHEN 'critical' THEN 10 WHEN 'high' THEN 8 WHEN 'medium' THEN 5 \
    WHEN 'low' THEN 3 WHEN 'negligible' THEN 1 WHEN 'unimportant' THEN 1 ELSE 0 END";

/// Prioritätstext der Feeds (NVD, Debian, Ubuntu) als Stufe 0–10.
pub fn priority_level(p: Option<&str>) -> u8 {
    match p {
        Some("critical") => 10,
        Some("high") => 8,
        Some("medium") => 5,
        Some("low") => 3,
        Some("negligible" | "unimportant") => 1,
        _ => 0,
    }
}

/// Länge der Beschreibung in der Liste (Zeichen); die volle Beschreibung liefert `GET /cves/{id}`.
const LIST_DESCRIPTION_CHARS: usize = 300;

const CVE_SELECT: &str = "SELECT c.id, c.description, c.priority, c.published_at, c.source_updated_at AS updated_at, c.last_synced_at, \
    (w.cve_id IS NOT NULL) AS watched, w.note, \
    EXISTS (SELECT 1 FROM cve_source_status k WHERE k.cve_id = c.id AND k.source = 'cisa_kev') AS exploited, \
    count(h.*) FILTER (WHERE h.status = 'vulnerable') AS hosts_vulnerable, \
    count(h.*) FILTER (WHERE h.status = 'fix_pending') AS hosts_fix_pending, \
    count(h.*) FILTER (WHERE h.status = 'fixed_installed_reboot_required') AS hosts_reboot, \
    count(h.*) FILTER (WHERE h.status = 'unknown') AS hosts_unknown \
    FROM cves c LEFT JOIN cve_watchlist w ON w.cve_id = c.id LEFT JOIN host_cve_status h ON h.cve_id = c.id";

/// Ergebnis der Filterprüfung: gültige Parameter und die WHERE-Klausel (mit festen, geprüften Texten).
struct Built<'a> {
    distro: Option<&'a str>,
    pattern: Option<String>,
    filter: String,
}

/// Prüft die Filterparameter und baut die WHERE-Klausel der Liste. Die Liste und die Zählung "wie viele passen bei
/// Umfang alle" benutzen genau diese Funktion; nur `all_releases` unterscheidet sich.
fn build_filter(q: &ListQuery, all_releases: bool, affecting_only: bool) -> ApiResult<Built<'_>> {
    let distro = match q.distro.as_deref() {
        None | Some("") => None,
        Some(d @ ("debian" | "ubuntu" | "osv")) => Some(d),
        Some(_) => {
            return Err(ApiError::BadRequest(
                "distro: debian, ubuntu oder osv".into(),
            ))
        }
    };
    // Alt-URL `split` ist ein Alias für zwei Fix-Filter; explizite Parameter haben Vorrang.
    let (split_debian, split_ubuntu) = match q.split.as_deref() {
        None | Some("") => (None, None),
        Some("debian_fixed_ubuntu_open") => (Some("fixed"), Some("open")),
        Some("ubuntu_fixed_debian_open") => (Some("open"), Some("fixed")),
        Some(_) => return Err(ApiError::BadRequest("split: ungültiger Wert".into())),
    };
    let fix_state = |v: &Option<String>, alias: Option<&'static str>, name: &str| match v.as_deref()
    {
        None | Some("") => Ok(alias),
        Some("fixed") => Ok(Some("fixed")),
        Some("open") => Ok(Some("open")),
        Some(_) => Err(ApiError::BadRequest(format!("{name}: fixed oder open"))),
    };
    let debian_fix = fix_state(&q.debian, split_debian, "debian")?;
    let ubuntu_fix = fix_state(&q.ubuntu, split_ubuntu, "ubuntu")?;
    // Postgres kann kein NUL in Text speichern oder vergleichen (sonst 500); Steuerzeichen sind in einer Suche sinnlos.
    if q.q
        .as_deref()
        .is_some_and(|s| s.chars().any(char::is_control))
    {
        return Err(ApiError::BadRequest("q: ungültige Zeichen".into()));
    }
    // LIKE-Metazeichen im Suchtext entschärfen.
    let pattern = q.q.as_deref().map(|s| {
        format!(
            "%{}%",
            s.replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        )
    });
    // Die Filter werden als Konstanten in die Abfrage geschrieben (nur geprüfte Werte aus den festen Listen oben, nie
    // Nutzertext): Mit Parametern wählt der Planer einen generischen Plan und braucht für "Debian offen" ~0,5 s statt ~0,1 s.
    // Nutzertext (Suche) bleibt ein gebundener Parameter.
    let mut conds: Vec<String> = Vec::new();
    if q.watchlist == Some(true) {
        conds.push("w.cve_id IS NOT NULL".into());
    }
    if pattern.is_some() {
        // Sieht die Eingabe wie (der Anfang) einer CVE-ID aus, genügt die ID; die Volltextsuche in den Beschreibungen
        // liest alle Texte (~0,4 s bei 20 000 CVEs).
        let id_like = q.q.as_deref().is_some_and(|t| {
            // Bytes statt `t[..4]`: ein Zeichen (z. B. "é") über der Byte-Grenze 4 ließ den String-Slice paniken.
            t.as_bytes()
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"cve-"))
                && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
        conds.push(if id_like {
            "c.id ILIKE $1".into()
        } else {
            "(c.id ILIKE $1 OR c.description ILIKE $1)".into()
        });
    }
    // Wer gezielt sucht, findet jede CVE; die Einschränkung gilt nur für die ungefilterte Liste.
    if !all_releases && pattern.is_none() {
        // Standardansicht: nur CVEs, die zu deinen Hosts gehören (Eintrag für ein laufendes Release, das nicht
        // „nicht betroffen“ ist, oder eine Bewertung eines Hosts) sowie beobachtete CVEs.
        conds.push(format!(
            "(w.cve_id IS NOT NULL OR EXISTS (SELECT 1 FROM host_cve_status x WHERE x.cve_id = c.id AND x.status <> 'not_affected') \
             OR EXISTS (SELECT 1 FROM cve_source_status s WHERE s.cve_id = c.id AND s.status <> 'not_affected' AND {MINE_SQL}))"
        ));
    }
    // „Betrifft meine Hosts“: wie beim Umfang gilt die Einschränkung nicht für die gezielte Suche und nicht für
    // beobachtete CVEs (die du selbst angeheftet hast).
    if affecting_only && pattern.is_none() {
        conds.push(format!(
            "(w.cve_id IS NOT NULL OR EXISTS (SELECT 1 FROM host_cve_status y WHERE y.cve_id = c.id AND y.status IN ({AFFECTING_STATUSES})))"
        ));
    }
    // Filter und Anzeige benutzen dieselben Chips (`chip_rows`) und denselben Umfang: „meine Releases“ (Standard)
    // oder „alle“. Quelle und Zustand sind feste Texte, nie Nutzereingabe.
    if let Some(d) = distro {
        conds.push(chip_filter(d, None, all_releases));
    }
    for (source, state) in [("debian", debian_fix), ("ubuntu", ubuntu_fix)] {
        if state.is_some() {
            conds.push(chip_filter(source, state, all_releases));
        }
    }
    let filter = if conds.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", conds.join(" AND "))
    };
    Ok(Built {
        distro,
        pattern,
        filter,
    })
}

/// How many CVEs match the current filters, by the same rules as the list: `mine` is the length of the list,
/// `affecting` counts those that affect a host, and `all` leaves out both limits to the user's own hosts, so it stays
/// the total even while the list shows only what affects them.
pub async fn scope_count(
    _: Authed<authz::p::CvesRead>,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    let mut out = serde_json::Map::new();
    let affecting_only = parse_affects(&q)?;
    // „affecting“: Treffer mit „Betrifft meine Hosts“ bei dem in der Anfrage gewählten Umfang (für die Zeile über der Liste).
    let releases_all = matches!(q.releases.as_deref(), Some("all"));
    let variants = [
        ("mine", false, affecting_only),
        ("all", true, false),
        ("affecting", releases_all, true),
    ];
    // With the default filters or a search two or all of them are the same query, which then runs once.
    let mut counted: Vec<(String, i64)> = Vec::new();
    for (name, all, aff) in variants {
        let b = build_filter(&q, all, aff)?;
        let known = counted.iter().find(|(filter, _)| *filter == b.filter);
        let n = if let Some((_, n)) = known {
            *n
        } else {
            let sql = format!(
                "SELECT count(*) FROM cves c LEFT JOIN cve_watchlist w ON w.cve_id = c.id {}",
                b.filter
            );
            let mut query = sqlx::query_scalar::<_, i64>(&sql);
            if let Some(p) = &b.pattern {
                query = query.bind(p);
            }
            let n = query.fetch_one(&st.pool).await?;
            counted.push((b.filter, n));
            n
        };
        out.insert(name.into(), n.into());
    }
    Ok(Json(Value::Object(out)))
}

/// `affects`: `mine` (Standard) oder `all`; liefert, ob nur betroffene CVEs gezeigt werden.
fn parse_affects(q: &ListQuery) -> ApiResult<bool> {
    match q.affects.as_deref() {
        None | Some("") | Some("mine") => Ok(true),
        Some("all") => Ok(false),
        Some(_) => Err(ApiError::BadRequest("affects: mine oder all".into())),
    }
}

pub async fn list(
    _: Authed<authz::p::CvesRead>,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Vec<CveOut>>> {
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).max(0);
    // Die Oberfläche kennt keinen Umfang mehr (fest: Releases deiner Hosts); `releases=all` bleibt für andere Clients,
    // jeder andere Wert gilt als `mine` (unbekannte Werte werden ignoriert, kein Fehler).
    let all_releases = matches!(q.releases.as_deref(), Some("all"));
    // Beobachtete CVEs stehen immer oben; danach gilt die gewählte Sortierung (feste Texte, nie Nutzereingabe).
    let dir = match q.dir.as_deref() {
        None | Some("") | Some("desc") => "DESC",
        Some("asc") => "ASC",
        Some(_) => return Err(ApiError::BadRequest("dir: asc oder desc".into())),
    };
    let nulls = if dir == "DESC" {
        "NULLS LAST"
    } else {
        "NULLS FIRST"
    };
    let order = match q.sort.as_deref() {
        // Standard: zuerst CVEs, die mehr deiner Hosts betreffen, dann höheres Level, dann die neuere Veröffentlichung.
        None | Some("") | Some("hosts") => {
            format!("aff {dir}, {LEVEL_SQL} DESC, c.published_at DESC NULLS LAST, c.id DESC")
        }
        Some("latest") => format!("c.published_at {dir} {nulls}, c.id {dir}"),
        Some("level") => format!("{LEVEL_SQL} {dir}, c.published_at DESC NULLS LAST, c.id DESC"),
        // Quelldatum; CVEs ohne Datum stehen in beiden Richtungen am Ende.
        Some("updated") => format!("c.source_updated_at {dir} NULLS LAST, c.id {dir}"),
        Some(_) => {
            return Err(ApiError::BadRequest(
                "sort: hosts, latest, level oder updated".into(),
            ))
        }
    };
    let outer_order = order.replace("c.", "p.");
    let Built {
        distro,
        pattern,
        filter,
    } = build_filter(&q, all_releases, parse_affects(&q)?)?;
    // Erst die Seite (Filter, Sortierung, LIMIT) bestimmen, danach nur für diese Zeilen Zähler und KEV-Flag bilden.
    // Eine Aggregation über alle CVEs vor dem LIMIT kostete ~190 ms bei 20 000 CVEs (siehe docs/perf.md).
    // Die Beschreibung wird für die Liste gekürzt (erst für die Zeilen der Seite, sonst wird sie für alle CVEs entpackt);
    // die volle steht im Detail.
    // limit und offset sind geklemmte Zahlen (keine Nutzerstrings) und stehen deshalb direkt in der Abfrage.
    let query = format!(
        "SELECT p.id, left(d.description, {LIST_DESCRIPTION_CHARS}) AS description, p.priority, p.published_at, p.source_updated_at AS updated_at, p.last_synced_at, p.watched, p.note, \
         EXISTS (SELECT 1 FROM cve_source_status k WHERE k.cve_id = p.id AND k.source = 'cisa_kev') AS exploited, \
         hc.hosts_vulnerable, hc.hosts_fix_pending, hc.hosts_reboot, hc.hosts_unknown, hc.affected_hosts \
         FROM (SELECT c.id, c.priority, c.published_at, c.source_updated_at, c.last_synced_at, (w.cve_id IS NOT NULL) AS watched, w.note, COALESCE(a.aff, 0) AS aff \
               FROM cves c LEFT JOIN cve_watchlist w ON w.cve_id = c.id \
               LEFT JOIN (SELECT cve_id, count(*) AS aff FROM host_cve_status WHERE status IN ({AFFECTING_STATUSES}) GROUP BY cve_id) a ON a.cve_id = c.id {filter} \
               ORDER BY (w.cve_id IS NOT NULL) DESC, {order} LIMIT {limit} OFFSET {offset}) p \
         JOIN cves d ON d.id = p.id \
         CROSS JOIN LATERAL (SELECT count(*) FILTER (WHERE h.status = 'vulnerable') AS hosts_vulnerable, \
                                    count(*) FILTER (WHERE h.status = 'fix_pending') AS hosts_fix_pending, \
                                    count(*) FILTER (WHERE h.status = 'fixed_installed_reboot_required') AS hosts_reboot, \
                                    count(*) FILTER (WHERE h.status = 'unknown') AS hosts_unknown, \
                                    COALESCE((SELECT array_agg(n.name ORDER BY n.name) FROM \
                                              (SELECT hh.name FROM host_cve_status x JOIN hosts hh ON hh.id = x.host_id \
                                               WHERE x.cve_id = p.id AND x.status IN ({AFFECTING_STATUSES}) \
                                               ORDER BY hh.name LIMIT {AFFECTED_NAMES}) n), '{{}}') AS affected_hosts \
                             FROM host_cve_status h WHERE h.cve_id = p.id) hc \
         ORDER BY p.watched DESC, {outer_order}"
    );
    let mut rows_query = sqlx::query_as::<_, CveRow>(&query);
    if let Some(p) = &pattern {
        rows_query = rows_query.bind(p);
    }
    let mut rows = rows_query.fetch_all(&st.pool).await?;
    for r in &mut rows {
        r.level = priority_level(r.priority.as_deref());
    }

    let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    let mut per_cve = chips_for(&st, &ids).await?;
    let out = rows
        .into_iter()
        .map(|cve| {
            let all = per_cve.remove(&cve.id).unwrap_or_default();
            let total = all.len();
            let distros: Vec<Distro> = all
                .into_iter()
                .filter(|d| all_releases || d.mine)
                .filter(|d| distro.is_none_or(|x| d.source == x))
                .collect();
            let hidden_releases = if all_releases {
                0
            } else {
                total - distros.len()
            };
            CveOut {
                cve,
                distros,
                hidden_releases,
            }
        })
        .collect();
    Ok(Json(out))
}

#[derive(Serialize, sqlx::FromRow)]
struct AffectedHost {
    id: i64,
    name: String,
    os_codename: Option<String>,
    status: String,
    reason: String,
}

pub async fn detail(
    _: Authed<authz::p::CvesRead>,
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    if !valid_cve_id(&id) {
        return Err(ApiError::BadRequest("ungültige CVE-ID".into()));
    }
    let cve = sqlx::query_as::<_, CveRow>(&format!(
        "{CVE_SELECT} WHERE c.id = $1 GROUP BY c.id, w.cve_id, w.note"
    ))
    .bind(&id)
    .fetch_optional(&st.pool)
    .await?
    .ok_or(ApiError::NotFound)?;
    let mut cve = cve;
    cve.level = priority_level(cve.priority.as_deref());
    let sources = sqlx::query_as::<_, SourceRow>(
        "SELECT source, release, package, status, fix_version, updated_at FROM cve_source_status \
         WHERE cve_id = $1 ORDER BY source, release, package",
    )
    .bind(&id)
    .fetch_all(&st.pool)
    .await?;
    let hosts = sqlx::query_as::<_, AffectedHost>(
        "SELECT h.id, h.name, h.os_codename, s.status, s.reason FROM host_cve_status s \
         JOIN hosts h ON h.id = s.host_id WHERE s.cve_id = $1 ORDER BY h.name",
    )
    .bind(&id)
    .fetch_all(&st.pool)
    .await?;
    // Letzte Änderung laut Quelle; nie aus Importzeitpunkten (`cve_source_status.updated_at`) abgeleitet.
    let last_change = cve.updated_at;
    let last_synced = cve.last_synced_at;
    let seen: BTreeSet<&str> = sources.iter().map(|s| s.source.as_str()).collect();
    let links: Vec<Value> = seen
        .into_iter()
        .filter_map(|s| source_link(s, &id).map(|u| serde_json::json!({ "source": s, "url": u })))
        .collect();
    let distros = chips_for(&st, std::slice::from_ref(&id))
        .await?
        .remove(&id)
        .unwrap_or_default();
    Ok(Json(serde_json::json!({
        "cve": cve, "sources": sources, "distros": distros, "links": links,
        "last_change_at": last_change, "last_synced_at": last_synced, "hosts": hosts,
    })))
}

pub async fn watchlist(
    admin: Authed<authz::p::CvesRead>,
    State(st): State<AppState>,
) -> ApiResult<Json<Vec<CveOut>>> {
    list(
        admin,
        State(st),
        Query(ListQuery {
            watchlist: Some(true),
            q: None,
            releases: None,
            distro: None,
            split: None,
            debian: None,
            affects: Some("all".into()),
            sort: None,
            dir: None,
            ubuntu: None,
            limit: Some(500),
            offset: None,
        }),
    )
    .await
}

#[derive(Deserialize, Default)]
pub struct WatchBody {
    note: Option<String>,
}

/// Fügt eine CVE zur Watchlist hinzu (auch, wenn die Feeds sie noch nicht kennen).
pub async fn watch(
    CsrfAuthed(_, _): CsrfAuthed<authz::p::CvesWatch>,
    State(st): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<WatchBody>>,
) -> ApiResult<StatusCode> {
    if !valid_cve_id(&id) {
        return Err(ApiError::BadRequest("ungültige CVE-ID".into()));
    }
    let note = body.and_then(|b| b.0.note).filter(|n| !n.is_empty());
    if note.as_ref().is_some_and(|n| n.len() > 500) {
        return Err(ApiError::BadRequest(
            "Notiz zu lang (max. 500 Zeichen)".into(),
        ));
    }
    if note.as_deref().is_some_and(super::has_nul) {
        return Err(ApiError::BadRequest("Notiz: ungültige Zeichen".into()));
    }
    let mut tx = st.pool.begin().await?;
    sqlx::query("INSERT INTO cves (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO cve_watchlist (cve_id, note) VALUES ($1, $2) ON CONFLICT (cve_id) DO UPDATE SET note = EXCLUDED.note")
        .bind(&id)
        .bind(note)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    // Die Neubewertung aller Hosts dauert Sekunden; die Antwort wartet nicht darauf.
    // Ergebnisse kommen wie sonst über host_cve_status-Events live in die Oberfläche.
    tokio::spawn(async move {
        if let Err(e) = crate::cve::reeval::reevaluate_all(&st).await {
            tracing::error!(error = %e, "Neubewertung nach Watchlist-Änderung fehlgeschlagen");
        }
    });
    Ok(StatusCode::NO_CONTENT)
}

pub async fn unwatch(
    CsrfAuthed(_, _): CsrfAuthed<authz::p::CvesWatch>,
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    sqlx::query("DELETE FROM cve_watchlist WHERE cve_id = $1")
        .bind(&id)
        .execute(&st.pool)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cve_id_validation() {
        assert!(valid_cve_id("CVE-2024-1086"));
        assert!(valid_cve_id("CVE-2021-44228"));
        assert!(!valid_cve_id("cve-2024-1086"));
        assert!(!valid_cve_id("CVE-24-1086"));
        assert!(!valid_cve_id("CVE-2024-12"));
        assert!(!valid_cve_id("CVE-2024-1086; DROP"));
    }
}
