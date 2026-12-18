//! Container der Hosts zusammen mit der Bewertung (für die Routen und die Benachrichtigung). Eine Abfrage für die
//! Container und eine für alle gespeicherten Registry-Tatsachen; bewertet wird in `eval`.
use super::eval::{compose_command, evaluate, Local, Verdict};
use super::reference;
use super::sbom_jobs::{latest_jobs, target_for, JobView};
use super::worker::{Facts, Key, VISIBLE_DAYS};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::PgPool;
use std::collections::HashMap;

#[derive(sqlx::FromRow)]
struct Row {
    host_id: i64,
    host_name: String,
    name: String,
    state: String,
    status_text: String,
    created_at: Option<DateTime<Utc>>,
    image_ref: String,
    image_id: String,
    repo_digests: Vec<String>,
    os: Option<String>,
    arch: Option<String>,
    variant: Option<String>,
    compose_project: Option<String>,
    compose_service: Option<String>,
    last_seen: DateTime<Utc>,
}

/// Ein Fund aus dem zugeordneten SBOM (nur das, was die Liste zeigt).
#[derive(Serialize, Clone)]
pub struct SbomFinding {
    pub id: String,
    pub package: String,
    pub version: Option<String>,
    pub url: Option<String>,
}

/// Sicherheitslage eines Containers aus einem importierten SBOM (Inventar der Art „container“ mit passender Image-
/// Angabe). Ohne SBOM gibt es keine Aussage: patchwatch liest keine Pakete aus Images und zieht keine Images.
#[derive(Serialize, Clone)]
pub struct SbomView {
    /// Schlüssel des Inventars (für Bearbeiten und Entfernen über `/hosts/{id}/inventories/{key}`).
    pub key: String,
    pub label: String,
    /// Die Zuordnung (Image-Angabe), unter der das SBOM zum Container gehört.
    pub identity: String,
    pub components: i64,
    /// Komponenten, für die die OSV-Prüfung eine Aussage hat (Fund oder „keine bekannten Meldungen“). Der Rest, etwa
    /// Betriebssystempakete, wurde nicht bewertet; das ist kein „sauber“.
    pub assessed: i64,
    pub vulnerable: i64,
    pub scanned_at: Option<DateTime<Utc>>,
    pub scan_error: Option<String>,
    pub findings: Vec<SbomFinding>,
}

#[derive(sqlx::FromRow)]
struct SbomRow {
    id: i64,
    host_id: i64,
    inventory_key: String,
    identity: String,
    label: String,
    scanned_at: Option<DateTime<Utc>>,
    scan_error: Option<String>,
    components: i64,
    assessed: i64,
    vulnerable: i64,
}

/// Schlüssel zum Zuordnen: Registry/Repository:Tag nach den Docker-Regeln (`nginx` = `docker.io/library/nginx:latest`).
fn match_key(image: &str) -> String {
    // Mit Digest angegeben (`repo@sha256:…`): der Digest allein ist die Identität (er legt den Inhalt fest).
    if let Some((_, d)) = image.trim().rsplit_once('@') {
        return format!("digest:{}", d.to_lowercase());
    }
    match reference::parse(image) {
        Some(p) if p.digest.is_none() => format!(
            "{}/{}:{}",
            p.registry,
            p.repository,
            p.tag.as_deref().unwrap_or("latest")
        ),
        _ => image.trim().to_lowercase(),
    }
}

/// Importierte Container-SBOMs je Host, nach Image-Schlüssel (ein Bündel Abfragen für alle Container).
async fn sboms(pool: &PgPool, host: Option<i64>) -> sqlx::Result<HashMap<(i64, String), SbomView>> {
    let rows: Vec<SbomRow> = sqlx::query_as(
        "SELECT i.id, i.host_id, i.inventory_key, i.identity, i.label, i.scanned_at, i.scan_error, \
                count(c.id) AS components, \
                count(c.id) FILTER (WHERE c.assessment IN ('vulnerable', 'no_known_findings')) AS assessed, \
                count(c.id) FILTER (WHERE c.assessment = 'vulnerable') AS vulnerable \
         FROM software_inventories i LEFT JOIN software_components c ON c.inventory_id = i.id \
         WHERE i.kind = 'container' AND i.identity IS NOT NULL AND ($1::bigint IS NULL OR i.host_id = $1) \
         GROUP BY i.id",
    )
    .bind(host)
    .fetch_all(pool)
    .await?;
    if rows.is_empty() {
        return Ok(HashMap::new());
    }
    let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
    // Funde aller betroffenen Komponenten; je Inventar höchstens 200, die Zahl (`vulnerable`) bleibt die wahre.
    let found: Vec<(i64, String, Option<String>, Value)> = sqlx::query_as(
        "SELECT c.inventory_id, c.name, c.version, c.findings FROM software_components c \
         WHERE c.inventory_id = ANY($1) AND c.assessment = 'vulnerable' ORDER BY c.inventory_id, c.name",
    )
    .bind(&ids)
    .fetch_all(pool)
    .await?;
    let mut per: HashMap<i64, Vec<SbomFinding>> = HashMap::new();
    for (inv, package, version, findings) in found {
        let list = per.entry(inv).or_default();
        for f in findings.as_array().into_iter().flatten() {
            let Some(id) = f.get("id").and_then(Value::as_str) else {
                continue;
            };
            if list.len() < 200 {
                list.push(SbomFinding {
                    id: id.to_owned(),
                    package: package.clone(),
                    version: version.clone(),
                    url: f.get("url").and_then(Value::as_str).map(str::to_owned),
                });
            }
        }
    }
    Ok(rows
        .into_iter()
        .map(|r| {
            let view = SbomView {
                key: r.inventory_key,
                identity: r.identity.clone(),
                label: r.label,
                components: r.components,
                assessed: r.assessed,
                vulnerable: r.vulnerable,
                scanned_at: r.scanned_at,
                scan_error: r.scan_error,
                findings: per.remove(&r.id).unwrap_or_default(),
            };
            ((r.host_id, match_key(&r.identity)), view)
        })
        .collect())
}

#[derive(Serialize)]
pub struct ContainerView {
    pub host_id: i64,
    pub host_name: String,
    pub name: String,
    pub state: String,
    pub status_text: String,
    pub created_at: Option<DateTime<Utc>>,
    pub image: String,
    pub compose_project: Option<String>,
    pub compose_service: Option<String>,
    pub last_seen: DateTime<Utc>,
    pub verdict: Verdict,
    /// Wann die Registry zuletzt gefragt wurde (leer, solange noch nie).
    pub checked_at: Option<DateTime<Utc>>,
    /// Nur zum Kopieren; wird nie ausgeführt.
    pub command: Option<String>,
    /// Sicherheitslage aus einem importierten SBOM; leer, wenn keines zum Image passt.
    pub sbom: Option<SbomView>,
    /// Jüngster Auftrag zur SBOM-Erzeugung (läuft, fertig oder fehlgeschlagen).
    pub sbom_job: Option<JobView>,
    /// Warum sich für diesen Container kein SBOM erzeugen lässt (Klartext); leer, wenn es geht.
    pub sbom_blocked: Option<&'static str>,
    /// Ausgangspunkt für Gruppierung und Benachrichtigung; nicht Teil der Antwort.
    #[serde(skip)]
    pub key: Option<Key>,
}

/// Sichtbare Container, optional nur eines Hosts, mit Bewertung: nur die aus dem jüngsten Docker-Bericht des Hosts (ein
/// neu erstellter Container gleichen Namens ersetzt den alten, statt doppelt zu erscheinen) und höchstens 7 Tage alt.
pub async fn load(
    pool: &PgPool,
    host: Option<i64>,
    now: DateTime<Utc>,
) -> sqlx::Result<Vec<ContainerView>> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT c.host_id, h.name AS host_name, c.name, c.state, c.status_text, c.created_at, c.image_ref, c.image_id, \
         c.repo_digests, c.os, c.arch, c.variant, c.compose_project, c.compose_service, c.last_seen \
         FROM host_containers c JOIN hosts h ON h.id = c.host_id \
         WHERE c.last_seen > $1 AND h.docker_state = 'ok' AND c.last_seen >= h.docker_checked_at \
         AND ($2::bigint IS NULL OR c.host_id = $2) ORDER BY h.name, c.name",
    )
    .bind(now - Duration::days(VISIBLE_DAYS))
    .bind(host)
    .fetch_all(pool)
    .await?;
    let facts = Facts::load(pool).await?;
    let sboms = sboms(pool, host).await?;
    let jobs = latest_jobs(pool, host).await?;
    let private_hosts = crate::routes::registries::hosts(pool).await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let parsed = reference::parse(&r.image_ref);
            let key = parsed
                .as_ref()
                .filter(|p| p.digest.is_none())
                .and_then(|p| Some((p.registry.clone(), p.repository.clone(), p.tag.clone()?)));
            let platform =
                reference::platform(r.os.as_deref(), r.arch.as_deref(), r.variant.as_deref());
            let base = key.as_ref().and_then(|k| facts.base(k));
            let plat = key
                .as_ref()
                .zip(platform.as_deref())
                .and_then(|(k, p)| facts.platform(k, p));
            let verdict = evaluate(
                &Local {
                    image_ref: &r.image_ref,
                    image_id: &r.image_id,
                    repo_digests: &r.repo_digests,
                },
                base.map(|b| b.0),
                plat,
            );
            let command = verdict
                .is_update()
                .then(|| compose_command(r.compose_service.as_deref()))
                .flatten();
            // Zuerst über Image:Tag, dann über einen der lokalen Digests des Images.
            let sbom = sboms
                .get(&(r.host_id, match_key(&r.image_ref)))
                .or_else(|| {
                    r.repo_digests
                        .iter()
                        .find_map(|d| sboms.get(&(r.host_id, match_key(d))))
                })
                .cloned();
            let sbom_blocked = target_for(
                &r.image_ref,
                &r.repo_digests,
                r.os.as_deref(),
                r.arch.as_deref(),
                r.variant.as_deref(),
                &private_hosts,
            )
            .err();
            let sbom_job = jobs.get(&(r.host_id, r.name.clone())).cloned();
            ContainerView {
                host_id: r.host_id,
                host_name: r.host_name,
                name: r.name,
                state: r.state,
                status_text: r.status_text,
                created_at: r.created_at,
                image: r.image_ref,
                compose_project: r.compose_project,
                compose_service: r.compose_service,
                last_seen: r.last_seen,
                verdict,
                checked_at: base.map(|b| b.1),
                command,
                sbom,
                sbom_job,
                sbom_blocked,
                key,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::match_key;

    #[test]
    fn images_match_by_docker_rules_or_by_digest() {
        assert_eq!(
            match_key("nginx"),
            match_key("docker.io/library/nginx:latest")
        );
        assert_eq!(match_key("nginx:1.27"), match_key("library/nginx:1.27"));
        assert_ne!(match_key("nginx:1.27"), match_key("nginx:1.26"));
        let d = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(
            match_key(&format!("nginx@{d}")),
            match_key(&format!("registry.example/other@{d}"))
        );
    }
}
