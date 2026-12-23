//! SBOM-Erzeugung für Docker-Images. Der Server nimmt nur Aufträge an und importiert das Ergebnis; erzeugt wird es von
//! einem getrennten SBOM-Worker (`patchwatch-server sbom-worker`, eigener Container ohne Datenbankzugang), der das Image
//! bei der Registry liest und mit syft auswertet. Nichts wird ausgeführt: syft liest nur Dateien aus den Schichten.
use super::reference;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sqlx::PgPool;

/// Nach so langer Stille gilt der Worker als nicht erreichbar.
pub const WORKER_ONLINE_SECS: i64 = 60;
/// Ein laufender Auftrag, der so lange keinen Abschluss meldet, gilt als gescheitert (Worker abgestürzt).
pub const RUNNING_TIMEOUT: Duration = Duration::minutes(20);
/// Höchstens so viele Aufträge je Stunde (Schutz des Docker-Hub-Abruflimits und der Platte).
pub const MAX_JOBS_PER_HOUR: i64 = 30;
pub const MAX_QUEUED: i64 = 20;

/// Was erzeugt werden soll: genau der laufende Stand (Digest), nicht das bewegliche Tag.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Target {
    /// `registry/repository@sha256:…`
    pub target: String,
    /// `os/arch[/variant]`
    pub platform: String,
}

/// Was der Worker über einen Auftrag meldet. Das SBOM bleibt der Text, den syft geschrieben hat.
#[derive(Serialize, Deserialize)]
pub struct JobResult {
    pub ok: bool,
    /// Kurzer Klartext bei Misserfolg.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sbom: Option<Box<RawValue>>,
}

fn valid_digest(d: &str) -> bool {
    d.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    })
}

/// Ziel eines Containers oder der Grund, warum es kein SBOM gibt (Klartext für die Oberfläche). Es geht nur bei
/// unterstützten Registries (anonym) und mit lokalem Registry-Digest; lokal Gebautes und Privates scheitert hier früh.
pub fn target_for(
    image_ref: &str,
    repo_digests: &[String],
    os: Option<&str>,
    arch: Option<&str>,
    variant: Option<&str>,
    private_hosts: &[String],
) -> Result<Target, &'static str> {
    // Docker names an image by its bare ID once a newer one has taken its tag. Nobody can say where that one came from.
    if image_ref.starts_with("sha256:") {
        return Err("Das Image hat auf dem Host keinen Namen mehr, weil ein neueres ihn übernommen hat. Erstelle den Container neu, zum Beispiel mit „docker compose up -d --force-recreate“, dann geht es.");
    }
    let r = reference::parse(image_ref).ok_or("Die Image-Angabe ist nicht lesbar.")?;
    if !r.supported() && !private_hosts.contains(&r.registry) {
        return Err("Nur Images von Docker Hub, ghcr.io, quay.io und eingetragenen privaten Registries sind möglich.");
    }
    let digest = repo_digests
        .iter()
        .filter_map(|d| d.rsplit_once('@').map(|(_, h)| h))
        .find(|h| valid_digest(h))
        .or(r.digest.as_deref().filter(|d| valid_digest(d)))
        .ok_or("Lokal ist kein Registry-Digest bekannt (selbst gebaut oder nie gezogen).")?;
    let platform = reference::platform(os, arch, variant)
        .filter(|p| p.starts_with("linux/"))
        .ok_or("Die Plattform des Containers ist nicht bekannt oder kein Linux.")?;
    Ok(Target {
        target: format!("{}/{}@{}", r.registry, r.repository, digest),
        platform,
    })
}

/// Eingabe des Workers noch einmal prüfen (er vertraut dem Server nicht blind): strenge Form und nur erlaubte Registries.
/// `private_host` ist der Host, für den der Server in diesem Auftrag Zugangsdaten mitgeschickt hat; nur er ist zusätzlich erlaubt.
pub fn target_is_safe(target: &str, platform: &str, private_host: Option<&str>) -> bool {
    let Some((name, digest)) = target.rsplit_once('@') else {
        return false;
    };
    let Some(r) = reference::parse(name) else {
        return false;
    };
    let plat_ok = platform.len() <= 32
        && platform.starts_with("linux/")
        && platform.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '/' | '-' | '_' | '.')
        });
    (r.supported() || private_host == Some(r.registry.as_str()))
        && format!("{}/{}", r.registry, r.repository) == name
        && valid_digest(digest)
        && plat_ok
}

/// Schlüssel des Inventars (je Host und Digest ein Inventar; ein erneuter Lauf ersetzt es).
pub fn inventory_key(target: &str) -> String {
    let digest = target.rsplit_once('@').map_or(target, |(_, d)| d);
    format!(
        "ctr-{}",
        digest
            .trim_start_matches("sha256:")
            .get(..16)
            .unwrap_or("x")
    )
}

#[derive(Serialize, sqlx::FromRow, Clone, Debug)]
pub struct JobView {
    pub id: i64,
    pub host_id: i64,
    pub container_name: String,
    pub image_ref: String,
    pub status: String,
    pub step: String,
    pub error: Option<String>,
    pub requested_by: String,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub components: Option<i32>,
    pub vulnerable: Option<i32>,
}

pub const JOB_COLUMNS: &str =
    "id, host_id, container_name, image_ref, status, step, error, requested_by, created_at, \
     started_at, finished_at, components, vulnerable";

/// Zustand des Workers: eingerichtet (Token gesetzt) und zuletzt gesehen.
#[derive(Serialize, Clone, Copy)]
pub struct WorkerState {
    pub configured: bool,
    pub online: bool,
}

pub async fn worker_state(pool: &PgPool, configured: bool) -> sqlx::Result<WorkerState> {
    let online = if configured {
        sqlx::query_scalar::<_, bool>(
            "SELECT COALESCE((SELECT seen_at > now() - make_interval(secs => $1) FROM sbom_worker_seen), false)",
        )
        .bind(WORKER_ONLINE_SECS as f64)
        .fetch_one(pool)
        .await?
    } else {
        false
    };
    Ok(WorkerState { configured, online })
}

/// How many jobs are waiting or running, over all containers.
pub async fn active(pool: &PgPool) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM sbom_jobs WHERE status IN ('queued', 'running')")
        .fetch_one(pool)
        .await
}

/// Der jüngste Auftrag je (Host, Container), für die Listen.
pub async fn latest_jobs(
    pool: &PgPool,
    host: Option<i64>,
) -> sqlx::Result<std::collections::HashMap<(i64, String), JobView>> {
    let rows: Vec<JobView> = sqlx::query_as(&format!(
        "SELECT DISTINCT ON (host_id, container_name) {JOB_COLUMNS} FROM sbom_jobs \
         WHERE ($1::bigint IS NULL OR host_id = $1) ORDER BY host_id, container_name, id DESC"
    ))
    .bind(host)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|j| ((j.host_id, j.container_name.clone()), j))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_image_without_a_name_says_how_to_get_one() {
        let id = format!("sha256:{}", "a".repeat(64));
        let why = target_for(&id, &[], Some("linux"), Some("amd64"), None, &[]).unwrap_err();
        assert!(why.contains("--force-recreate"), "{why}");
    }

    const D: &str = "sha256:6ab0b6e7381779332f97b8ca76193e45b0756f38d4c0dcda72dbb3c32061ab99";

    fn digests() -> Vec<String> {
        vec![format!("redis@{D}")]
    }

    #[test]
    fn target_is_the_running_digest_not_the_tag() {
        let t = target_for(
            "redis:7-alpine",
            &digests(),
            Some("linux"),
            Some("amd64"),
            None,
            &[],
        )
        .unwrap();
        assert_eq!(t.target, format!("docker.io/library/redis@{D}"));
        assert_eq!(t.platform, "linux/amd64");
    }

    #[test]
    fn local_private_and_unknown_cases_say_why() {
        let t = |img: &str, d: &[String], os, arch, extra: &[String]| {
            target_for(img, d, os, arch, None, extra)
        };
        assert!(t("app:1", &[], Some("linux"), Some("amd64"), &[]).is_err());
        assert!(t(
            "registry.example.org/x:1",
            &digests(),
            Some("linux"),
            Some("amd64"),
            &[]
        )
        .is_err());
        assert!(t("redis:7", &digests(), Some("windows"), Some("amd64"), &[]).is_err());
        assert!(t("redis:7", &digests(), None, None, &[]).is_err());
        assert!(t(
            "redis:7",
            &["redis@sha256:XYZ".into()],
            Some("linux"),
            Some("amd64"),
            &[]
        )
        .is_err());
    }

    #[test]
    fn registered_private_hosts_are_allowed_only_when_listed() {
        let d = vec![format!("registry.example.org/x@{D}")];
        let hosts = vec!["registry.example.org".to_owned()];
        let ok = target_for(
            "registry.example.org/x:1",
            &d,
            Some("linux"),
            Some("amd64"),
            None,
            &hosts,
        )
        .unwrap();
        assert_eq!(ok.target, format!("registry.example.org/x@{D}"));
        // Ein anderer Host mit eingetragener Registry wird dadurch nicht erlaubt.
        assert!(target_for(
            "other.example.org/x:1",
            &d,
            Some("linux"),
            Some("amd64"),
            None,
            &hosts
        )
        .is_err());
    }

    #[test]
    fn the_worker_accepts_only_strict_targets() {
        let ok = format!("ghcr.io/o/r@{D}");
        assert!(target_is_safe(&ok, "linux/arm64", None));
        let private = format!("registry.example.org/x@{D}");
        assert!(!target_is_safe(&private, "linux/amd64", None));
        // Erlaubt nur, wenn der Server für genau diesen Host Zugangsdaten mitgeschickt hat.
        assert!(target_is_safe(
            &private,
            "linux/amd64",
            Some("registry.example.org")
        ));
        assert!(!target_is_safe(
            &private,
            "linux/amd64",
            Some("other.example.org")
        ));
        assert!(!target_is_safe(
            &format!("ghcr.io/o/r:tag@{D}"),
            "linux/amd64",
            None
        ));
        assert!(!target_is_safe("ghcr.io/o/r", "linux/amd64", None));
        assert!(!target_is_safe(&ok, "linux/amd64; rm -rf /", None));
        assert!(!target_is_safe(
            &format!("ghcr.io/o/r@{D} --scope all-layers"),
            "linux/amd64",
            None
        ));
        assert!(!target_is_safe(&ok, "windows/amd64", None));
    }

    #[test]
    fn inventory_key_is_stable_and_valid() {
        let k = inventory_key(&format!("ghcr.io/o/r@{D}"));
        assert_eq!(k, "ctr-6ab0b6e738177933");
        assert!(k
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)));
    }
}
