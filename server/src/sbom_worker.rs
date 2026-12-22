//! SBOM-Worker (`patchwatch-server sbom-worker`): holt Aufträge beim Server, lässt syft das Image bei der Registry lesen
//! und gibt das SBOM zurück. Er hat weder Datenbank- noch Schlüsselzugang, kennt nur die Server-URL und sein Token und
//! prüft jedes Ziel selbst noch einmal (`target_is_safe`), statt dem Server zu vertrauen.
use crate::containers::sbom_jobs::{target_is_safe, JobResult};
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// Obergrenze der syft-Ausgabe (gleich der SBOM-Grenze des Servers).
const MAX_OUTPUT: usize = crate::sbom::MAX_BODY;
const IDLE_POLL: Duration = Duration::from_secs(10);

/// What a single image may use up. Anyone can publish an image that never ends.
struct Limits {
    time: Duration,
    /// Bytes on the disk. syft unpacks the whole image before it looks into it.
    disk: u64,
}

impl Limits {
    const DEFAULT: Self = Self {
        time: Duration::from_secs(600),
        disk: 10 << 30,
    };
}

/// Fehlertext für die Oberfläche: kurz, ohne Ausgaben von syft (die könnten Registry-Antworten enthalten).
fn explain(stderr: &str) -> &'static str {
    let s = stderr.to_lowercase().replace('_', " ");
    if s.contains("unauthorized") || s.contains("denied") || s.contains("authentication") {
        "Die Registry verlangt eine Anmeldung (privates Image)."
    } else if s.contains("manifest unknown")
        || s.contains("not found")
        || s.contains("name unknown")
    {
        "Die Registry kennt dieses Image nicht (mehr)."
    } else if s.contains("toomanyrequests")
        || s.contains("too many requests")
        || s.contains("rate limit")
        || s.contains("429")
    {
        "Die Registry begrenzt gerade die Abrufe. Später erneut versuchen."
    } else if s.contains("no matching platform") || s.contains("platform") {
        "Für diese Plattform gibt es kein Image."
    } else {
        "syft konnte das Image nicht auswerten."
    }
}

/// Liest höchstens `max` Bytes; mehr ist ein Fehler (kein Speicherlauf bei bösartigen Images).
async fn read_capped<R: tokio::io::AsyncRead + Unpin>(mut r: R, max: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let n = r.read(&mut chunk).await?;
        if n == 0 {
            return Ok(buf);
        }
        if buf.len() + n > max {
            bail!("zu groß");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Bytes that the files in a folder take up on the disk.
fn used(dir: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries
        .filter_map(|e| Some((e.path(), e.metadata().ok()?)))
        .map(|(path, m)| {
            if m.is_dir() {
                used(&path)
            } else {
                m.blocks() * 512
            }
        })
        .sum()
}

/// Returns once the files in a folder take up more than `max` bytes.
async fn outgrown(dir: &Path, max: u64) {
    while used(dir) <= max {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// syft mit festen Argumenten, ohne Shell und mit leerer Umgebung. `scratch` nimmt das entpackte Image auf.
async fn run_syft(
    target: &str,
    platform: &str,
    docker_config: Option<&Path>,
    scratch: &Path,
) -> Result<Vec<u8>, &'static str> {
    let mut cmd = Command::new("syft");
    cmd.args([
        "scan",
        &format!("registry:{target}"),
        "--platform",
        platform,
        "-o",
        "cyclonedx-json",
        "-q",
    ])
    .env_clear()
    .env("PATH", "/usr/local/bin:/usr/bin:/bin")
    .env("HOME", "/tmp")
    .env("TMPDIR", scratch)
    .env("SYFT_CHECK_FOR_APP_UPDATE", "false");
    // Zugangsdaten kommen nur über eine Docker-Konfiguration in einem privaten Ordner (nie in Argumenten oder Ausgaben).
    if let Some(dir) = docker_config {
        cmd.env("DOCKER_CONFIG", dir);
    }
    supervise(cmd, scratch, Limits::DEFAULT).await
}

/// The output of a program that keeps its files in `scratch`. When this returns, the program is no longer running.
async fn supervise(
    mut cmd: Command,
    scratch: &Path,
    limits: Limits,
) -> Result<Vec<u8>, &'static str> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| "syft ist im Worker nicht verfügbar.")?;
    let out = child.stdout.take().ok_or("syft ohne Ausgabe.")?;
    let err = child.stderr.take().ok_or("syft ohne Ausgabe.")?;
    let work = async {
        let (o, e) = tokio::join!(read_capped(out, MAX_OUTPUT), read_capped(err, 64 * 1024));
        let status = child.wait().await;
        (o, e, status)
    };
    let done = tokio::select! {
        done = work => Ok(done),
        () = tokio::time::sleep(limits.time) => Err("Zeitüberschreitung beim Auswerten des Images."),
        () = outgrown(scratch, limits.disk) => Err("Das Image ist entpackt größer als 10 GiB."),
    };
    if done.is_err() {
        // Waits for the end as well, otherwise the program could go on writing while its folder is being removed.
        let _ = child.kill().await;
    }
    let (o, e, status) = done?;
    let stderr = String::from_utf8_lossy(&e.unwrap_or_default()).into_owned();
    let stdout = o.map_err(|_| "Das SBOM ist größer als 8 MiB.")?;
    if !status.map(|s| s.success()).unwrap_or(false) {
        return Err(explain(&stderr));
    }
    Ok(stdout)
}

/// What the server learns about a job.
fn outcome(output: Result<Vec<u8>, &'static str>) -> JobResult {
    let sbom = output.and_then(|o| {
        serde_json::from_slice(&o).map_err(|_| "syft hat kein gültiges SBOM geliefert.")
    });
    let (sbom, error) = match sbom {
        Ok(sbom) => (Some(sbom), None),
        Err(why) => (None, Some(why.to_owned())),
    };
    JobResult {
        ok: error.is_none(),
        error,
        sbom,
    }
}

/// Zugangsdaten eines Auftrags für einen privaten Registry-Host (kommen nur zusammen mit dem Auftrag vom Server).
struct Creds {
    host: String,
    username: String,
    password: String,
}

impl Creds {
    fn from_job(v: &Value) -> Option<Self> {
        let host = v["host"].as_str()?.to_owned();
        let username = v["username"].as_str()?.to_owned();
        let password = v["password"].as_str()?.to_owned();
        // Gleiche Formprüfung wie beim Anlegen: ein Host ohne Pfad, Schema oder Anführungszeichen.
        let plain = !host.is_empty()
            && host.len() <= 128
            && host.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | ':')
            });
        (plain && !username.contains(':')).then_some(Self {
            host,
            username,
            password,
        })
    }
}

/// Marks the folders that `sweep` may remove.
const FOLDER_PREFIX: &str = "patchwatch-sbom-";

/// Ein 0700-Ordner, der beim Verlassen samt Inhalt gelöscht wird.
struct PrivateDir(PathBuf);

impl PrivateDir {
    fn create(root: &Path, name: &str) -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = root.join(format!("{FOLDER_PREFIX}{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Self(dir))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Removes the folders of a worker that was stopped in the middle of a job.
fn sweep(root: &Path) {
    for e in std::fs::read_dir(root).into_iter().flatten().flatten() {
        if e.file_name().to_string_lossy().starts_with(FOLDER_PREFIX) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Docker-Konfiguration (`config.json`) in einem eigenen Ordner unter /tmp (im Arbeitsspeicher, nie auf der Platte).
fn auth_dir(job_id: i64, c: &Creds) -> std::io::Result<PrivateDir> {
    use base64::Engine;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = PrivateDir::create(Path::new("/tmp"), &format!("auth-{job_id}"))?;
    let auth =
        base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", c.username, c.password));
    let json = json!({ "auths": { c.host.clone(): { "auth": auth } } });
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.path().join("config.json"))?;
    std::io::Write::write_all(&mut f, json.to_string().as_bytes())?;
    Ok(dir)
}

/// One job from the credentials to the output of syft.
async fn process(
    id: i64,
    target: &str,
    platform: &str,
    creds: Option<Creds>,
    scratch_root: &Path,
) -> Result<Vec<u8>, &'static str> {
    if !target_is_safe(target, platform, creds.as_ref().map(|c| c.host.as_str())) {
        return Err("Das Ziel ist nicht zulässig.");
    }
    let auth = creds
        .map(|c| auth_dir(id, &c))
        .transpose()
        .map_err(|_| "Die Zugangsdaten konnten nicht bereitgestellt werden.")?;
    let scratch = PrivateDir::create(scratch_root, &format!("image-{id}"))
        .map_err(|_| "Der Worker kann seinen Arbeitsordner nicht beschreiben.")?;
    let config = auth.as_ref().map(PrivateDir::path);
    run_syft(target, platform, config, scratch.path()).await
}

pub async fn run(server: &str, token: &str) -> Result<()> {
    let base = server.trim_end_matches('/').to_owned();
    if !(base.starts_with("http://") || base.starts_with("https://")) {
        bail!("PATCHWATCH_SBOM_SERVER_URL muss mit http:// oder https:// beginnen");
    }
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    // The container image names a folder on the disk. /tmp usually is one in memory, too small for large images.
    let scratch_root =
        std::env::var_os("PATCHWATCH_SBOM_SCRATCH").map_or_else(std::env::temp_dir, PathBuf::from);
    sweep(&scratch_root);
    tracing::info!("SBOM-Worker gestartet");
    loop {
        let claim = http
            .post(format!("{base}/api/v1/sbom-worker/claim"))
            .bearer_auth(token)
            .send()
            .await;
        let job: Option<Value> = match claim {
            Ok(r) if r.status().as_u16() == 204 => None,
            Ok(r) if r.status().is_success() => r.json().await.ok(),
            Ok(r) => {
                tracing::warn!(status = r.status().as_u16(), "Abholen abgelehnt");
                None
            }
            Err(e) => {
                tracing::warn!(error = %e, "Server nicht erreichbar");
                None
            }
        };
        let Some(job) = job else {
            tokio::time::sleep(IDLE_POLL).await;
            continue;
        };
        let (Some(id), Some(target), Some(platform)) = (
            job["id"].as_i64(),
            job["target"].as_str(),
            job["platform"].as_str(),
        ) else {
            continue;
        };
        let creds = Creds::from_job(&job["registry"]);
        let output = process(id, target, platform, creds, &scratch_root).await;
        let sent = http
            .post(format!("{base}/api/v1/sbom-worker/{id}/result"))
            .bearer_auth(token)
            .timeout(Duration::from_secs(120))
            .json(&outcome(output))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status);
        if let Err(e) = sent {
            tracing::warn!(error = %e, "Ergebnis konnte nicht gesendet werden");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credentials_are_written_privately_and_removed() {
        use std::os::unix::fs::PermissionsExt;
        let c = Creds::from_job(
            &json!({"host": "registry.example.org", "username": "u", "password": "p"}),
        )
        .unwrap();
        let path;
        {
            let dir = auth_dir(987_654, &c).unwrap();
            path = dir.path().to_owned();
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o700
            );
            let f = path.join("config.json");
            assert_eq!(
                std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert!(std::fs::read_to_string(f)
                .unwrap()
                .contains("registry.example.org"));
        }
        assert!(!path.exists());
    }

    fn scratch(name: &str) -> PrivateDir {
        PrivateDir::create(&std::env::temp_dir(), &format!("test-{name}")).unwrap()
    }

    /// Runs a script in place of syft.
    async fn script(dir: &PrivateDir, text: &str, limits: Limits) -> Result<Vec<u8>, &'static str> {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", text]).current_dir(dir.path());
        supervise(cmd, dir.path(), limits).await
    }

    #[tokio::test]
    async fn a_run_that_takes_too_long_is_over_when_its_folder_goes() {
        let dir = scratch("slow");
        let limits = Limits {
            time: Duration::from_millis(300),
            ..Limits::DEFAULT
        };
        let text = "echo $$ > pid; exec sleep 30";
        let out = script(&dir, text, limits).await;
        assert_eq!(out, Err("Zeitüberschreitung beim Auswerten des Images."));
        let pid = std::fs::read_to_string(dir.path().join("pid")).unwrap();
        assert!(!std::path::Path::new("/proc").join(pid.trim()).exists());
    }

    #[tokio::test]
    async fn an_image_that_fills_the_disk_is_stopped() {
        let dir = scratch("big");
        let limits = Limits {
            disk: 1024 * 1024,
            ..Limits::DEFAULT
        };
        let text = "mkdir layer; head -c 3000000 /dev/zero > layer/1; exec sleep 30";
        let out = script(&dir, text, limits).await;
        assert_eq!(out, Err("Das Image ist entpackt größer als 10 GiB."));
        assert_eq!(
            script(&dir, "rm -r layer; echo {}", Limits::DEFAULT).await,
            Ok(b"{}\n".to_vec())
        );
    }

    #[test]
    fn what_an_earlier_worker_left_behind_is_removed() {
        let root = scratch("root");
        let kept = root.path().join("other");
        std::fs::create_dir(&kept).unwrap();
        let old = PrivateDir::create(root.path(), "image-7").unwrap();
        std::fs::write(old.path().join("layer.tar"), "x").unwrap();
        let old = std::mem::ManuallyDrop::new(old);
        sweep(root.path());
        assert!(!old.path().exists());
        assert!(kept.exists());
    }

    #[test]
    fn bad_credential_hosts_are_ignored() {
        assert!(Creds::from_job(
            &json!({"host": "r.example.org/x", "username": "u", "password": "p"})
        )
        .is_none());
        assert!(Creds::from_job(
            &json!({"host": "r.example.org", "username": "a:b", "password": "p"})
        )
        .is_none());
        assert!(Creds::from_job(&Value::Null).is_none());
    }

    #[test]
    fn the_output_of_syft_is_passed_on_as_it_is() {
        let sent = |output: &[u8]| serde_json::to_string(&outcome(Ok(output.to_vec()))).unwrap();
        assert_eq!(
            sent(b"{\"b\": 1, \"a\": [2]}\n"),
            r#"{"ok":true,"sbom":{"b": 1, "a": [2]}}"#
        );
        for (output, why) in [
            (
                Ok(b"{\"a\":".to_vec()),
                "syft hat kein gültiges SBOM geliefert.",
            ),
            (Err("Zeitüberschreitung"), "Zeitüberschreitung"),
        ] {
            assert_eq!(
                serde_json::to_value(outcome(output)).unwrap(),
                json!({"ok": false, "error": why})
            );
        }
    }

    #[test]
    fn errors_are_short_and_generic() {
        assert!(explain("UNAUTHORIZED: authentication required").contains("Anmeldung"));
        assert!(explain("MANIFEST_UNKNOWN").contains("kennt"));
        assert_eq!(
            explain("boom with secret"),
            "syft konnte das Image nicht auswerten."
        );
    }
}
