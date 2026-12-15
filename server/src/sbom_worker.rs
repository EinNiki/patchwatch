//! SBOM-Worker (`patchwatch-server sbom-worker`): holt Aufträge beim Server, lässt syft das Image bei der Registry lesen
//! und gibt das SBOM zurück. Er hat weder Datenbank- noch Schlüsselzugang, kennt nur die Server-URL und sein Token und
//! prüft jedes Ziel selbst noch einmal (`target_is_safe`), statt dem Server zu vertrauen.
use crate::containers::sbom_jobs::target_is_safe;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// Obergrenze der syft-Ausgabe (gleich der SBOM-Grenze des Servers).
const MAX_OUTPUT: usize = crate::sbom::MAX_BODY;
const SYFT_TIMEOUT: Duration = Duration::from_secs(600);
const IDLE_POLL: Duration = Duration::from_secs(10);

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
    let mut chunk = [0u8; 64 * 1024];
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

/// syft mit festen Argumenten, ohne Shell und mit leerer Umgebung.
async fn run_syft(target: &str, platform: &str) -> Result<Value, &'static str> {
    let mut child = Command::new("syft")
        .args([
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
        .env("SYFT_CHECK_FOR_APP_UPDATE", "false")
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
    let (o, e, status) = tokio::time::timeout(SYFT_TIMEOUT, work)
        .await
        .map_err(|_| "Zeitüberschreitung beim Auswerten des Images.")?;
    let stderr = String::from_utf8_lossy(&e.unwrap_or_default()).into_owned();
    let stdout = o.map_err(|_| "Das SBOM ist größer als 8 MiB.")?;
    if !status.map(|s| s.success()).unwrap_or(false) {
        return Err(explain(&stderr));
    }
    serde_json::from_slice(&stdout).map_err(|_| "syft hat kein gültiges SBOM geliefert.")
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
        let result = if target_is_safe(target, platform) {
            run_syft(target, platform).await
        } else {
            Err("Das Ziel ist nicht zulässig.")
        };
        let body = match result {
            Ok(sbom) => json!({"ok": true, "sbom": sbom}),
            Err(why) => json!({"ok": false, "error": why}),
        };
        let sent = http
            .post(format!("{base}/api/v1/sbom-worker/{id}/result"))
            .bearer_auth(token)
            .timeout(Duration::from_secs(120))
            .json(&body)
            .send()
            .await
            .context("Ergebnis senden");
        if let Err(e) = sent {
            tracing::warn!(error = %e, "Ergebnis konnte nicht gesendet werden");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
