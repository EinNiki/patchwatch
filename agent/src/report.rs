#[cfg(unix)]
use crate::collect::docker;
use crate::collect::{kernel, os_release, packages, proxmox, updates};
use serde::Serialize;

#[cfg(unix)]
pub use system_report::{build, build_with, system_paths, Paths};

/// 2: Paket-Hash, Architektur, Art der Updates, Alter der Paketlisten. Felder sind optional; ein Server mit Schema 1 und 2 versteht beide.
pub const SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub agent_version: &'static str,
    pub hostname: String,
    /// Address of the real host; only in a container with the `/host/net` mount (see `collect::hostnet`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_address: Option<String>,
    pub collected_at_unix: u64,
    pub os: os_release::OsInfo,
    pub kernel: kernel::KernelInfo,
    pub reboot_required_file: bool,
    pub updates: Option<updates::Updates>,
    pub uptime_seconds: Option<u64>,
    pub proxmox: Option<proxmox::Proxmox>,
    /// Nur gesetzt, wenn `include_packages = true` (und beim Senden nur, wenn sich die Liste geändert hat).
    pub packages: Option<Vec<packages::Package>>,
    /// SHA-256 der Paketliste; der Server erkennt daran, ob er die Liste schon hat.
    pub packages_hash: Option<String>,
    /// Anzahl der installierten Pakete vor dem Abschneiden.
    pub packages_count: Option<u32>,
    /// Die Liste wurde auf `packages::MAX_PACKAGES` gekürzt.
    pub packages_truncated: bool,
    /// Alter der Paketlisten (Unix-Sekunden der jüngsten Liste); `None`, wenn nicht ermittelbar.
    pub apt_lists_updated_unix: Option<u64>,
    /// Nur mit `docker_enabled = true`; sonst fehlt der Block ganz (nicht `null`), der Bericht bleibt dann unverändert.
    #[cfg(unix)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docker: Option<docker::DockerReport>,
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(unix)]
#[path = "report_unix.rs"]
mod system_report;

/// Hilfen für Tests in anderen Modulen.
#[cfg(test)]
pub mod tests_support {
    use super::*;

    pub fn sample_report() -> Report {
        Report {
            schema_version: SCHEMA_VERSION,
            agent_version: "0.0.0",
            hostname: "h".into(),
            host_address: None,
            collected_at_unix: 0,
            os: os_release::OsInfo {
                id: "debian".into(),
                version_id: None,
                codename: None,
                pretty_name: None,
            },
            kernel: kernel::KernelInfo {
                running_release: "6.1.0".into(),
                running_package: None,
                newest_installed_release: None,
                newest_installed_package: None,
                reboot_needed_kernel: None,
            },
            reboot_required_file: false,
            updates: None,
            uptime_seconds: None,
            proxmox: None,
            packages: None,
            packages_hash: None,
            packages_count: None,
            packages_truncated: false,
            apt_lists_updated_unix: None,
            #[cfg(unix)]
            docker: None,
        }
    }
}
