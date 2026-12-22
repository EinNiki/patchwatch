//! Report of a Windows system.
use super::registry::LocalMachine;
use super::{os, software, updates};
use crate::collect::kernel::KernelInfo;
use crate::config::Config;
use crate::error::AgentError;
use crate::report::{now_secs, Report, SCHEMA_VERSION};

#[link(name = "kernel32")]
extern "system" {
    /// Milliseconds since the start of the system.
    fn GetTickCount64() -> u64;
}

pub fn build(cfg: &Config) -> Result<Report, AgentError> {
    let reg = LocalMachine;
    let os = os::collect(&reg)
        .ok_or_else(|| AgentError::Collect("Windows-Version nicht ermittelbar".into()))?;
    let hostname = os::host_name(&reg)
        .ok_or_else(|| AgentError::Collect("Rechnername nicht ermittelbar".into()))?;
    let set = if cfg.include_packages {
        software::collect(&reg)
    } else {
        None
    };
    let (searched, updates) = updates::collect().unzip();
    // SAFETY: no arguments, no preconditions, cannot fail.
    let uptime_ms = unsafe { GetTickCount64() };
    Ok(Report {
        schema_version: SCHEMA_VERSION,
        agent_version: env!("CARGO_PKG_VERSION"),
        hostname,
        host_address: os::host_address(),
        collected_at_unix: now_secs(),
        kernel: KernelInfo {
            running_release: os.version_id.clone().unwrap_or_default(),
            running_package: None,
            newest_installed_release: None,
            newest_installed_package: None,
            reboot_needed_kernel: None,
        },
        os,
        reboot_required_file: os::reboot_required(&reg),
        updates,
        uptime_seconds: Some(uptime_ms / 1000),
        proxmox: None,
        packages_hash: set.as_ref().map(|s| s.hash.clone()),
        packages_count: set.as_ref().map(|s| s.total as u32),
        packages_truncated: set.as_ref().is_some_and(|s| s.truncated),
        packages: set.map(|s| s.packages),
        apt_lists_updated_unix: searched,
    })
}
