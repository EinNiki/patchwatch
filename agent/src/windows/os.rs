//! Edition, build and host name.
use super::clean;
use super::registry::Registry;
use crate::collect::os_release::OsInfo;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};

const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const TCPIP: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
/// Both keys exist only while a restart is pending.
const REBOOT_KEYS: [&str; 2] = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
];
/// First build of Windows 11.
const WINDOWS_11: u32 = 22_000;

pub fn collect(reg: &impl Registry) -> Option<OsInfo> {
    let text = |name| reg.text(CURRENT_VERSION, name).and_then(|t| clean(&t));
    let number = |name| reg.number(CURRENT_VERSION, name);
    let build = text("CurrentBuildNumber")?;
    let base = match (
        number("CurrentMajorVersionNumber"),
        number("CurrentMinorVersionNumber"),
    ) {
        (Some(major), Some(minor)) => format!("{major}.{minor}"),
        // Before Windows 10 there is only the combined text.
        _ => text("CurrentVersion")?,
    };
    let mut version = format!("{base}.{build}");
    if let Some(revision) = number("UBR") {
        version.push_str(&format!(".{revision}"));
    }
    let release = text("DisplayVersion").or_else(|| text("ReleaseId"));
    let mut name = text("ProductName").unwrap_or_else(|| "Windows".into());
    if build.parse().is_ok_and(|b: u32| b >= WINDOWS_11) {
        name = name.replacen("Windows 10", "Windows 11", 1);
    }
    if let Some(release) = &release {
        name = format!("{name} {release}");
    }
    Some(OsInfo {
        id: "windows".into(),
        version_id: Some(version),
        codename: release,
        pretty_name: clean(&name),
    })
}

/// The DNS host name; characters the server refuses become '-'.
pub fn host_name(reg: &impl Registry) -> Option<String> {
    let name = clean(&reg.text(TCPIP, "Hostname")?)?;
    Some(
        name.chars()
            .map(|c| match c {
                c if c.is_ascii_alphanumeric() || "._-".contains(c) => c,
                _ => '-',
            })
            .collect(),
    )
}

pub fn reboot_required(reg: &impl Registry) -> bool {
    REBOOT_KEYS.iter().any(|key| reg.exists(key))
}

/// IPv4 address of the interface that holds the default route. The server only sees the address of the last proxy.
pub fn host_address() -> Option<String> {
    // Connecting a UDP socket sends nothing, it only picks the route. The target is a documentation address (RFC 5737).
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(address) => usable(address),
        IpAddr::V6(_) => None,
    }
}

fn usable(address: Ipv4Addr) -> Option<String> {
    let ok = !address.is_unspecified() && !address.is_loopback() && !address.is_link_local();
    ok.then(|| address.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_address_is_a_real_address_or_missing() {
        assert_eq!(
            usable("192.168.10.20".parse().unwrap()),
            Some("192.168.10.20".into())
        );
        for unusable in ["0.0.0.0", "127.0.0.1", "169.254.3.4"] {
            assert_eq!(usable(unusable.parse().unwrap()), None, "{unusable}");
        }
        // Whatever this machine has: never a placeholder.
        assert!(host_address().is_none_or(|a| usable(a.parse().unwrap()).is_some()));
    }
    use crate::windows::registry::Fake;

    fn version(lines: &str) -> Fake {
        Fake::new(&lines.replace("CV|", &format!("{CURRENT_VERSION}|")))
    }

    #[test]
    fn windows_11_is_recognised_by_its_build_not_by_its_name() {
        // Microsoft kept "Windows 10" in ProductName on Windows 11.
        let v = collect(&version(
            "CV|ProductName|Windows 10 Pro
             CV|DisplayVersion|24H2
             CV|CurrentMajorVersionNumber|10
             CV|CurrentMinorVersionNumber|0
             CV|CurrentBuildNumber|26100
             CV|UBR|2605",
        ))
        .unwrap();
        assert_eq!(v.id, "windows");
        assert_eq!(v.version_id.as_deref(), Some("10.0.26100.2605"));
        assert_eq!(v.codename.as_deref(), Some("24H2"));
        assert_eq!(v.pretty_name.as_deref(), Some("Windows 11 Pro 24H2"));
    }

    #[test]
    fn servers_and_older_systems() {
        let v = collect(&version(
            "CV|ProductName|Windows Server 2019 Standard
             CV|ReleaseId|1809
             CV|CurrentMajorVersionNumber|10
             CV|CurrentMinorVersionNumber|0
             CV|CurrentBuildNumber|17763",
        ))
        .unwrap();
        assert_eq!(v.version_id.as_deref(), Some("10.0.17763"));
        assert_eq!(
            v.pretty_name.as_deref(),
            Some("Windows Server 2019 Standard 1809")
        );
        // Server 2025 has a high build too, but its name is right.
        let v = collect(&version(
            "CV|ProductName|Windows Server 2025 Datacenter
             CV|CurrentVersion|6.3
             CV|CurrentBuildNumber|26100",
        ))
        .unwrap();
        assert_eq!(v.version_id.as_deref(), Some("6.3.26100"));
        assert_eq!(
            v.pretty_name.as_deref(),
            Some("Windows Server 2025 Datacenter")
        );
        assert!(collect(&version("CV|ProductName|Windows 10 Pro")).is_none());
    }

    #[test]
    fn host_name_fits_the_server_rules() {
        let name = |n: &str| host_name(&Fake::new(&format!("{TCPIP}|Hostname|{n}")));
        assert_eq!(name("WIN-SRV01").as_deref(), Some("WIN-SRV01"));
        assert_eq!(name("Büro PC").as_deref(), Some("B-ro-PC"));
        assert_eq!(host_name(&Fake::new("")), None);
    }

    #[test]
    fn a_pending_reboot_is_a_key_that_exists() {
        assert!(!reboot_required(&Fake::new("")));
        for key in REBOOT_KEYS {
            assert!(reboot_required(&Fake::new(key)), "{key}");
        }
    }
}
