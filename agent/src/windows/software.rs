//! Installed software from the "Uninstall" keys, the same source as "Installed apps" in the Windows settings.
//!
//! Only software installed for the whole machine: the agent runs as a service account and cannot see what single users
//! installed for themselves.
use super::clean;
use super::registry::Registry;
use crate::collect::packages::{into_set, Package, PackageSet, MAX_PACKAGES};

const UNINSTALL: [(&str, &str); 2] = [
    (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        "x64",
    ),
    (
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        "x86",
    ),
];

/// `None` if there is not a single entry: that is an unreadable registry, never a system without software.
pub fn collect(reg: &impl Registry) -> Option<PackageSet> {
    let mut found = Vec::new();
    for (root, arch) in UNINSTALL {
        for sub in reg.subkeys(root) {
            found.extend(entry(reg, &format!(r"{root}\{sub}"), arch));
        }
    }
    (!found.is_empty()).then(|| into_set(found, MAX_PACKAGES))
}

fn entry(reg: &impl Registry, key: &str, arch: &str) -> Option<Package> {
    // Windows hides both as well: parts of other programs and updates of a program.
    if reg.number(key, "SystemComponent") == Some(1) || reg.text(key, "ParentKeyName").is_some() {
        return None;
    }
    Some(Package {
        name: clean(&reg.text(key, "DisplayName")?)?,
        version: reg
            .text(key, "DisplayVersion")
            .and_then(|v| clean(&v))
            .unwrap_or_else(|| "-".into()),
        arch: Some(arch.into()),
        source: None,
        source_version: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::registry::Fake;

    #[test]
    fn lists_what_windows_shows_as_installed() {
        let reg = Fake::new(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\7-Zip|DisplayName|7-Zip 24.09 (x64)
              SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\7-Zip|DisplayVersion|24.09
              SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Tool|DisplayName|Tool ohne Version
              SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{A}|DisplayName|Interner Teil
              SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{A}|SystemComponent|1
              SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\KB1|DisplayName|Update für Tool
              SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\KB1|ParentKeyName|Tool
              SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Leer|DisplayVersion|1.0
              SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Alt|DisplayName|Altes Programm
              SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Alt|DisplayVersion|3, 0, 1",
        );
        let set = collect(&reg).unwrap();
        let got: Vec<_> = set
            .packages
            .iter()
            .map(|p| {
                (
                    p.name.as_str(),
                    p.version.as_str(),
                    p.arch.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("7-Zip 24.09 (x64)", "24.09", "x64"),
                ("Altes Programm", "3, 0, 1", "x86"),
                ("Tool ohne Version", "-", "x64"),
            ]
        );
        assert_eq!((set.total, set.truncated), (3, false));
    }

    #[test]
    fn an_unreadable_registry_is_unknown_not_empty() {
        assert!(collect(&Fake::new("")).is_none());
    }
}
