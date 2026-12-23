//! What this host allows: `/etc/patchwatch/write.toml`, on Windows `write.toml` next to the program. Only root or an
//! administrator can change it, and it is the last word: whatever the server asks for, an action or a package that is not
//! listed here is refused.
#[cfg(unix)]
use patchwatch_agent::checks::defs::Trust;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[cfg(unix)]
pub const DEFAULT_PATH: &str = "/etc/patchwatch/write.toml";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Download the package lists.
    Refresh,
    UpgradeSecurity,
    UpgradeAll,
    Install,
    Remove,
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Nothing listed, nothing allowed.
    #[serde(default)]
    pub allow: Vec<Action>,
    /// Packages that may be installed or removed. Without this list every package of the configured sources counts.
    pub packages: Option<Vec<String>>,
}

impl Policy {
    /// `None` if the file does not exist: then this host is not set up for writing.
    #[cfg(unix)]
    pub fn load(path: &Path, trust: &Trust) -> Result<Option<Self>, String> {
        if !path.exists() {
            return Ok(None);
        }
        // Resolved, so that a link in the path to the directory cannot hide a directory others may change.
        let dir = path.parent().map(std::fs::canonicalize);
        match dir {
            Some(Ok(d)) => trust.dirs_ok(&d)?,
            _ => return Err(format!("{}: Verzeichnis nicht lesbar", path.display())),
        }
        Self::parse(path, &trust.read(path, "Freigabe")?).map(Some)
    }

    /// The installer puts the file next to the program, where only administrators may write. Whoever could change it there
    /// could replace the program as well, so there is nothing more to check.
    #[cfg(windows)]
    pub fn load(path: &Path) -> Result<Option<Self>, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(path, &text).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    fn parse(path: &Path, text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn allows(&self, action: Action) -> bool {
        self.allow.contains(&action)
    }

    pub fn allows_package(&self, name: &str) -> bool {
        self.packages
            .as_ref()
            .is_none_or(|list| list.iter().any(|p| p == name))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    fn setup(name: &str, text: &str) -> (PathBuf, Trust) {
        let dir = std::env::temp_dir().join(format!("pw-policy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let file = dir.join("write.toml");
        std::fs::write(&file, text).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let me = std::fs::metadata(&file).unwrap().uid();
        (
            file,
            Trust {
                owners: vec![0, me],
            },
        )
    }

    #[test]
    fn only_listed_actions_and_packages_are_allowed() {
        let (f, trust) = setup(
            "listed",
            "allow = [\"upgrade_security\", \"install\"]\npackages = [\"jq\"]\n",
        );
        let p = Policy::load(&f, &trust).unwrap().unwrap();
        assert!(p.allows(Action::UpgradeSecurity) && p.allows(Action::Install));
        assert!(!p.allows(Action::UpgradeAll) && !p.allows(Action::Remove));
        assert!(p.allows_package("jq") && !p.allows_package("jq2") && !p.allows_package("nginx"));
    }

    #[test]
    fn an_empty_file_allows_nothing_and_an_empty_list_no_package() {
        let (f, trust) = setup("empty", "");
        let p = Policy::load(&f, &trust).unwrap().unwrap();
        assert!(!p.allows(Action::Refresh) && !p.allows(Action::Install));
        assert!(p.allows_package("jq"), "no list: every package");
        let (f, trust) = setup("none", "packages = []");
        assert!(!Policy::load(&f, &trust)
            .unwrap()
            .unwrap()
            .allows_package("jq"));
    }

    #[test]
    fn the_installed_default_allows_everything_but_removing() {
        let (f, trust) = setup("default", include_str!("../../agent/dist/write.toml"));
        let p = Policy::load(&f, &trust).unwrap().unwrap();
        for a in [
            Action::Refresh,
            Action::UpgradeSecurity,
            Action::UpgradeAll,
            Action::Install,
        ] {
            assert!(p.allows(a));
        }
        assert!(!p.allows(Action::Remove) && p.allows_package("jq"));
    }

    #[test]
    fn a_missing_file_means_not_set_up() {
        let (f, trust) = setup("missing", "");
        assert_eq!(Policy::load(&f.with_file_name("no.toml"), &trust), Ok(None));
    }

    #[test]
    fn typos_and_files_others_can_change_are_errors() {
        let (f, trust) = setup("typo", "alow = [\"install\"]");
        assert!(Policy::load(&f, &trust).is_err());
        let (f, trust) = setup("action", "allow = [\"shell\"]");
        assert!(Policy::load(&f, &trust).is_err());

        let (f, trust) = setup("writable", "allow = [\"install\"]");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(Policy::load(&f, &trust).is_err());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Policy::load(&f, &trust).is_ok());
        assert!(Policy::load(&f, &Trust { owners: vec![] }).is_err());
        let link = f.with_file_name("link.toml");
        symlink(&f, &link).unwrap();
        assert!(Policy::load(&link, &trust).is_err());
        let dir = f.parent().unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            Policy::load(&f, &trust).is_err(),
            "the file could be swapped"
        );
    }
}
