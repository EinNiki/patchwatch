//! An order of the server and how it ended, the same for every system.
use crate::policy::{Action, Policy};
use serde::{Deserialize, Serialize};

pub const MAX_PACKAGES: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Job {
    pub id: i64,
    pub action: Action,
    #[serde(default)]
    pub packages: Vec<String>,
}

/// Why a job did not run, or had nothing to do. A fixed key, translated by the web interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    ActionNotAllowed,
    PackageNotAllowed,
    InvalidPackage,
    PackageNotFound,
    /// Removing it would take other packages along.
    WouldRemoveOthers,
    NothingToDo,
    StartFailed,
    /// Installed; it takes effect after a restart, which patchwatch never triggers.
    RebootRequired,
    /// Windows: one of the packages could not be installed or removed.
    PackageFailed,
    /// Windows: winget is not there (Windows Server before 2025).
    WingetMissing,
    /// Windows: there is no installer for the whole machine, only one for single users.
    NoMachineInstaller,
    /// The program ended while the job was running, e.g. through a restart of the host.
    Interrupted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    pub ok: bool,
    pub exit_code: Option<i32>,
    pub reason: Option<Reason>,
    /// Names the reason refers to.
    pub detail: Option<String>,
}

pub fn refuse(reason: Reason, detail: Option<&str>) -> Done {
    Done {
        ok: false,
        exit_code: None,
        reason: Some(reason),
        detail: detail.map(str::to_owned),
    }
}

pub fn nothing_to_do() -> Done {
    Done {
        ok: true,
        exit_code: None,
        reason: Some(Reason::NothingToDo),
        detail: None,
    }
}

/// The part every system has in common: is the action allowed, are the names real names, are they allowed. Returns the names;
/// for actions without names whatever was sent along is ignored.
pub fn check<'a>(
    job: &'a Job,
    policy: &Policy,
    valid: fn(&str) -> bool,
) -> Result<Vec<&'a str>, Box<Done>> {
    let no = |reason, detail| Err(Box::new(refuse(reason, detail)));
    if !policy.allows(job.action) {
        return no(Reason::ActionNotAllowed, None);
    }
    if !matches!(job.action, Action::Install | Action::Remove) {
        return Ok(Vec::new());
    }
    if job.packages.is_empty() || job.packages.len() > MAX_PACKAGES {
        return no(Reason::InvalidPackage, None);
    }
    for name in &job.packages {
        if !valid(name) {
            return no(Reason::InvalidPackage, Some(name));
        }
        if !policy.allows_package(name) {
            return no(Reason::PackageNotAllowed, Some(name));
        }
    }
    Ok(job.packages.iter().map(String::as_str).collect())
}
