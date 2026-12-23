//! Turns a job into calls of winget (software) and of the Windows Update Agent (updates of Windows). The programs, every
//! option and the script are fixed here; from the server come only the action and package IDs.
use crate::order::{self, nothing_to_do, refuse, Done, Job, Reason};
use crate::policy::{Action, Policy};
use debversion::valid_winget_id;
use std::io;
use std::path::Path;

/// What the script does with the updates it finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Search,
    Security,
    All,
}

impl Scope {
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn name(self) -> &'static str {
        match self {
            Self::Search => "search",
            Self::Security => "security",
            Self::All => "all",
        }
    }
}

/// Runs a program and appends its output to `log`; returns its exit code.
pub trait Apply {
    /// `NotFound` if this Windows has no winget. Without `log` the output is dropped.
    fn winget(&self, args: &[&str], log: Option<&Path>) -> io::Result<Option<i32>>;
    /// Runs `SCRIPT`.
    fn windows_update(&self, scope: Scope, log: &Path) -> io::Result<Option<i32>>;
}

const NOTHING_FOUND: i32 = 10;
/// The usual code of Windows for "done, restart needed".
const REBOOT: i32 = 3010;

/// Fixed text; `PATCHWATCH_SCOPE` is one of the names above. Security updates are recognised as in the reading agent
/// (`agent/src/windows/updates.rs`), so that both mean the same. Left out are new versions of Windows itself (category
/// "Upgrades") and what may ask questions, because nobody would see them.
#[cfg_attr(not(windows), allow(dead_code))]
pub const SCRIPT: &str = "$ErrorActionPreference = 'Stop'; \
    [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false; \
    try { \
    $session = New-Object -ComObject Microsoft.Update.Session; \
    $session.ClientApplicationID = 'patchwatch'; \
    $found = $session.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0 and Type=''Software'''); \
    if ($found.ResultCode -notin 2, 3) { throw ('Suche fehlgeschlagen, Ergebnis ' + $found.ResultCode) }; \
    if ($env:PATCHWATCH_SCOPE -eq 'search') { \
    foreach ($u in $found.Updates) { Write-Output ('Gefunden: ' + $u.Title) }; \
    Write-Output ('Offene Updates: ' + $found.Updates.Count); \
    try { (New-Object -ComObject Microsoft.Update.AutoUpdate).DetectNow() } catch { Write-Output $_.Exception.Message }; \
    exit 0 }; \
    $wanted = New-Object -ComObject Microsoft.Update.UpdateColl; \
    foreach ($u in $found.Updates) { \
    $security = [bool]$u.MsrcSeverity; $upgrade = $false; \
    foreach ($c in $u.Categories) { \
    if ($c.CategoryID -eq '0fa1201d-4330-4fa8-8ae9-b877473b6441') { $security = $true }; \
    if ($c.CategoryID -eq '3689bdc8-b205-4af4-8d4a-a63924c5e9d5') { $upgrade = $true } }; \
    if ($env:PATCHWATCH_SCOPE -ne 'all' -and -not $security) { continue }; \
    if ($upgrade -or $u.InstallationBehavior.CanRequestUserInput) { Write-Output ('Ausgelassen, bitte am Host installieren: ' + $u.Title); continue }; \
    if (-not $u.EulaAccepted) { $u.AcceptEula() }; \
    [void]$wanted.Add($u) }; \
    if ($wanted.Count -eq 0) { exit 10 }; \
    $installer = $session.CreateUpdateInstaller(); \
    if ($installer.IsBusy) { throw 'Windows installiert gerade selbst Updates' }; \
    if ($installer.RebootRequiredBeforeInstallation) { throw 'Vorher ist ein Neustart nötig' }; \
    $downloader = $session.CreateUpdateDownloader(); \
    $downloader.Updates = $wanted; \
    [void]$downloader.Download(); \
    $ready = New-Object -ComObject Microsoft.Update.UpdateColl; \
    $failed = 0; \
    foreach ($u in $wanted) { if ($u.IsDownloaded) { [void]$ready.Add($u) } else { $failed++; Write-Output ('Download fehlgeschlagen: ' + $u.Title) } }; \
    if ($ready.Count -eq 0) { exit 1 }; \
    $installer.Updates = $ready; \
    $installer.ForceQuiet = $true; \
    $result = $installer.Install(); \
    for ($i = 0; $i -lt $ready.Count; $i++) { \
    $one = $result.GetUpdateResult($i); \
    if ($one.ResultCode -eq 2) { Write-Output ('Installiert: ' + $ready.Item($i).Title) } \
    else { $failed++; Write-Output ('Fehlgeschlagen (0x{0:X8}): {1}' -f $one.HResult, $ready.Item($i).Title) } }; \
    if ($failed) { exit 1 }; \
    if ($result.RebootRequired) { exit 3010 }; \
    exit 0 \
    } catch { Write-Output ('Fehler: ' + $_.Exception.Message); exit 1 }";

/// Exit codes of winget that say more than "failed" (its documentation lists them as `returnCodes.md`).
const NO_APPLICABLE_INSTALLER: i32 = 0x8A15_0010_u32 as i32;
const NO_APPLICATIONS_FOUND: i32 = 0x8A15_0014_u32 as i32;
const UPDATE_NOT_APPLICABLE: i32 = 0x8A15_002B_u32 as i32;
const ALREADY_INSTALLED: i32 = 0x8A15_0061_u32 as i32;
const REBOOT_TO_FINISH: i32 = 0x8A15_0109_u32 as i32;
const REBOOT_INITIATED: i32 = 0x8A15_010B_u32 as i32;

/// Only winget's own source: the store would need an account.
fn by_id<'a>(command: &'a str, id: &'a str) -> Vec<&'a str> {
    vec![
        command,
        "--id",
        id,
        "--exact",
        "--source",
        "winget",
        "--accept-source-agreements",
        "--disable-interactivity",
    ]
}

fn not_started(e: &io::Error) -> Done {
    if e.kind() == io::ErrorKind::NotFound {
        refuse(Reason::WingetMissing, None)
    } else {
        refuse(Reason::StartFailed, Some(&e.to_string()))
    }
}

fn update_windows(sys: &impl Apply, scope: Scope, log: &Path) -> Done {
    let exit_code = match sys.windows_update(scope, log) {
        Ok(code) => code,
        Err(e) => return refuse(Reason::StartFailed, Some(&e.to_string())),
    };
    match exit_code {
        Some(NOTHING_FOUND) => nothing_to_do(),
        _ => Done {
            ok: matches!(exit_code, Some(0 | REBOOT)),
            exit_code,
            reason: (exit_code == Some(REBOOT)).then_some(Reason::RebootRequired),
            detail: None,
        },
    }
}

/// One package after the other: winget has no common transaction. That all of them exist is known before the first starts;
/// if one fails, the rest is left alone and `detail` names it.
fn software(sys: &impl Apply, action: Action, ids: &[&str], log: &Path) -> Done {
    let install = action == Action::Install;
    for id in ids {
        match sys.winget(&by_id(if install { "show" } else { "list" }, id), None) {
            Ok(Some(NO_APPLICATIONS_FOUND)) => return refuse(Reason::PackageNotFound, Some(id)),
            Ok(_) => {}
            Err(e) => return not_started(&e),
        }
    }
    let (mut changed, mut reboot) = (false, false);
    for id in ids {
        let mut args = by_id(if install { "install" } else { "uninstall" }, id);
        args.push("--silent");
        if install {
            // Otherwise it would land in the profile of the system account, where nobody finds it.
            args.extend(["--scope", "machine", "--accept-package-agreements"]);
        }
        let code = match sys.winget(&args, Some(log)) {
            Ok(code) => code,
            Err(e) => return not_started(&e),
        };
        match code {
            Some(0) => changed = true,
            Some(REBOOT_TO_FINISH | REBOOT_INITIATED) => (changed, reboot) = (true, true),
            Some(UPDATE_NOT_APPLICABLE | ALREADY_INSTALLED) if install => {}
            _ => {
                return Done {
                    ok: false,
                    exit_code: code,
                    reason: match code {
                        Some(NO_APPLICATIONS_FOUND) => Some(Reason::PackageNotFound),
                        Some(NO_APPLICABLE_INSTALLER) => Some(Reason::NoMachineInstaller),
                        _ => Some(Reason::PackageFailed),
                    },
                    detail: Some((*id).to_owned()),
                }
            }
        }
    }
    if !changed {
        return nothing_to_do();
    }
    Done {
        ok: true,
        exit_code: Some(0),
        reason: reboot.then_some(Reason::RebootRequired),
        detail: None,
    }
}

pub fn run(job: &Job, policy: &Policy, sys: &impl Apply, log: &Path) -> Done {
    let ids = match order::check(job, policy, valid_winget_id) {
        Ok(ids) => ids,
        Err(refused) => return *refused,
    };
    match job.action {
        Action::Refresh => {
            // winget refreshes its list by itself when it is old; this only saves the wait, so its outcome does not count.
            let args = ["source", "update", "--name", "winget"];
            let _ = sys.winget(&args, Some(log));
            update_windows(sys, Scope::Search, log)
        }
        Action::UpgradeSecurity => update_windows(sys, Scope::Security, log),
        Action::UpgradeAll => update_windows(sys, Scope::All, log),
        Action::Install | Action::Remove => software(sys, job.action, &ids, log),
    }
}

#[cfg(windows)]
pub mod host {
    //! The real programs, found without the search path.
    use super::{io, Apply, Path, Scope, SCRIPT};
    use std::fs::File;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    pub struct Host;

    /// Writes into a file, not a pipe: if this program is stopped, the installer can finish its work.
    fn run(command: &mut Command, log: Option<&Path>) -> io::Result<Option<i32>> {
        let (out, err) = match log {
            Some(log) => {
                let out = File::options().append(true).create(true).open(log)?;
                (Stdio::from(out.try_clone()?), Stdio::from(out))
            }
            None => (Stdio::null(), Stdio::null()),
        };
        let status = command
            .stdin(Stdio::null())
            .stdout(out)
            .stderr(err)
            .creation_flags(CREATE_NO_WINDOW)
            .status()?;
        Ok(status.code())
    }

    fn missing(what: &str) -> io::Error {
        io::Error::new(io::ErrorKind::NotFound, what)
    }

    impl Apply for Host {
        fn winget(&self, args: &[&str], log: Option<&Path>) -> io::Result<Option<i32>> {
            // The system account has no alias for winget, so it is started from where Windows keeps its apps. Only Windows
            // itself can write there. For the same reason its runtime library has to be named.
            let apps = std::env::var_os("ProgramFiles")
                .map(|p| PathBuf::from(p).join("WindowsApps"))
                .ok_or_else(|| missing("ProgramFiles"))?;
            let names: Vec<String> = std::fs::read_dir(&apps)?
                .filter_map(|e| e.ok()?.file_name().into_string().ok())
                .collect();
            let names = || names.iter().map(String::as_str);
            let winget = super::newest(names(), "Microsoft.DesktopAppInstaller")
                .map(|d| apps.join(d).join("winget.exe"))
                .filter(|p| p.is_file())
                .ok_or_else(|| missing("winget"))?;
            let mut path = std::env::var_os("PATH").unwrap_or_default();
            if let Some(d) = super::newest(names(), "Microsoft.VCLibs.140.00.UWPDesktop") {
                path.push(";");
                path.push(apps.join(d));
            }
            run(Command::new(winget).args(args).env("PATH", path), log)
        }

        fn windows_update(&self, scope: Scope, log: &Path) -> io::Result<Option<i32>> {
            let root = std::env::var_os("SystemRoot").ok_or_else(|| missing("SystemRoot"))?;
            let program =
                PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
            run(
                Command::new(program)
                    .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
                    .env("PATCHWATCH_SCOPE", scope.name()),
                Some(log),
            )
        }
    }
}

/// The folder with the highest version among names like `Microsoft.DesktopAppInstaller_1.26.430.0_x64__8wekyb3d8bbwe`. The
/// end is the fingerprint of Microsoft's certificate.
#[cfg_attr(not(windows), allow(dead_code))]
fn newest<'a>(names: impl Iterator<Item = &'a str>, app: &str) -> Option<&'a str> {
    names
        .filter_map(|name| {
            let version = name
                .strip_prefix(app)?
                .strip_prefix('_')?
                .strip_suffix("_x64__8wekyb3d8bbwe")?;
            let version: Option<Vec<u32>> = version.split('.').map(|n| n.parse().ok()).collect();
            Some((version?, name))
        })
        .max()
        .map(|(_, name)| name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Exit codes by command and ID; notes what would have changed something.
    #[derive(Default)]
    struct Fake {
        codes: Vec<(&'static str, i32)>,
        no_winget: bool,
        update: i32,
        applied: RefCell<Vec<String>>,
    }

    impl Apply for Fake {
        fn winget(&self, args: &[&str], log: Option<&Path>) -> io::Result<Option<i32>> {
            if self.no_winget {
                return Err(io::ErrorKind::NotFound.into());
            }
            let line = args.join(" ");
            let hit = self.codes.iter().find(|(start, _)| line.starts_with(start));
            if log.is_some() {
                self.applied.borrow_mut().push(line.clone());
            } else {
                assert!(line.starts_with("show ") || line.starts_with("list "));
            }
            Ok(Some(hit.map_or(0, |(_, code)| *code)))
        }

        fn windows_update(&self, scope: Scope, _: &Path) -> io::Result<Option<i32>> {
            let line = format!("update {}", scope.name());
            self.applied.borrow_mut().push(line);
            Ok(Some(self.update))
        }
    }

    const ALL: [Action; 5] = [
        Action::Refresh,
        Action::UpgradeSecurity,
        Action::UpgradeAll,
        Action::Install,
        Action::Remove,
    ];

    fn go(action: Action, packages: &[&str], fake: &Fake) -> Done {
        let job = Job {
            id: 1,
            action,
            packages: packages.iter().map(|p| (*p).to_owned()).collect(),
        };
        let policy = Policy {
            allow: ALL.to_vec(),
            packages: None,
        };
        run(&job, &policy, fake, Path::new("log"))
    }

    #[test]
    fn software_is_installed_for_the_whole_machine_by_its_exact_id() {
        let f = Fake::default();
        let done = go(Action::Install, &["7zip.7zip"], &f);
        assert!(done.ok && done.reason.is_none());
        assert_eq!(
            f.applied.borrow()[..],
            ["install --id 7zip.7zip --exact --source winget --accept-source-agreements --disable-interactivity \
              --silent --scope machine --accept-package-agreements"]
        );
        let f = Fake::default();
        assert!(go(Action::Remove, &["7zip.7zip"], &f).ok);
        assert!(f.applied.borrow()[0].starts_with("uninstall --id 7zip.7zip --exact "));
    }

    #[test]
    fn nothing_changes_if_a_name_is_wrong_not_allowed_or_unknown() {
        for (packages, reason) in [
            (&["7zip.7zip", "--override"][..], Reason::InvalidPackage),
            (&["htop"], Reason::InvalidPackage),
            (&[], Reason::InvalidPackage),
            (&["7zip.7zip", "No.Such"], Reason::PackageNotFound),
        ] {
            let f = Fake {
                codes: vec![("show --id No.Such", NO_APPLICATIONS_FOUND)],
                ..Fake::default()
            };
            let done = go(Action::Install, packages, &f);
            assert_eq!((done.ok, done.reason), (false, Some(reason)));
            assert!(f.applied.borrow().is_empty());
        }
        let job = Job {
            id: 1,
            action: Action::Install,
            packages: vec!["7zip.7zip".into()],
        };
        let f = Fake::default();
        let refused = |allow, packages| {
            let policy = Policy { allow, packages };
            run(&job, &policy, &f, Path::new("log")).reason
        };
        assert_eq!(refused(vec![], None), Some(Reason::ActionNotAllowed));
        assert_eq!(
            refused(ALL.to_vec(), Some(vec!["Mozilla.Firefox".into()])),
            Some(Reason::PackageNotAllowed)
        );
        assert!(f.applied.borrow().is_empty());
    }

    #[test]
    fn exit_codes_of_winget_become_reasons() {
        let with = |code| {
            let f = Fake {
                codes: vec![("install --id A.B", code)],
                ..Fake::default()
            };
            let done = go(Action::Install, &["A.B", "C.D"], &f);
            let calls = f.applied.borrow().len();
            (done.ok, done.reason, calls)
        };
        assert_eq!(with(0), (true, None, 2));
        assert_eq!(with(ALREADY_INSTALLED), (true, None, 2));
        assert_eq!(
            with(REBOOT_TO_FINISH),
            (true, Some(Reason::RebootRequired), 2)
        );
        // The rest is not touched any more.
        assert_eq!(
            with(NO_APPLICABLE_INSTALLER),
            (false, Some(Reason::NoMachineInstaller), 1)
        );
        assert_eq!(with(1603), (false, Some(Reason::PackageFailed), 1));

        let f = Fake {
            codes: vec![("install", UPDATE_NOT_APPLICABLE)],
            ..Fake::default()
        };
        let done = go(Action::Install, &["A.B"], &f);
        assert_eq!((done.ok, done.reason), (true, Some(Reason::NothingToDo)));
    }

    #[test]
    fn without_winget_updates_of_windows_still_work() {
        let f = Fake {
            no_winget: true,
            ..Fake::default()
        };
        assert_eq!(
            go(Action::Install, &["A.B"], &f).reason,
            Some(Reason::WingetMissing)
        );
        assert!(go(Action::Refresh, &[], &f).ok && go(Action::UpgradeAll, &[], &f).ok);
        assert_eq!(f.applied.borrow()[..], ["update search", "update all"]);
    }

    #[test]
    fn updates_of_windows_and_their_outcome() {
        for (code, ok, reason) in [
            (0, true, None),
            (NOTHING_FOUND, true, Some(Reason::NothingToDo)),
            (REBOOT, true, Some(Reason::RebootRequired)),
            (1, false, None),
        ] {
            let f = Fake {
                update: code,
                ..Fake::default()
            };
            let done = go(Action::UpgradeSecurity, &[], &f);
            assert_eq!((done.ok, done.reason), (ok, reason));
            assert_eq!(f.applied.borrow()[..], ["update security"]);
        }
    }

    #[test]
    fn the_script_is_one_quoted_argument_and_never_restarts_the_host() {
        assert!(!SCRIPT.contains('"'));
        for word in ["Restart-Computer", "shutdown", "Invoke-Expression"] {
            assert!(!SCRIPT.contains(word), "{word}");
        }
    }

    #[test]
    fn the_newest_winget_of_microsoft_counts() {
        let names = [
            "Microsoft.DesktopAppInstaller_1.9.25200.0_x64__8wekyb3d8bbwe",
            "Microsoft.DesktopAppInstaller_1.26.430.0_x64__8wekyb3d8bbwe",
            "Microsoft.DesktopAppInstaller_1.99.0.0_neutral_split.scale-100_8wekyb3d8bbwe",
            "Microsoft.DesktopAppInstaller_9.0.0.0_x64__fremderanbiet",
            "Microsoft.DesktopAppInstallerX_9.0.0.0_x64__8wekyb3d8bbwe",
        ];
        assert_eq!(
            newest(names.into_iter(), "Microsoft.DesktopAppInstaller"),
            Some(names[1])
        );
        assert_eq!(newest(names.into_iter(), "Other"), None);
    }
}
