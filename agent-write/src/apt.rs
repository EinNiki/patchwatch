//! Turns a job into calls of apt. The programs and every option are fixed here; from the server come only the action and
//! package names, and those have to exist under exactly that name in the apt sources of this host.
use crate::policy::{Action, Policy};
use debversion::valid_package;
use patchwatch_agent::cmd::Runner;
use patchwatch_agent::collect::updates::{self, parse_apt_simulation, Kind};
use serde::{Deserialize, Serialize};
use std::path::Path;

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

/// Runs `apt-get` with these arguments and appends its output to `log`. `None`: ended by a signal.
pub trait Apply {
    fn apt_get(&self, args: &[&str], log: &Path) -> std::io::Result<Option<i32>>;
}

/// Does `apt-cache policy` know an installable package of exactly this name? It treats some names as a pattern and then
/// lists other packages.
fn has_candidate(policy_output: &str, name: &str) -> bool {
    policy_output
        .lines()
        .skip_while(|l| l.strip_suffix(':') != Some(name))
        .skip(1)
        .take_while(|l| l.starts_with(' '))
        .find_map(|l| l.trim().strip_prefix("Candidate:"))
        .is_some_and(|v| v.trim() != "(none)")
}

/// Keeps configuration files somebody changed, asks nothing, and waits a minute if another apt is running.
const OPTIONS: [&str; 10] = [
    "-y",
    "-q",
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
    "-o",
    "Dpkg::Use-Pty=0",
    "-o",
    "DPkg::Lock::Timeout=60",
];

fn refuse(reason: Reason, detail: Option<&str>) -> Done {
    Done {
        ok: false,
        exit_code: None,
        reason: Some(reason),
        detail: detail.map(str::to_owned),
    }
}

fn nothing_to_do() -> Done {
    Done {
        ok: true,
        exit_code: None,
        reason: Some(Reason::NothingToDo),
        detail: None,
    }
}

fn apply(sys: &impl Apply, log: &Path, command: &[&str], packages: &[&str]) -> Done {
    let mut args = OPTIONS.to_vec();
    args.extend(command);
    if !packages.is_empty() {
        args.push("--");
        args.extend(packages);
    }
    match sys.apt_get(&args, log) {
        Ok(exit_code) => Done {
            ok: exit_code == Some(0),
            exit_code,
            reason: None,
            detail: None,
        },
        Err(e) => refuse(Reason::StartFailed, Some(&e.to_string())),
    }
}

pub fn run<S: Runner + Apply>(job: &Job, policy: &Policy, sys: &S, log: &Path) -> Done {
    if !policy.allows(job.action) {
        return refuse(Reason::ActionNotAllowed, None);
    }
    let names: Vec<&str> = job.packages.iter().map(String::as_str).collect();
    if matches!(job.action, Action::Install | Action::Remove) {
        if names.is_empty() || names.len() > MAX_PACKAGES {
            return refuse(Reason::InvalidPackage, None);
        }
        for name in &names {
            if !valid_package(name) {
                return refuse(Reason::InvalidPackage, Some(name));
            }
            if !policy.allows_package(name) {
                return refuse(Reason::PackageNotAllowed, Some(name));
            }
        }
    }
    // One unreachable source must not hold back the others: apt then works with the lists it has.
    if matches!(
        job.action,
        Action::Install | Action::UpgradeSecurity | Action::UpgradeAll
    ) {
        apply(sys, log, &["update"], &[]);
    }
    match job.action {
        Action::Refresh => apply(sys, log, &["update"], &[]),
        // `upgrade` holds back what could only be updated by removing something.
        Action::UpgradeAll => apply(
            sys,
            log,
            &["upgrade", "--with-new-pkgs", "--no-remove"],
            &[],
        ),
        Action::UpgradeSecurity => {
            let updates = updates::collect(sys);
            let security: Vec<&str> = updates
                .iter()
                .flat_map(|u| &u.items)
                .filter(|i| i.security && i.kind == Kind::Upgrade)
                .map(|i| i.name.as_str())
                .collect();
            if updates.is_none() {
                // Usually unmet dependencies; `check` writes into the log which ones.
                let check = apply(sys, log, &["check"], &[]);
                return if check.ok {
                    refuse(Reason::StartFailed, None)
                } else {
                    check
                };
            }
            if security.is_empty() {
                return nothing_to_do();
            }
            let with = |command, names: &[&str]| {
                let args: Vec<&str> = [command, "--"].iter().chain(names).copied().collect();
                sys.run("apt-mark", &args)
            };
            let auto = with("showauto", &security).unwrap_or_default();
            let done = apply(
                sys,
                log,
                &["install", "--only-upgrade", "--no-remove"],
                &security,
            );
            // Named on the command line, apt counts them as installed by hand; `autoremove` would never touch them again.
            let auto: Vec<&str> = auto.lines().collect();
            if !auto.is_empty() {
                with("auto", &auto);
            }
            done
        }
        Action::Install => {
            for name in &names {
                let known = sys.run("apt-cache", &["policy", "--", name]);
                if !known.is_some_and(|out| has_candidate(&out, name)) {
                    return refuse(Reason::PackageNotFound, Some(name));
                }
            }
            apply(sys, log, &["install", "--no-remove"], &names)
        }
        Action::Remove => {
            let mut args = vec!["-s", "-o", "Debug::NoLocking=1", "remove", "--"];
            args.extend(&names);
            let Some(out) = sys.run("apt-get", &args) else {
                return refuse(Reason::PackageNotFound, None);
            };
            let gone = parse_apt_simulation(&out).items;
            let others: Vec<&str> = gone
                .iter()
                .map(|i| i.name.as_str())
                .filter(|n| !names.contains(n))
                .collect();
            if !others.is_empty() {
                return refuse(Reason::WouldRemoveOthers, Some(&others.join(", ")));
            }
            if gone.is_empty() {
                return nothing_to_do();
            }
            apply(sys, log, &["remove"], &names)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const JQ: &str = "jq:\n  Installed: (none)\n  Candidate: 1.7.1-6+deb13u4\n  Version table:\n";

    #[test]
    fn a_candidate_counts_only_under_the_exact_name() {
        assert!(has_candidate(JQ, "jq"));
        assert!(!has_candidate("", "jq"));
        assert!(!has_candidate(
            "mail-transport-agent:\n  Installed: (none)\n  Candidate: (none)\n",
            "mail-transport-agent"
        ));
        // "j." is a pattern for apt and lists others.
        assert!(!has_candidate(
            &format!("ruby-j:\n  Candidate: 1\n{JQ}"),
            "j."
        ));
        let mixed = format!(
            "jq:\n  Installed: (none)\n  Candidate: (none)\n{}",
            JQ.replace("jq:", "jqx:")
        );
        assert!(!has_candidate(&mixed, "jq"), "the candidate belongs to jqx");
    }

    /// Answers queries from fixed texts and notes every change.
    #[derive(Default)]
    struct Fake {
        simulation: String,
        code: Option<i32>,
        fail_update: bool,
        /// Unmet dependencies: apt cannot even simulate.
        broken: bool,
        applied: RefCell<Vec<String>>,
    }

    impl Runner for Fake {
        fn run(&self, prog: &str, args: &[&str]) -> Option<String> {
            match (prog, args) {
                ("apt-cache", ["policy", "--", name]) => Some(if *name == "nosuch" {
                    String::new()
                } else {
                    JQ.replace("jq", name)
                }),
                ("apt-get", ["-s", ..]) => (!self.broken).then(|| self.simulation.clone()),
                ("apt-mark", ["showauto", "--", ..]) => Some("libssl3t64\n".into()),
                ("apt-mark", ["auto", "--", names @ ..]) => {
                    let line = format!("apt-mark auto {}", names.join(" "));
                    self.applied.borrow_mut().push(line);
                    Some(String::new())
                }
                _ => panic!("unexpected: {prog} {args:?}"),
            }
        }
    }

    impl Apply for Fake {
        fn apt_get(&self, args: &[&str], _: &Path) -> std::io::Result<Option<i32>> {
            self.applied.borrow_mut().push(args.join(" "));
            if args.contains(&"update") && self.fail_update || args.contains(&"check") {
                return Ok(Some(100));
            }
            Ok(self.code)
        }
    }

    const ALL: [Action; 5] = [
        Action::Refresh,
        Action::UpgradeSecurity,
        Action::UpgradeAll,
        Action::Install,
        Action::Remove,
    ];

    fn go(action: Action, packages: &[&str], policy: &Policy, fake: &Fake) -> Done {
        let job = Job {
            id: 1,
            action,
            packages: packages.iter().map(|p| (*p).to_owned()).collect(),
        };
        run(&job, policy, fake, Path::new("/dev/null"))
    }

    fn all() -> Policy {
        Policy {
            allow: ALL.to_vec(),
            packages: None,
        }
    }

    fn fake(simulation: &str) -> Fake {
        Fake {
            simulation: simulation.into(),
            code: Some(0),
            ..Fake::default()
        }
    }

    const OPTS: &str = "-y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o Dpkg::Use-Pty=0 -o DPkg::Lock::Timeout=60";

    #[test]
    fn install_refreshes_the_lists_and_never_removes() {
        let f = fake("");
        let d = go(Action::Install, &["jq", "g++"], &all(), &f);
        assert!(d.ok && d.exit_code == Some(0) && d.reason.is_none());
        assert_eq!(
            *f.applied.borrow(),
            [
                format!("{OPTS} update"),
                format!("{OPTS} install --no-remove -- jq g++")
            ]
        );
    }

    #[test]
    fn a_failing_source_does_not_stop_the_installation_but_a_refresh() {
        let f = Fake {
            fail_update: true,
            ..fake("")
        };
        assert!(go(Action::Install, &["jq"], &all(), &f).ok);
        let d = go(Action::Refresh, &[], &all(), &f);
        assert!(!d.ok && d.exit_code == Some(100));
    }

    #[test]
    fn refused_jobs_change_nothing() {
        let f = fake("");
        let none = Policy::default();
        for a in ALL {
            assert_eq!(
                go(a, &["jq"], &none, &f).reason,
                Some(Reason::ActionNotAllowed)
            );
        }
        let only_jq = Policy {
            packages: Some(vec!["jq".into()]),
            ..all()
        };
        let d = go(Action::Install, &["jq", "nginx"], &only_jq, &f);
        assert_eq!(
            (d.ok, d.reason, d.detail.as_deref()),
            (false, Some(Reason::PackageNotAllowed), Some("nginx"))
        );
        let d = go(Action::Install, &["jq", "-y"], &all(), &f);
        assert_eq!(d.reason, Some(Reason::InvalidPackage));
        assert_eq!(
            go(Action::Install, &[], &all(), &f).reason,
            Some(Reason::InvalidPackage)
        );
        let many = vec!["jq"; MAX_PACKAGES + 1];
        assert_eq!(
            go(Action::Remove, &many, &all(), &f).reason,
            Some(Reason::InvalidPackage)
        );
        assert!(f.applied.borrow().is_empty());
    }

    #[test]
    fn an_unknown_package_is_reported_by_name() {
        let f = fake("");
        let d = go(Action::Install, &["jq", "nosuch"], &all(), &f);
        assert_eq!(
            (d.reason, d.detail.as_deref()),
            (Some(Reason::PackageNotFound), Some("nosuch"))
        );
        assert_eq!(*f.applied.borrow(), [format!("{OPTS} update")]);
    }

    #[test]
    fn security_updates_take_only_the_packages_from_security_sources() {
        let sim = include_str!("../../agent/tests/fixtures/apt-sim.ubuntu-24.04");
        let f = fake(sim);
        assert!(go(Action::UpgradeSecurity, &[], &all(), &f).ok);
        assert_eq!(
            f.applied.borrow()[1],
            format!("{OPTS} install --only-upgrade --no-remove -- esm-tool libssl3t64 openssl")
        );
        assert_eq!(
            f.applied.borrow()[2..],
            ["apt-mark auto libssl3t64"],
            "a dependency stays one, so that autoremove can still clean it up"
        );
        let f = fake("Inst vim [1] (2 Debian:13/stable [amd64])\n");
        let d = go(Action::UpgradeSecurity, &[], &all(), &f);
        assert_eq!((d.ok, d.reason), (true, Some(Reason::NothingToDo)));
        assert_eq!(f.applied.borrow().len(), 1);
    }

    #[test]
    fn broken_dependencies_are_shown_in_the_output() {
        let f = Fake {
            broken: true,
            ..fake("")
        };
        let d = go(Action::UpgradeSecurity, &[], &all(), &f);
        assert_eq!((d.ok, d.exit_code, d.reason), (false, Some(100), None));
        assert_eq!(f.applied.borrow()[1..], [format!("{OPTS} check")]);
    }

    #[test]
    fn all_updates_leave_out_what_would_remove_something() {
        let f = fake("");
        assert!(go(Action::UpgradeAll, &[], &all(), &f).ok);
        assert_eq!(
            f.applied.borrow()[1],
            format!("{OPTS} upgrade --with-new-pkgs --no-remove")
        );
    }

    #[test]
    fn removing_never_takes_other_packages_along() {
        let f = fake("Remv jq [1.7]\nRemv libjq1 [1.7]\n");
        let d = go(Action::Remove, &["libjq1"], &all(), &f);
        assert_eq!(
            (d.ok, d.reason, d.detail.as_deref()),
            (false, Some(Reason::WouldRemoveOthers), Some("jq"))
        );
        assert!(f.applied.borrow().is_empty());
        assert!(go(Action::Remove, &["libjq1", "jq"], &all(), &f).ok);
        assert_eq!(*f.applied.borrow(), [format!("{OPTS} remove -- libjq1 jq")]);
        let d = go(Action::Remove, &["jq"], &all(), &fake("0 to remove"));
        assert_eq!((d.ok, d.reason), (true, Some(Reason::NothingToDo)));
    }

    #[test]
    fn failure_and_signal_are_not_success() {
        let f = Fake {
            code: Some(100),
            ..fake("")
        };
        assert!(!go(Action::Install, &["jq"], &all(), &f).ok);
        let f = Fake {
            code: None,
            ..fake("")
        };
        assert!(!go(Action::UpgradeAll, &[], &all(), &f).ok);
    }
}
