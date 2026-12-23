//! `patchwatch-agent-write`: the writing part of the agent, a program of its own.
//!
//! A host reports with `patchwatch-agent`, which cannot change anything and runs without privileges. Only where somebody
//! chose the write mode is this program installed as well. It runs as root (on Windows as SYSTEM), once a minute, and asks
//! for a job: look for updates, install updates, install or remove software. It knows no other commands, and what of that is
//! allowed is decided by `write.toml` on the host, not by the server.
#[cfg(unix)]
mod apt;
mod job;
mod order;
mod policy;
// Also compiled for tests on Linux: everything except the calls into Windows itself is plain code.
#[cfg(any(windows, test))]
mod winget;

use patchwatch_agent::config::Config;
use patchwatch_agent::error::AgentError;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "Verwendung: patchwatch-agent-write [sign-off] [--config PFAD]\n\
  (ohne Befehl)  einen Auftrag holen und ausführen (als root bzw. SYSTEM)\n\
  sign-off       dem Server mitteilen, dass dieser Host keine Aufträge mehr annimmt\n\
  --config PFAD  Konfigurationsdatei des Agents (Standard: /etc/patchwatch/agent.toml, unter Windows neben dem Programm)\n\
  --version      Version anzeigen\n\
Was erlaubt ist, steht in write.toml (/etc/patchwatch, unter Windows neben dem Programm).";

#[cfg(unix)]
mod system {
    use super::*;
    use crate::{apt, policy};
    use patchwatch_agent::checks::defs::Trust;
    use patchwatch_agent::cmd::{Runner, System};
    use patchwatch_agent::pkgstate::state_dir;
    use std::fs::File;
    use std::path::Path;
    use std::process::{Command, Stdio};

    struct Host;

    impl Runner for Host {
        fn run(&self, prog: &str, args: &[&str]) -> Option<String> {
            System.run(prog, args)
        }
    }

    impl apt::Apply for Host {
        /// Writes into a file, not a pipe: if this program is stopped, apt can finish its work.
        fn apt_get(&self, args: &[&str], log: &Path) -> std::io::Result<Option<i32>> {
            let out = File::options().append(true).create(true).open(log)?;
            let status = Command::new("apt-get")
                .args(args)
                .env_clear()
                .env(
                    "PATH",
                    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                )
                .env("HOME", "/root")
                .env("LC_ALL", "C.UTF-8")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .env("APT_LISTCHANGES_FRONTEND", "none")
                // needrestart lists services instead of asking or restarting them on its own.
                .env("NEEDRESTART_MODE", "l")
                .current_dir("/")
                .stdin(Stdio::null())
                .stdout(out.try_clone()?)
                .stderr(out)
                .status()?;
            Ok(status.code())
        }
    }

    pub fn config_path() -> Result<PathBuf, AgentError> {
        Ok(patchwatch_agent::config::DEFAULT_PATH.into())
    }

    pub fn work(cfg: &Config) -> Result<(), AgentError> {
        let policy = policy::Policy::load(Path::new(policy::DEFAULT_PATH), &Trust::system())
            .map_err(AgentError::Config)?;
        let Some(policy) = policy else {
            return Ok(()); // not set up for writing: no network either
        };
        let dir = state_dir().ok_or_else(|| {
            AgentError::Config(
                "STATE_DIRECTORY fehlt (Start über patchwatch-agent-write.service)".into(),
            )
        })?;
        job::run(cfg, &cfg.resolve_token()?, &policy, &dir, |j, p, log| {
            apt::run(j, p, &Host, log)
        })
    }
}

#[cfg(windows)]
mod system {
    use super::*;
    use crate::{policy, winget};

    /// Everything lies next to the program (see `install.ps1`), where only administrators may write.
    fn beside(name: &str) -> Result<PathBuf, AgentError> {
        std::env::current_exe()
            .map(|exe| exe.with_file_name(name))
            .map_err(|e| AgentError::Config(e.to_string()))
    }

    pub fn config_path() -> Result<PathBuf, AgentError> {
        beside("agent.toml")
    }

    pub fn work(cfg: &Config) -> Result<(), AgentError> {
        let Some(policy) =
            policy::Policy::load(&beside("write.toml")?).map_err(AgentError::Config)?
        else {
            return Ok(());
        };
        // Not the folder of the reading agent: its account could plant links there that this program would follow.
        let dir = beside("write-state")?;
        let result = cfg.resolve_token().and_then(|token| {
            job::run(cfg, &token, &policy, &dir, |j, p, log| {
                winget::run(j, p, &winget::host::Host, log)
            })
        });
        // Windows discards the output of scheduled tasks. Best effort; error texts never contain the token.
        let text = match &result {
            Ok(()) => "ok".to_owned(),
            Err(e) => e.to_string(),
        };
        let _ = std::fs::write(dir.join("last-run.txt"), format!("{text}\r\n"));
        result
    }
}

fn run() -> Result<(), AgentError> {
    let mut config_path = None;
    let mut sign_off = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "sign-off" => sign_off = true,
            "--config" => {
                config_path = Some(
                    args.next()
                        .map(PathBuf::from)
                        .ok_or_else(|| AgentError::Config("--config braucht einen Pfad".into()))?,
                );
            }
            "--version" => {
                println!("patchwatch-agent-write {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => {
                return Err(AgentError::Config(format!(
                    "unbekannte Option {other}\n{USAGE}"
                )))
            }
        }
    }
    let cfg = Config::load(&config_path.map_or_else(system::config_path, Ok)?)?;
    if sign_off {
        return job::sign_off(&cfg, &cfg.resolve_token()?);
    }
    system::work(&cfg)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("patchwatch-agent-write: {e}");
            ExitCode::from(e.code())
        }
    }
}
