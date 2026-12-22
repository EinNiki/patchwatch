//! `patchwatch-agent-write`: the writing part of the agent, a program of its own.
//!
//! A host reports with `patchwatch-agent`, which cannot change anything and runs without privileges. Only where somebody
//! chose the write mode is this program installed as well. It runs as root, once a minute, and asks for a job: refresh the
//! package lists, install updates, install or remove packages. It knows no other commands, and what of that is allowed is
//! decided by `/etc/patchwatch/write.toml` on the host, not by the server.
mod apt;
mod job;
mod policy;

use patchwatch_agent::checks::defs::Trust;
use patchwatch_agent::cmd::{Runner, System};
use patchwatch_agent::config::{self, Config};
use patchwatch_agent::error::AgentError;
use patchwatch_agent::pkgstate::state_dir;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const USAGE: &str = "Verwendung: patchwatch-agent-write [sign-off] [--config PFAD]\n\
  (ohne Befehl)  einen Auftrag holen und ausführen (als root, STATE_DIRECTORY muss gesetzt sein)\n\
  sign-off       dem Server mitteilen, dass dieser Host keine Aufträge mehr annimmt\n\
  --config PFAD  Konfigurationsdatei des Agents (Standard: /etc/patchwatch/agent.toml)\n\
  --version      Version anzeigen\n\
Was erlaubt ist, steht in /etc/patchwatch/write.toml.";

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

fn run() -> Result<(), AgentError> {
    let mut config_path = PathBuf::from(config::DEFAULT_PATH);
    let mut sign_off = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "sign-off" => sign_off = true,
            "--config" => {
                config_path = args
                    .next()
                    .map(PathBuf::from)
                    .ok_or_else(|| AgentError::Config("--config braucht einen Pfad".into()))?;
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
    let cfg = Config::load(&config_path)?;
    if sign_off {
        return job::sign_off(&cfg, &cfg.resolve_token()?);
    }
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
    job::run(&cfg, &cfg.resolve_token()?, &policy, &dir, &Host)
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
