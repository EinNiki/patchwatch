//! Command line of the agent on Windows, called by two scheduled tasks (see `dist/install.ps1`).
use super::report;
use crate::config::Config;
use crate::error::AgentError;
use crate::{checkin, pkgstate, send};
use std::path::{Path, PathBuf};

const USAGE: &str = "Verwendung: patchwatch-agent [checkin] [--config PFAD] [--dry-run]\n\
  (ohne Befehl)  Report erfassen und senden\n\
  checkin        Server fragen, ob ein Report gewünscht ist; nur dann senden\n\
  --config PFAD  Konfigurationsdatei (Standard: agent.toml neben dem Programm)\n\
  --dry-run      Report als JSON ausgeben, nichts senden\n\
  --version      Version anzeigen";

pub fn run() -> Result<(), AgentError> {
    let mut config_path: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut checkin_mode = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" => {
                config_path = Some(
                    args.next()
                        .map(PathBuf::from)
                        .ok_or_else(|| AgentError::Config("--config braucht einen Pfad".into()))?,
                );
            }
            "--dry-run" => dry_run = true,
            "checkin" => checkin_mode = true,
            "--version" => {
                println!("patchwatch-agent {}", env!("CARGO_PKG_VERSION"));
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
    if dry_run && checkin_mode {
        return Err(AgentError::Config(
            "--dry-run gilt nicht für checkin".into(),
        ));
    }
    let path = match config_path {
        Some(path) => path,
        None => std::env::current_exe()
            .map_err(|e| AgentError::Config(e.to_string()))?
            .with_file_name("agent.toml"),
    };
    if dry_run {
        let report = report::build(&Config::load(&path)?)?;
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| AgentError::Collect(e.to_string()))?;
        println!("{json}");
        return Ok(());
    }
    let result = deliver(&path, checkin_mode);
    record(if checkin_mode { "checkin" } else { "report" }, &result);
    result
}

fn deliver(config: &Path, checkin_mode: bool) -> Result<(), AgentError> {
    let cfg = Config::load(config)?;
    if checkin_mode && !cfg.checkin_enabled {
        return Ok(());
    }
    let token = cfg.resolve_token()?;
    let state = pkgstate::state_dir();
    // The full software list only if it changed since the last transfer.
    let build = || {
        let mut report = report::build(&cfg)?;
        pkgstate::gate(state.as_deref(), &mut report);
        Ok(report)
    };
    if checkin_mode {
        return checkin::run_system(&cfg, &token, build).map(|_| ());
    }
    let reply = send::send(&cfg, &token, &build()?)?;
    pkgstate::delivered(state.as_deref(), &reply);
    Ok(())
}

/// Windows discards the output of scheduled tasks, so the last outcome goes to `state\last-<task>.txt` (best effort).
/// Error texts never contain the token.
fn record(task: &str, result: &Result<(), AgentError>) {
    let Some(dir) = pkgstate::state_dir() else {
        return;
    };
    let text = match result {
        Ok(()) => "ok".to_owned(),
        Err(e) => e.to_string(),
    };
    let _ = std::fs::write(dir.join(format!("last-{task}.txt")), format!("{text}\r\n"));
}
