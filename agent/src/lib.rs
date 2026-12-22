//! The reading part of the agent. Nothing in here changes the system; everything that does lives in the separate program
//! `patchwatch-agent-write` (`agent-write/`), which reuses the configuration, the token and the HTTP client from here.
pub mod checkin;
#[cfg(unix)]
pub mod checks;
#[cfg(unix)]
pub mod cli;
pub mod cmd;
pub mod collect;
pub mod config;
#[cfg(unix)]
pub mod docker_client;
pub mod error;
pub mod pkgstate;
pub mod report;
pub mod send;
#[cfg(unix)]
pub mod setcmd;
pub mod sha256;
#[cfg(unix)]
pub mod status;
#[cfg(unix)]
pub mod token;
// Also compiled for tests on Linux: everything except the calls into Windows itself is plain code.
#[cfg(any(windows, test))]
pub mod windows;
