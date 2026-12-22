#[cfg(unix)]
use patchwatch_agent::cli;
use patchwatch_agent::error::AgentError;
#[cfg(windows)]
use patchwatch_agent::windows::cli;
use std::process::ExitCode;

fn main() -> ExitCode {
    match cli::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // stderr landet bei systemd-Diensten im journald.
            if !matches!(e, AgentError::Exit(_)) {
                eprintln!("patchwatch-agent: {e}");
            }
            ExitCode::from(e.code())
        }
    }
}

#[cfg(all(test, unix))]
mod dist_tests {
    /// install.sh bettet die Units ein; sie dürfen nicht von agent/dist abweichen.
    #[test]
    fn install_script_embeds_unit_files() {
        let script = include_str!("../dist/install.sh");
        assert!(script.contains(include_str!("../dist/patchwatch-agent.service")));
        assert!(script.contains(include_str!("../dist/patchwatch-agent.timer")));
        assert!(script.contains(include_str!("../dist/patchwatch-agent-checkin.service")));
        assert!(script.contains(include_str!("../dist/patchwatch-agent-checkin.timer")));
        assert!(script.contains(include_str!("../dist/patchwatch-agent-checks.service")));
        assert!(script.contains(include_str!("../dist/patchwatch-agent-checks.timer")));
        assert!(script.contains(include_str!("../dist/patchwatch-agent-write.service")));
        assert!(script.contains(include_str!("../dist/patchwatch-agent-write.timer")));
        assert!(script.contains(include_str!("../dist/write.toml")));
        for plugin in [
            include_str!("../dist/plugins/check_pw_load"),
            include_str!("../dist/plugins/check_pw_mem"),
            include_str!("../dist/plugins/check_pw_disk"),
            include_str!("../dist/plugins/check_pw_file_age"),
            include_str!("../dist/checks.d/load.toml.example"),
            include_str!("../dist/checks.d/mem.toml.example"),
            include_str!("../dist/checks.d/disk-root.toml.example"),
            include_str!("../dist/checks.d/backup-stamp.toml.example"),
        ] {
            assert!(script.contains(plugin));
        }
        // Die Kopie im Wurzelverzeichnis (Download-Adresse im README) ist identisch.
        assert_eq!(script, include_str!("../../install.sh"));
    }
}
