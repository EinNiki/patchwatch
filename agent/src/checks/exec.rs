//! Führt ein Plugin aus: ohne Shell, mit geleerter Umgebung, in einer eigenen Prozessgruppe, mit hartem Timeout und
//! begrenzter Ausgabe.
//!
//! Ablauf beim Timeout: SIGTERM an die ganze Prozessgruppe, nach einer Sekunde SIGKILL. Auch nach einem normalen Ende
//! bekommt die Gruppe SIGKILL, damit kein Hintergrundprozess des Plugins weiterläuft oder die Ausgabe offen hält.
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Größte gelesene Ausgabe (stdout) je Lauf; der Server liest ohnehin nicht mehr.
pub const MAX_OUTPUT: usize = nagios_plugin::MAX_INPUT;
/// Feste, minimale Umgebung des Plugins (keine Variablen des Agents, kein Token, kein `CREDENTIALS_DIRECTORY`).
const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const TERM_GRACE: Duration = Duration::from_secs(1);

const SIGKILL: i32 = 9;
const SIGTERM: i32 = 15;

extern "C" {
    // POSIX kill(2); ein negativer pid-Wert adressiert die Prozessgruppe. Signatur aus <signal.h> (pid_t = i32 unter Linux).
    fn kill(pid: i32, sig: i32) -> i32;
}

/// Signal an die Prozessgruppe `pgid`. Nie an Gruppe 0/1 (das wäre die eigene bzw. alle Prozesse).
fn kill_group(pgid: u32, sig: i32) {
    if let Ok(p) = i32::try_from(pgid) {
        if p > 1 {
            // SAFETY: reiner Systemaufruf ohne Zeiger; ein Fehler (ESRCH: Gruppe schon leer) ist hier ohne Bedeutung.
            unsafe {
                kill(-p, sig);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    /// Exit-Code; `None` bei Timeout, Signal oder Startfehler.
    pub exit_code: Option<i32>,
    pub output: Vec<u8>,
    pub truncated: bool,
    pub timed_out: bool,
    pub duration_ms: u64,
    /// Start fehlgeschlagen (z. B. Datei verschwunden); kurzer Grund ohne Pfad-Inhalte.
    pub spawn_error: Option<String>,
}

pub fn execute(program: &Path, args: &[String], timeout: Duration) -> Outcome {
    let started = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    // ETXTBSY ("Text file busy"): das Plugin wird gerade geschrieben (Paket-Update) oder ein paralleler fork hält die
    // Schreibseite kurz offen. Kurz warten und erneut versuchen, statt UNKNOWN zu melden.
    let mut spawned = cmd.spawn();
    for _ in 0..5 {
        match &spawned {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(50));
                spawned = cmd.spawn();
            }
            _ => break,
        }
    }
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            return Outcome {
                spawn_error: Some(e.kind().to_string()),
                duration_ms: started.elapsed().as_millis() as u64,
                ..Outcome::default()
            }
        }
    };
    let pgid = child.id();
    let (tx, rx) = mpsc::channel();
    if let Some(mut out) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut truncated = false;
            // Über der Grenze weiterlesen und verwerfen, damit das Plugin nicht an einer vollen Pipe hängt.
            loop {
                match out.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let room = MAX_OUTPUT.saturating_sub(buf.len());
                        truncated |= n > room;
                        buf.extend_from_slice(&chunk[..n.min(room)]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            let _ = tx.send((buf, truncated));
        });
    }
    let deadline = started + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => {}
            Err(_) => break None,
        }
        if Instant::now() >= deadline {
            timed_out = true;
            kill_group(pgid, SIGTERM);
            let grace = Instant::now() + TERM_GRACE;
            while Instant::now() < grace {
                if let Ok(Some(_)) = child.try_wait() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            kill_group(pgid, SIGKILL);
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // Reste der Gruppe beenden (Hintergrundprozesse, die stdout offen halten würden).
    kill_group(pgid, SIGKILL);
    let (output, truncated) = rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    Outcome {
        exit_code: if timed_out {
            None
        } else {
            status.and_then(|s| s.code())
        },
        output,
        truncated,
        timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
        spawn_error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::defs::tests::{sandbox, script};

    fn run(body: &str, args: &[&str], timeout_ms: u64) -> Outcome {
        // Tests laufen parallel: jeder Aufruf bekommt ein eigenes Verzeichnis.
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (d, _) = sandbox(&format!("exec-{n}"));
        let p = script(&d, "plugin", body);
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        execute(&p, &args, Duration::from_millis(timeout_ms))
    }

    #[test]
    fn exit_codes_and_output_are_captured() {
        for code in 0..=4 {
            let o = run(&format!("echo 'X {code} | a=1'; exit {code}"), &[], 5000);
            assert_eq!(o.exit_code, Some(code));
            assert_eq!(o.output, format!("X {code} | a=1\n").into_bytes());
            assert!(!o.timed_out && !o.truncated);
        }
    }

    #[test]
    fn arguments_are_passed_literally_without_a_shell() {
        let o = run(
            "printf '%s|' \"$@\"",
            &["a b", "; touch /tmp/pw-pwned", "$(id)", "*"],
            5000,
        );
        assert_eq!(
            String::from_utf8(o.output).unwrap(),
            "a b|; touch /tmp/pw-pwned|$(id)|*|"
        );
    }

    #[test]
    fn environment_is_cleared() {
        std::env::set_var("PW_TEST_SECRET_ENV", "geheim");
        let o = run("env", &[], 5000);
        let env = String::from_utf8(o.output).unwrap();
        assert!(!env.contains("geheim"), "{env}");
        assert!(!env.contains("CREDENTIALS_DIRECTORY"));
        assert!(env.contains("LC_ALL=C") && env.contains("PATH=/usr/local/sbin"));
    }

    #[test]
    fn timeout_kills_the_whole_process_group() {
        let start = Instant::now();
        // Der Kindprozess (sleep) gehört zur Gruppe und muss mit beendet werden.
        let o = run("trap '' TERM; sleep 30 & sleep 30; wait", &[], 500);
        assert!(o.timed_out);
        assert_eq!(o.exit_code, None);
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn background_processes_do_not_block_the_agent() {
        let start = Instant::now();
        let o = run("sleep 30 & echo 'OK - fertig'; exit 0", &[], 10_000);
        assert_eq!(o.exit_code, Some(0));
        assert_eq!(o.output, b"OK - fertig\n");
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn output_is_limited_and_endless_output_ends_at_the_timeout() {
        let o = run("head -c 100000 /dev/zero | tr '\\0' x; exit 0", &[], 5000);
        assert_eq!(o.exit_code, Some(0));
        assert!(o.truncated);
        assert_eq!(o.output.len(), MAX_OUTPUT);

        let start = Instant::now();
        let o = run("yes", &[], 700);
        assert!(o.timed_out && o.truncated);
        assert_eq!(o.output.len(), MAX_OUTPUT);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn missing_program_is_a_spawn_error() {
        let o = execute(
            Path::new("/nonexistent/pw-plugin"),
            &[],
            Duration::from_secs(1),
        );
        assert!(o.spawn_error.is_some());
        assert_eq!(o.exit_code, None);
    }
}
