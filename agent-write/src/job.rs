//! One run: hand over a result still waiting, ask the server for a job, run it, hand over its result.
//!
//! The state is written before anything starts and before anything is sent. A lost connection or a restart of the host
//! therefore neither runs a job twice nor hides how it ended.
use crate::order::{Done, Job, Reason};
use crate::policy::Policy;
use patchwatch_agent::config::Config;
use patchwatch_agent::error::AgentError;
use patchwatch_agent::send::http_agent;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// The end of the output says how it went; the beginning is package lists.
const MAX_OUTPUT: u64 = 64 * 1024;
const MAX_ANSWER: u64 = 32 * 1024;
const STATE: &str = "job.json";
const LOG: &str = "job.log";

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Outcome {
    id: i64,
    /// `None` while the job is running.
    ok: Option<bool>,
    exit_code: Option<i32>,
    reason: Option<Reason>,
    detail: Option<String>,
    output: String,
}

fn post(
    cfg: &Config,
    token: &str,
    path: &str,
    body: &impl Serialize,
) -> Result<String, AgentError> {
    let base = cfg.server_url.trim_end_matches('/');
    match http_agent(cfg)
        .post(&format!("{base}/api/v1/agent/patch/{path}"))
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(body)
    {
        Ok(mut r) => r
            .body_mut()
            .with_config()
            .limit(MAX_ANSWER)
            .read_to_string()
            .map_err(|e| AgentError::Network(e.to_string())),
        Err(ureq::Error::StatusCode(code)) => Err(AgentError::Rejected(code)),
        Err(e) => Err(AgentError::Network(e.to_string())),
    }
}

/// End of the output as a terminal would leave it: no control characters, of a progress bar only its last state.
fn tail(log: &Path) -> String {
    let mut bytes = Vec::new();
    // Nothing readable means no output, not a failed job.
    let _ = std::fs::File::open(log).and_then(|mut f| {
        let skip = f.metadata()?.len().saturating_sub(MAX_OUTPUT);
        f.seek(SeekFrom::Start(skip))?;
        f.take(MAX_OUTPUT).read_to_end(&mut bytes)
    });
    String::from_utf8_lossy(&bytes)
        .split_inclusive('\n')
        .map(|line| {
            let text = line.trim_end_matches(['\r', '\n']);
            &line[text.rfind('\r').map_or(0, |i| i + 1)..]
        })
        .flat_map(str::chars)
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect()
}

/// Replaces the state in one step: after a power cut there is the old or the new one, never half of it.
fn save(dir: &Path, outcome: &Outcome) -> Result<(), AgentError> {
    let new = dir.join(format!("{STATE}.new"));
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::File::create(&new)?;
        serde_json::to_writer(&mut f, outcome)?;
        f.sync_all()?;
        std::fs::rename(&new, dir.join(STATE))
    };
    write().map_err(|e| AgentError::Collect(format!("{}: {e}", new.display())))
}

fn forget(dir: &Path) {
    for name in [STATE, LOG] {
        let _ = std::fs::remove_file(dir.join(name));
    }
}

/// Sends the saved result, if there is one, and forgets it once the server has it or does not want it.
fn hand_over(cfg: &Config, token: &str, dir: &Path) -> Result<(), AgentError> {
    let Ok(text) = std::fs::read_to_string(dir.join(STATE)) else {
        return Ok(());
    };
    let Ok(mut outcome) = serde_json::from_str::<Outcome>(&text) else {
        eprintln!("patchwatch-agent-write: gespeichertes Ergebnis unlesbar, wird verworfen");
        forget(dir);
        return Ok(());
    };
    if outcome.ok.is_none() {
        outcome.ok = Some(false);
        outcome.reason = Some(Reason::Interrupted);
        outcome.output = tail(&dir.join(LOG));
    }
    deliver(cfg, token, dir, &outcome)
}

fn deliver(cfg: &Config, token: &str, dir: &Path, outcome: &Outcome) -> Result<(), AgentError> {
    match post(cfg, token, &format!("{}/result", outcome.id), outcome) {
        Ok(_) => {}
        // The server no longer knows the job, or has closed it.
        Err(AgentError::Rejected(code @ (400 | 404 | 409))) => {
            eprintln!("patchwatch-agent-write: Ergebnis nicht angenommen (HTTP {code})");
        }
        Err(e) => return Err(e),
    }
    forget(dir);
    Ok(())
}

/// Tells the server that this host no longer takes jobs.
pub fn sign_off(cfg: &Config, token: &str) -> Result<(), AgentError> {
    post(cfg, token, "next", &json!({ "allow": [] })).map(|_| ())
}

/// `execute` carries out the job and writes what the programs print into the file it is given.
pub fn run(
    cfg: &Config,
    token: &str,
    policy: &Policy,
    dir: &Path,
    execute: impl FnOnce(&Job, &Policy, &Path) -> Done,
) -> Result<(), AgentError> {
    let lock = std::fs::File::create(dir.join("lock"))
        .map_err(|e| AgentError::Collect(format!("{}: {e}", dir.display())))?;
    if lock.try_lock().is_err() {
        return Ok(()); // the run before is still at work
    }
    hand_over(cfg, token, dir)?;

    #[derive(Deserialize)]
    struct Answer {
        job: Option<Job>,
    }
    let answer = post(cfg, token, "next", &json!({ "allow": policy.allow }))?;
    let answer: Answer = serde_json::from_str(&answer)
        .map_err(|e| AgentError::Network(format!("Antwort nicht verstanden: {e}")))?;
    let Some(job) = answer.job else {
        return Ok(());
    };
    save(
        dir,
        &Outcome {
            id: job.id,
            ok: None,
            exit_code: None,
            reason: None,
            detail: None,
            output: String::new(),
        },
    )?;
    let log = dir.join(LOG);
    let _ = std::fs::remove_file(&log);
    println!(
        "Auftrag {}: {:?} {}",
        job.id,
        job.action,
        job.packages.join(" ")
    );
    let Done {
        ok,
        exit_code,
        reason,
        detail,
    } = execute(&job, policy, &log);
    println!(
        "Auftrag {}: {}",
        job.id,
        if ok { "fertig" } else { "fehlgeschlagen" }
    );
    let outcome = Outcome {
        id: job.id,
        ok: Some(ok),
        exit_code,
        reason,
        detail,
        output: tail(&log),
    };
    // Without room for the result it is still worth sending right away.
    if let Err(e) = save(dir, &outcome) {
        eprintln!("patchwatch-agent-write: {e}");
    }
    deliver(cfg, token, dir, &outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Action;
    use std::cell::RefCell;
    use std::io::Write;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    /// Answers the requests one after the other and notes path and body.
    fn mock(answers: Vec<(u16, &'static str)>) -> (Config, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cfg = Config::parse(&format!(
            "server_url = \"http://{}\"\ninsecure_http = true\ntimeout_secs = 5",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for (code, body) in answers {
                let (mut s, _) = listener.accept().unwrap();
                let mut data = Vec::new();
                let mut byte = [0u8; 1];
                while !data.ends_with(b"\r\n\r\n") {
                    s.read_exact(&mut byte).unwrap();
                    data.push(byte[0]);
                }
                let head = String::from_utf8(data).unwrap();
                let chunked = head.to_lowercase().contains("transfer-encoding: chunked");
                assert!(!chunked, "sent with a length");
                let len = head
                    .to_lowercase()
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                    .unwrap_or(0);
                let mut sent = vec![0u8; len];
                s.read_exact(&mut sent).unwrap();
                assert!(head.contains("Bearer tok") || head.contains("bearer tok"));
                let path = head.split(' ').nth(1).unwrap();
                let sent: serde_json::Value = serde_json::from_slice(&sent).unwrap();
                log.lock().unwrap().push(format!("{path} {sent}"));
                let _ = write!(
                    s,
                    "HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (cfg, seen)
    }

    struct Fake {
        dir: PathBuf,
        /// State of the job file while the job ran.
        during: RefCell<Vec<String>>,
    }

    impl Fake {
        fn execute(&self, job: &Job, _: &Policy, log: &Path) -> Done {
            let state = std::fs::read_to_string(self.dir.join(STATE)).unwrap();
            self.during.borrow_mut().push(state);
            let text = format!("  1%\r100%\r\x1b[1mran\x1b[0m {}\r\n", job.packages[0]);
            std::fs::write(log, text).unwrap();
            Done {
                ok: true,
                exit_code: Some(0),
                reason: None,
                detail: None,
            }
        }

        fn run(&self, cfg: &Config) -> Result<(), AgentError> {
            run(cfg, "tok", &policy(), &self.dir, |j, p, l| {
                self.execute(j, p, l)
            })
        }
    }

    fn fake(name: &str) -> Fake {
        let dir = std::env::temp_dir().join(format!("pw-job-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Fake {
            dir,
            during: RefCell::default(),
        }
    }

    fn policy() -> Policy {
        Policy {
            allow: vec![Action::Install],
            packages: None,
        }
    }

    const JOB: &str = r#"{"job":{"id":7,"action":"install","packages":["jq"]}}"#;

    #[test]
    fn a_job_runs_once_and_its_result_is_sent() {
        let (cfg, seen) = mock(vec![(200, JOB), (200, "{}")]);
        let f = fake("once");
        f.run(&cfg).unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0], r#"/api/v1/agent/patch/next {"allow":["install"]}"#);
        let (path, body) = seen[1].split_once(' ').unwrap();
        assert_eq!(path, "/api/v1/agent/patch/7/result");
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["exit_code"], 0);
        assert_eq!(v["output"], "[1mran[0m jq\n");
        // Known as running before it started, gone after the hand-over.
        assert!(f.during.borrow()[0].contains("\"ok\":null"));
        assert!(!f.dir.join(STATE).exists() && !f.dir.join(LOG).exists());
    }

    #[test]
    fn nothing_to_do_leaves_no_traces() {
        let (cfg, seen) = mock(vec![(200, r#"{"job":null}"#)]);
        let f = fake("idle");
        f.run(&cfg).unwrap();
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert!(f.during.borrow().is_empty() && !f.dir.join(STATE).exists());
    }

    #[test]
    fn a_result_that_did_not_arrive_comes_first_next_time_and_the_job_does_not_run_again() {
        let (cfg, seen) = mock(vec![
            (200, JOB),
            (503, ""),
            (200, "{}"),
            (200, r#"{"job":null}"#),
        ]);
        let f = fake("retry");
        assert!(f.run(&cfg).is_err());
        assert!(f.dir.join(STATE).exists());
        f.run(&cfg).unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen[1], seen[2], "the same result");
        assert!(seen[3].starts_with("/api/v1/agent/patch/next"));
        assert_eq!(f.during.borrow().len(), 1);
    }

    #[test]
    fn a_result_the_server_does_not_want_is_dropped() {
        let (cfg, _) = mock(vec![(200, JOB), (409, ""), (200, r#"{"job":null}"#)]);
        let f = fake("gone");
        f.run(&cfg).unwrap();
        assert!(!f.dir.join(STATE).exists());
        f.run(&cfg).unwrap();
    }

    #[test]
    fn an_interrupted_job_is_reported_as_failed_and_not_repeated() {
        let (cfg, seen) = mock(vec![(200, "{}"), (200, r#"{"job":null}"#)]);
        let f = fake("interrupted");
        std::fs::write(
            f.dir.join(STATE),
            r#"{"id":9,"ok":null,"exit_code":null,"reason":null,"detail":null,"output":""}"#,
        )
        .unwrap();
        std::fs::write(f.dir.join(LOG), "Setting up jq\n").unwrap();
        f.run(&cfg).unwrap();
        let seen = seen.lock().unwrap();
        assert!(seen[0].starts_with("/api/v1/agent/patch/9/result "));
        assert!(seen[0].contains(r#""ok":false"#) && seen[0].contains(r#""reason":"interrupted""#));
        assert!(seen[0].contains("Setting up jq"));
        assert!(f.during.borrow().is_empty());
    }

    #[test]
    fn without_a_saved_state_nothing_runs() {
        let (cfg, _) = mock(vec![(200, JOB)]);
        let f = fake("nostate");
        // Asked before the state can be written: a full or read-only disk must stop the job.
        std::fs::create_dir_all(f.dir.join(format!("{STATE}.new"))).unwrap();
        assert!(f.run(&cfg).is_err());
        assert!(f.during.borrow().is_empty());
    }

    #[test]
    fn a_second_run_at_the_same_time_does_nothing() {
        let (cfg, seen) = mock(vec![]);
        let f = fake("lock");
        let held = std::fs::File::create(f.dir.join("lock")).unwrap();
        held.lock().unwrap();
        f.run(&cfg).unwrap();
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn only_the_end_of_a_long_output_is_kept() {
        let f = fake("tail");
        let log = f.dir.join(LOG);
        std::fs::write(&log, format!("{}ü\tend\n", "ä".repeat(100_000))).unwrap();
        let t = tail(&log);
        assert!(t.len() <= MAX_OUTPUT as usize + 3 && t.ends_with("ü\tend\n"));
        assert_eq!(tail(&f.dir.join("none")), "");
    }

    #[test]
    fn signing_off_offers_no_action() {
        let (cfg, seen) = mock(vec![(200, r#"{"job":null}"#)]);
        sign_off(&cfg, "tok").unwrap();
        assert_eq!(
            seen.lock().unwrap()[0],
            r#"/api/v1/agent/patch/next {"allow":[]}"#
        );
    }
}
