//! Check-Modus (`patchwatch-agent checks`): führt die lokal definierten Plugins aus (`checks.d`) und sendet die
//! Ergebnisse an `POST /api/v1/agent/checks`. Der Server bewertet nur; er bestimmt nie, was ausgeführt wird.
//!
//! Der systemd-Timer startet den Modus minütlich; welche Checks fällig sind, entscheidet der Agent anhand von
//! `interval_secs` und der Zeitpunkte im `StateDirectory`. Ohne Definitionen wird nichts gesendet.
pub mod defs;
pub mod exec;

use crate::config::Config;
use crate::error::AgentError;
use defs::{Category, Check, Loaded};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SCHEMA_VERSION: u32 = 1;
const STATE_FILE: &str = "checks-state.json";
/// Toleranz für den Takt des Timers (Start einige Sekunden später als vor einer Minute).
const DUE_SLACK_SECS: i64 = 10;
/// Gleichzeitig laufende Plugins.
const WORKERS: usize = 4;

#[derive(Debug, Serialize, PartialEq)]
pub struct Defined {
    pub name: String,
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub category: Category,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_check_attempts: Option<u8>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct CheckResult {
    pub name: String,
    pub exit_code: Option<i32>,
    /// Rohausgabe (stdout, höchstens 16 KiB); der Server zerlegt sie mit demselben Parser.
    pub output: String,
    pub truncated: bool,
    pub timed_out: bool,
    pub duration_ms: u64,
    /// Startzeit (Unix-Sekunden, Uhr des Hosts).
    pub started_at: i64,
    /// `spawn_failed` oder `definition_invalid`; dann wurde nichts (bzw. nichts Gültiges) ausgeführt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Payload {
    pub schema_version: u32,
    pub agent_version: &'static str,
    pub defined: Vec<Defined>,
    pub results: Vec<CheckResult>,
}

/// Zuletzt ausgeführte Checks (Unix-Sekunden) und die zuletzt gemeldete Liste der Definitionen.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct State {
    #[serde(default)]
    pub last_run: BTreeMap<String, i64>,
    #[serde(default)]
    pub defined: BTreeSet<String>,
}

impl State {
    pub fn load(dir: Option<&Path>) -> Self {
        dir.and_then(|d| std::fs::read(d.join(STATE_FILE)).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Atomar schreiben (temporäre Datei, dann umbenennen); Fehler sind ohne Folgen (dann läuft alles beim nächsten Mal).
    pub fn save(&self, dir: Option<&Path>) {
        let Some(d) = dir else { return };
        let Ok(json) = serde_json::to_vec(self) else {
            return;
        };
        let tmp = d.join(format!("{STATE_FILE}.tmp"));
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, d.join(STATE_FILE));
        }
    }

    pub fn due(&self, c: &Check, now: i64) -> bool {
        self.last_run
            .get(&c.name)
            .is_none_or(|last| now - last >= c.interval_secs as i64 - DUE_SLACK_SECS || *last > now)
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Führt die fälligen Checks aus (`all` = alle, unabhängig vom Intervall) und baut die Nutzlast.
pub fn collect(loaded: &Loaded, state: &State, now: i64, all: bool) -> Payload {
    let due: Vec<&Check> = loaded
        .checks
        .iter()
        .filter(|c| all || state.due(c, now))
        .collect();
    let outcomes = run_parallel(&due);
    let mut results: Vec<CheckResult> = due
        .iter()
        .zip(outcomes)
        .map(|(c, o)| CheckResult {
            name: c.name.clone(),
            exit_code: o.exit_code,
            output: String::from_utf8_lossy(&o.output).into_owned(),
            truncated: o.truncated,
            timed_out: o.timed_out,
            duration_ms: o.duration_ms,
            started_at: now,
            error: o.spawn_error.as_ref().map(|_| "spawn_failed"),
        })
        .collect();
    // Unzulässige Definitionen: nie ausführen, aber als UNKNOWN mit Grund melden (so sieht man den Fehler in der UI).
    for (name, reason) in &loaded.invalid {
        if all || state.last_run.get(name).is_none_or(|t| now - t >= 300) {
            results.push(CheckResult {
                name: name.clone(),
                exit_code: Some(3),
                output: format!("UNKNOWN - Definition ungültig, nicht ausgeführt: {reason}"),
                truncated: false,
                timed_out: false,
                duration_ms: 0,
                started_at: now,
                error: Some("definition_invalid"),
            });
        }
    }
    let mut defined: Vec<Defined> = loaded
        .checks
        .iter()
        .map(|c| Defined {
            name: c.name.clone(),
            interval_secs: c.interval_secs,
            timeout_secs: c.timeout_secs,
            category: c.category,
            max_check_attempts: c.max_check_attempts,
        })
        .collect();
    defined.extend(loaded.invalid.iter().map(|(n, _)| Defined {
        name: n.clone(),
        interval_secs: 300,
        timeout_secs: 1,
        // Ungültige Definitionen haben keine verlässliche Kategorie; sie erscheinen als "Sonstiges".
        category: Category::Other,
        max_check_attempts: Some(1),
    }));
    Payload {
        schema_version: SCHEMA_VERSION,
        agent_version: env!("CARGO_PKG_VERSION"),
        defined,
        results,
    }
}

fn run_parallel(due: &[&Check]) -> Vec<exec::Outcome> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    let next = AtomicUsize::new(0);
    let slots: Mutex<Vec<Option<exec::Outcome>>> = Mutex::new(vec![None; due.len()]);
    std::thread::scope(|s| {
        for _ in 0..WORKERS.min(due.len()) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(c) = due.get(i) else { break };
                let o = exec::execute(&c.program, &c.args, Duration::from_secs(c.timeout_secs));
                if let Ok(mut v) = slots.lock() {
                    v[i] = Some(o);
                }
            });
        }
    });
    slots
        .into_inner()
        .unwrap_or_default()
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect()
}

/// Neuer Zustand nach erfolgreicher Übertragung.
pub fn advance(mut state: State, p: &Payload) -> State {
    for r in &p.results {
        state.last_run.insert(r.name.clone(), r.started_at);
    }
    state.defined = p.defined.iter().map(|d| d.name.clone()).collect();
    state.last_run.retain(|k, _| state.defined.contains(k));
    state
}

/// Lesbare Zusammenfassung für `--dry-run` (so, wie der Server die Ausgabe zerlegt).
pub fn describe(p: &Payload) -> String {
    let mut out = String::new();
    for r in &p.results {
        let parsed = nagios_plugin::parse_output(r.output.as_bytes());
        let state = if r.timed_out {
            nagios_plugin::State::Unknown
        } else {
            nagios_plugin::State::from_exit(r.exit_code)
        };
        out.push_str(&format!(
            "{}: {} ({} ms{}{}) {}\n",
            r.name,
            state,
            r.duration_ms,
            if r.timed_out {
                ", Zeitüberschreitung"
            } else {
                ""
            },
            if r.truncated {
                ", Ausgabe gekürzt"
            } else {
                ""
            },
            parsed.text
        ));
        for m in &parsed.perf {
            out.push_str(&format!(
                "    {} = {}{}\n",
                m.label,
                m.value.map_or("U".to_owned(), |v| v.to_string()),
                m.unit.as_str()
            ));
        }
    }
    if p.results.is_empty() {
        out.push_str("Keine Checks fällig.\n");
    }
    out
}

/// `patchwatch-agent checks [--dry-run] [--all]`.
pub fn run(cfg: &Config, dry_run: bool, all: bool) -> Result<(), AgentError> {
    let loaded = defs::load_dir(&cfg.checks_dir, &defs::Trust::system());
    for p in &loaded.problems {
        eprintln!("patchwatch-agent checks: {p}");
    }
    let dir = crate::pkgstate::state_dir();
    let state = State::load(dir.as_deref());
    let names: BTreeSet<String> = loaded
        .checks
        .iter()
        .map(|c| c.name.clone())
        .chain(loaded.invalid.iter().map(|(n, _)| n.clone()))
        .collect();
    let payload = collect(&loaded, &state, now_unix(), all || dry_run);
    if dry_run {
        print!("{}", describe(&payload));
        return Ok(());
    }
    // Nichts fällig und dieselben Definitionen wie zuletzt gemeldet: keine Verbindung zum Server.
    if payload.results.is_empty() && names == state.defined {
        return Ok(());
    }
    let token = cfg.resolve_token()?;
    crate::send::send_checks(cfg, &token, &payload)?;
    advance(state, &payload).save(dir.as_deref());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use defs::tests::{sandbox, script};

    fn check(name: &str, program: &Path, interval: u64) -> Check {
        Check {
            name: name.into(),
            program: program.into(),
            args: vec![],
            interval_secs: interval,
            timeout_secs: 5,
            category: Category::System,
            max_check_attempts: None,
        }
    }

    #[test]
    fn only_due_checks_run_and_invalid_ones_are_reported_not_executed() {
        let (d, _) = sandbox("collect");
        let ok = script(&d, "ok", "echo 'OK - gut | a=1s'");
        let marker = d.join("ran");
        let never = script(&d, "never", &format!("touch {}", marker.display()));
        let loaded = Loaded {
            checks: vec![check("a", &ok, 60), check("b", &ok, 300)],
            invalid: vec![("x".into(), "Plugin gehört nicht root".into())],
            problems: vec![],
        };
        let _ = never; // steht in keiner gültigen Definition und darf nie laufen
        let mut state = State::default();
        state.last_run.insert("b".into(), 1000);
        let p = collect(&loaded, &state, 1100, false);
        let names: Vec<&str> = p.results.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["a", "x"]);
        assert_eq!(p.results[0].exit_code, Some(0));
        assert_eq!(p.results[0].output, "OK - gut | a=1s\n");
        assert_eq!(p.results[1].exit_code, Some(3));
        assert_eq!(p.results[1].error, Some("definition_invalid"));
        assert!(!marker.exists());
        assert_eq!(p.defined.len(), 3);

        // Nach dem Senden: Zeitpunkte gemerkt, b nach 300 s wieder fällig (mit 10 s Toleranz).
        let s = advance(state, &p);
        assert_eq!(s.last_run["a"], 1100);
        assert!(s.due(&loaded.checks[1], 1290));
        assert!(!s.due(&loaded.checks[0], 1140));
        assert!(s.due(&loaded.checks[0], 1151));
        // Uhr zurückgestellt: sofort fällig statt nie.
        assert!(s.due(&loaded.checks[0], 500));
    }

    #[test]
    fn state_round_trips_and_forgets_removed_checks() {
        let (d, _) = sandbox("state");
        let mut s = State::default();
        s.last_run.insert("alt".into(), 5);
        let p = Payload {
            schema_version: 1,
            agent_version: "t",
            defined: vec![Defined {
                name: "neu".into(),
                interval_secs: 60,
                timeout_secs: 5,
                category: Category::Backup,
                max_check_attempts: None,
            }],
            results: vec![],
        };
        let s = advance(s, &p);
        s.save(Some(&d));
        let back = State::load(Some(&d));
        assert_eq!(back, s);
        assert!(back.last_run.is_empty());
        assert_eq!(back.defined, BTreeSet::from(["neu".to_owned()]));
        assert_eq!(State::load(None), State::default());
    }

    #[test]
    fn payload_contains_no_command_lines() {
        let (d, _) = sandbox("payload");
        let ok = script(&d, "ok", "echo OK");
        let mut c = check("a", &ok, 60);
        c.args = vec!["--password=geheim".into()];
        let loaded = Loaded {
            checks: vec![c],
            ..Loaded::default()
        };
        let p = collect(&loaded, &State::default(), 1, true);
        let json = serde_json::to_string(&p).unwrap();
        assert!(
            !json.contains("geheim") && !json.contains(&d.display().to_string()),
            "{json}"
        );
        assert!(describe(&p).contains("a: OK"));
    }
}
