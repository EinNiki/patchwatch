//! Annahme von Ergebnissen: vom Agent (`POST /api/v1/agent/checks`, Host-Token) und von Skripten ohne Agent
//! (`POST /api/v1/passive`, Token genau eines passiven Services).
//!
//! Der Agent meldet die Liste seiner lokalen Definitionen (`defined`) und die Ergebnisse. Der Server legt daraus Services
//! an, blendet nicht mehr gemeldete aus (ohne Daten zu löschen) und bewertet. Die Antwort enthält nichts, was der Agent
//! ausführen könnte.
use super::settings::Settings;
use super::store::{self, Incoming, Source};
use chrono::{DateTime, Duration, Utc};
use nagios_plugin::State;
use serde::Deserialize;
use sqlx::PgPool;
use std::collections::HashSet;

pub const MAX_DEFINED: usize = 64;
/// Rohausgabe je Ergebnis: der Agent liest höchstens 16 KiB; nach der UTF-8-Ersetzung ungültiger Bytes kann der Text
/// bis zu dreimal so lang werden.
pub const MAX_OUTPUT_BYTES: usize = 3 * nagios_plugin::MAX_INPUT;
/// Ein vom Agent gemeldeter Zeitpunkt darf so weit zurückliegen (sonst gilt die Empfangszeit).
const MAX_AGE: Duration = Duration::minutes(15);

pub fn valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Debug, Deserialize)]
pub struct Defined {
    pub name: String,
    pub interval_secs: i64,
    pub category: String,
    #[serde(default)]
    pub max_check_attempts: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct AgentResult {
    pub name: String,
    pub exit_code: Option<i64>,
    #[serde(default)]
    pub output: String,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub duration_ms: i64,
    #[serde(default)]
    pub started_at: i64,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AgentPayload {
    pub schema_version: u32,
    pub defined: Vec<Defined>,
    pub results: Vec<AgentResult>,
}

/// Prüft die Nutzlast des Agents; Meldung auf Deutsch, ohne Inhalte zu wiederholen.
pub fn validate(p: &AgentPayload) -> Result<(), String> {
    if p.schema_version != 1 {
        return Err("schema_version: nur 1".into());
    }
    if p.defined.len() > MAX_DEFINED || p.results.len() > MAX_DEFINED {
        return Err(format!("höchstens {MAX_DEFINED} Checks"));
    }
    let mut names = HashSet::new();
    for d in &p.defined {
        if !valid_name(&d.name) || !names.insert(d.name.as_str()) {
            return Err("defined: ungültiger oder doppelter Name".into());
        }
        if !(30..=86_400).contains(&d.interval_secs) {
            return Err("defined: interval_secs 30 bis 86400".into());
        }
        if !matches!(d.category.as_str(), "system" | "backup" | "other") {
            return Err("defined: category system, backup oder other".into());
        }
        if d.max_check_attempts.is_some_and(|n| !(1..=10).contains(&n)) {
            return Err("defined: max_check_attempts 1 bis 10".into());
        }
    }
    let mut seen = HashSet::new();
    for r in &p.results {
        if !names.contains(r.name.as_str()) || !seen.insert(r.name.as_str()) {
            return Err("results: Name fehlt in defined oder ist doppelt".into());
        }
        if r.output.len() > MAX_OUTPUT_BYTES {
            return Err("results: Ausgabe zu lang".into());
        }
        if r.exit_code.is_some_and(|c| !(-1..=255).contains(&c)) {
            return Err("results: exit_code 0 bis 255".into());
        }
    }
    Ok(())
}

/// Zustand und Text eines Agent-Ergebnisses.
pub fn incoming(r: &AgentResult, now: DateTime<Utc>) -> Incoming {
    let at = DateTime::from_timestamp(r.started_at, 0)
        .filter(|t| *t <= now && *t >= now - MAX_AGE)
        .unwrap_or(now);
    let mut inc = Incoming::from_output(
        State::from_exit(r.exit_code.and_then(|c| i32::try_from(c).ok())),
        r.output.as_bytes(),
        at,
        Source::Agent,
    );
    if r.timed_out {
        inc.state = State::Unknown;
        inc.text = format!(
            "UNKNOWN - Zeitüberschreitung nach {:.0} s, Plugin beendet",
            r.duration_ms as f64 / 1000.0
        );
    } else if r.error.as_deref() == Some("spawn_failed") {
        inc.state = State::Unknown;
        inc.text = "UNKNOWN - Plugin konnte nicht gestartet werden".to_owned();
    } else if r.error.as_deref() == Some("definition_invalid") {
        inc.state = State::Unknown;
    }
    if r.truncated && !inc.long_text.ends_with("[Ausgabe gekürzt]") {
        if !inc.long_text.is_empty() {
            inc.long_text.push('\n');
        }
        inc.long_text.push_str("[Ausgabe gekürzt]");
    }
    inc.duration_ms = Some(r.duration_ms.max(0));
    inc
}

/// Übernimmt Definitionen und Ergebnisse eines Agents (eine Transaktion). Liefert die Zahl der Ergebnisse.
pub async fn accept_agent(
    pool: &PgPool,
    host_id: i64,
    p: &AgentPayload,
    now: DateTime<Utc>,
) -> sqlx::Result<usize> {
    let set = Settings::load(pool).await;
    let mut tx = pool.begin().await?;
    let names: Vec<&str> = p.defined.iter().map(|d| d.name.as_str()).collect();
    for d in &p.defined {
        // Die lokale Definition bestimmt Intervall, Kategorie und (falls angegeben) die Fehlversuche.
        sqlx::query(
            "INSERT INTO monitor_services (kind, host_id, name, category, interval_secs, max_attempts) \
             VALUES ('agent', $1, $2, $3, $4, $5) \
             ON CONFLICT (host_id, name) WHERE kind = 'agent' DO UPDATE SET category = EXCLUDED.category, \
                interval_secs = EXCLUDED.interval_secs, \
                max_attempts = COALESCE(EXCLUDED.max_attempts, monitor_services.max_attempts), retired_at = NULL",
        )
        .bind(host_id)
        .bind(&d.name)
        // „backup“ gibt es in der Oberfläche nicht mehr; ältere Agent-Definitionen landen unter „other“.
        .bind(if d.category == "backup" { "other" } else { d.category.as_str() })
        .bind(d.interval_secs as i32)
        .bind(d.max_check_attempts.map(|n| n as i16))
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query(
        "UPDATE monitor_services SET retired_at = $3 WHERE kind = 'agent' AND host_id = $1 \
           AND retired_at IS NULL AND NOT (name = ANY($2))",
    )
    .bind(host_id)
    .bind(&names)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    for r in &p.results {
        let id: i64 = sqlx::query_scalar(
            "SELECT id FROM monitor_services WHERE kind = 'agent' AND host_id = $1 AND name = $2",
        )
        .bind(host_id)
        .bind(&r.name)
        .fetch_one(&mut *tx)
        .await?;
        store::apply(&mut tx, id, &incoming(r, now), &set).await?;
    }
    crate::live::notify(&mut tx, "service_state", Some(host_id), None).await;
    tx.commit().await?;
    Ok(p.results.len())
}

#[derive(Debug, Deserialize)]
pub struct PassiveIn {
    pub exit_code: i64,
    #[serde(default)]
    pub output: String,
}

/// Ergebnis eines passiven Checks (Zeitpunkt = Empfang).
pub async fn accept_passive(
    pool: &PgPool,
    service_id: i64,
    host_id: Option<i64>,
    p: &PassiveIn,
    now: DateTime<Utc>,
) -> sqlx::Result<State> {
    let set = Settings::load(pool).await;
    let state = State::from_exit(i32::try_from(p.exit_code).ok());
    let inc = Incoming::from_output(state, p.output.as_bytes(), now, Source::Passive);
    let mut tx = pool.begin().await?;
    store::apply(&mut tx, service_id, &inc, &set).await?;
    crate::live::notify(&mut tx, "service_state", host_id, None).await;
    tx.commit().await?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(defined: &[&str], results: &[&str]) -> AgentPayload {
        AgentPayload {
            schema_version: 1,
            defined: defined
                .iter()
                .map(|n| Defined {
                    name: (*n).into(),
                    interval_secs: 60,
                    category: "system".into(),
                    max_check_attempts: None,
                })
                .collect(),
            results: results
                .iter()
                .map(|n| AgentResult {
                    name: (*n).into(),
                    exit_code: Some(0),
                    output: "OK".into(),
                    truncated: false,
                    timed_out: false,
                    duration_ms: 5,
                    started_at: 0,
                    error: None,
                })
                .collect(),
        }
    }

    #[test]
    fn payload_validation() {
        assert!(validate(&payload(&["a", "b"], &["a"])).is_ok());
        assert!(validate(&payload(&["a", "a"], &[])).is_err());
        assert!(validate(&payload(&["a"], &["b"])).is_err());
        assert!(validate(&payload(&["a"], &["a", "a"])).is_err());
        assert!(validate(&payload(&["../x"], &[])).is_err());
        let many: Vec<String> = (0..65).map(|i| format!("c{i}")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(validate(&payload(&refs, &[])).is_err());
        let mut p = payload(&["a"], &["a"]);
        p.results[0].output = "x".repeat(MAX_OUTPUT_BYTES + 1);
        assert!(validate(&p).is_err());
        let mut p = payload(&["a"], &[]);
        p.defined[0].category = "root".into();
        assert!(validate(&p).is_err());
        let mut p = payload(&["a"], &[]);
        p.schema_version = 2;
        assert!(validate(&p).is_err());
    }

    #[test]
    fn agent_results_map_to_states_and_texts() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let mut p = payload(&["a"], &["a"]);
        let r = &mut p.results[0];
        r.output = "DISK WARNING - 85 % | '/'=85%;80;90".into();
        r.exit_code = Some(1);
        r.started_at = 1_800_000_000 - 30;
        let i = incoming(r, now);
        assert_eq!(i.state, State::Warning);
        assert_eq!(i.text, "DISK WARNING - 85 %");
        assert_eq!(i.perf.len(), 1);
        assert_eq!(i.at.timestamp(), 1_800_000_000 - 30);
        // Zeitpunkt aus der Zukunft oder zu alt: Empfangszeit.
        r.started_at = 1_900_000_000;
        assert_eq!(incoming(r, now).at, now);
        r.started_at = 1;
        assert_eq!(incoming(r, now).at, now);
        r.timed_out = true;
        r.exit_code = None;
        r.duration_ms = 30_000;
        let i = incoming(r, now);
        assert_eq!(i.state, State::Unknown);
        assert!(
            i.text.contains("Zeitüberschreitung nach 30 s"),
            "{}",
            i.text
        );
        r.timed_out = false;
        r.exit_code = Some(7);
        assert_eq!(incoming(r, now).state, State::Unknown);
        r.exit_code = Some(0);
        r.error = Some("spawn_failed".into());
        assert_eq!(incoming(r, now).state, State::Unknown);
        r.error = None;
        r.output = String::new();
        r.truncated = true;
        let i = incoming(r, now);
        assert_eq!(i.text, "(keine Ausgabe)");
        assert_eq!(i.long_text, "[Ausgabe gekürzt]");
    }
}
