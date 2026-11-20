//! Monitoring im Nagios-Plugin-Format: Agent-Checks (lokal definiert), passive Checks (Skripte ohne Agent) und externe
//! Checks des Servers (Ping, TCP, HTTP). Siehe `docs/monitoring.md`.
//!
//! Sicherheitsmodell: Der Server legt nur fest, wie er Ergebnisse bewertet (Zustandsmaschine, Fristen, Benachrichtigung).
//! Was ein Host ausführt, steht ausschließlich in dessen `/etc/patchwatch/checks.d`; keine Antwort des Servers enthält
//! Befehle, Pfade oder Argumente.
pub mod external;
pub mod intake;
pub mod metrics;
pub mod settings;
pub mod state;
pub mod store;

use chrono::{DateTime, Duration, Timelike, Utc};
use nagios_plugin::State;
use settings::Settings;
use sqlx::PgPool;
use store::{Incoming, Source};

/// Dauer kurz und lesbar („3 h 5 min“, „2 Tage“).
pub fn human_duration(d: Duration) -> String {
    let s = d.num_seconds().max(0);
    if s < 120 {
        format!("{s} s")
    } else if s < 7200 {
        format!("{} min", s / 60)
    } else if s < 2 * 86_400 {
        let (h, m) = (s / 3600, (s % 3600) / 60);
        if m == 0 {
            format!("{h} h")
        } else {
            format!("{h} h {m} min")
        }
    } else {
        format!("{} Tage", s / 86_400)
    }
}

/// Frist eines Services: eingestellt oder aus dem Intervall abgeleitet (zwei Intervalle plus zwei Minuten).
pub fn freshness_secs(freshness: Option<i32>, interval: i32) -> i64 {
    freshness.map_or(i64::from(interval) * 2 + 120, i64::from)
}

/// Services, deren Ergebnis über die Frist hinaus ausgeblieben ist, werden sofort (hart) CRITICAL bzw. UNKNOWN.
/// Ein Service, der noch nie gemeldet hat, gilt ab seiner Anlage als überfällig („nie gelaufen“). Liefert die Zahl.
pub async fn check_freshness(pool: &PgPool, now: DateTime<Utc>) -> sqlx::Result<usize> {
    type Due = (i64, Option<DateTime<Utc>>, Option<i32>, i32, i16);
    let due: Vec<Due> = sqlx::query_as(
        "SELECT id, last_result_at, freshness_secs, interval_secs, stale_state FROM monitor_services \
         WHERE retired_at IS NULL AND kind IN ('agent', 'passive') \
           AND COALESCE(last_check_at, created_at) \
               < $1 - make_interval(secs => COALESCE(freshness_secs, interval_secs * 2 + 120)) \
         ORDER BY id LIMIT 500",
    )
    .bind(now)
    .fetch_all(pool)
    .await?;
    if due.is_empty() {
        return Ok(0);
    }
    let set = Settings::load(pool).await;
    for (id, last, fresh, interval, stale) in &due {
        let limit = Duration::seconds(freshness_secs(*fresh, *interval));
        let state = State::from_code(i64::from(*stale)).unwrap_or(State::Unknown);
        let text = match last {
            None => format!(
                "{} - Noch nie gemeldet (erwartet spätestens alle {})",
                state.name(),
                human_duration(limit)
            ),
            Some(t) => format!(
                "{} - Keine Meldung seit {} (Frist {})",
                state.name(),
                human_duration(now - *t),
                human_duration(limit)
            ),
        };
        let inc = Incoming {
            state,
            text,
            long_text: String::new(),
            perf: Vec::new(),
            duration_ms: None,
            at: now,
            source: Source::Freshness,
            force_hard: true,
        };
        let mut tx = pool.begin().await?;
        let host: Option<i64> =
            sqlx::query_scalar("SELECT host_id FROM monitor_services WHERE id = $1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        store::apply(&mut tx, *id, &inc, &set).await?;
        crate::live::notify(&mut tx, "service_state", host, None).await;
        tx.commit().await?;
    }
    Ok(due.len())
}

/// Minütlich aus dem Scheduler: Fristen prüfen; alle 5 Minuten verdichten und nach Aufbewahrung löschen.
pub async fn tick(pool: &PgPool, now: DateTime<Utc>) -> anyhow::Result<()> {
    let stale = check_freshness(pool, now).await?;
    if stale > 0 {
        tracing::info!(stale, "Checks ohne Meldung innerhalb der Frist");
    }
    if now.minute() % 5 == 0 {
        let set = Settings::load(pool).await;
        let s = metrics::rollup(pool, &set, now).await?;
        tracing::debug!(?s, "Messwerte verdichtet");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_are_short_and_readable() {
        assert_eq!(human_duration(Duration::seconds(45)), "45 s");
        assert_eq!(human_duration(Duration::minutes(7)), "7 min");
        assert_eq!(human_duration(Duration::minutes(185)), "3 h 5 min");
        assert_eq!(human_duration(Duration::hours(26)), "26 h");
        assert_eq!(human_duration(Duration::days(3)), "3 Tage");
        assert_eq!(freshness_secs(None, 60), 240);
        assert_eq!(freshness_secs(Some(93_600), 60), 93_600);
    }
}
