//! Messwerte aus den Performance-Daten: Speicherung, Verdichtung (Rohwerte → Stunden → Tage), Aufbewahrung und die
//! Abfrage für Graphen.
//!
//! Verdichtung: Stunden- und Tageswerte speichern Anzahl, Summe, Minimum und Maximum. Jeder Lauf berechnet die Eimer ab
//! der letzten Marke minus Sicherheitsabstand vollständig neu (`ON CONFLICT DO UPDATE`), ist also idempotent und
//! erfasst auch spät eintreffende Werte. Rohwerte werden erst gelöscht, wenn sie älter als die Aufbewahrung **und** schon
//! verdichtet sind; dasselbe gilt für Stundenwerte gegenüber den Tageswerten.
use super::settings::Settings;
use chrono::{DateTime, Duration, Utc};
use nagios_plugin::{Perf, Range};
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};

const HOURLY_MARK: &str = "monitoring.rollup.hourly";
const DAILY_MARK: &str = "monitoring.rollup.daily";
/// Höchstens so viele Punkte je Graph (der Eimer wird entsprechend breiter).
pub const MAX_POINTS: i64 = 240;

fn range_json(r: &Option<Range>) -> Option<Value> {
    r.as_ref()
        .map(|r| json!({ "start": r.start, "end": r.end, "inside": r.inside, "raw": r.raw }))
}

/// Speichert die Messwerte eines Ergebnisses (Werte `U` werden übersprungen).
pub async fn record(
    conn: &mut PgConnection,
    service_id: i64,
    perf: &[Perf],
    at: DateTime<Utc>,
) -> sqlx::Result<()> {
    let with_value: Vec<&Perf> = perf.iter().filter(|p| p.value.is_some()).collect();
    if with_value.is_empty() {
        return Ok(());
    }
    let labels: Vec<&str> = with_value.iter().map(|p| p.label.as_str()).collect();
    let units: Vec<&str> = with_value.iter().map(|p| p.unit.as_str()).collect();
    let warn: Vec<Option<Value>> = with_value.iter().map(|p| range_json(&p.warn)).collect();
    let crit: Vec<Option<Value>> = with_value.iter().map(|p| range_json(&p.crit)).collect();
    let mins: Vec<Option<f64>> = with_value.iter().map(|p| p.min).collect();
    let maxs: Vec<Option<f64>> = with_value.iter().map(|p| p.max).collect();
    let values: Vec<f64> = with_value.iter().filter_map(|p| p.value).collect();
    let ids: Vec<(i64, String)> = sqlx::query_as(
        "INSERT INTO monitor_metrics (service_id, label, unit, warn, crit, min_value, max_value, last_value, last_at) \
         SELECT $1, l, u, w, c, mi, ma, v, $9 \
         FROM UNNEST($2::text[], $3::text[], $4::jsonb[], $5::jsonb[], $6::float8[], $7::float8[], $8::float8[]) \
              AS t(l, u, w, c, mi, ma, v) \
         ON CONFLICT (service_id, label) DO UPDATE SET unit = EXCLUDED.unit, warn = EXCLUDED.warn, \
            crit = EXCLUDED.crit, min_value = EXCLUDED.min_value, max_value = EXCLUDED.max_value, \
            last_value = EXCLUDED.last_value, last_at = EXCLUDED.last_at \
         RETURNING id, label",
    )
    .bind(service_id)
    .bind(&labels)
    .bind(&units)
    .bind(&warn)
    .bind(&crit)
    .bind(&mins)
    .bind(&maxs)
    .bind(&values)
    .bind(at)
    .fetch_all(&mut *conn)
    .await?;
    let (mut mids, mut vals) = (Vec::new(), Vec::new());
    for (id, label) in &ids {
        if let Some(p) = with_value.iter().find(|p| p.label == *label) {
            mids.push(*id);
            vals.push(p.value.unwrap_or_default());
        }
    }
    sqlx::query(
        "INSERT INTO monitor_samples (metric_id, at, value) SELECT m, $2, v FROM UNNEST($1::bigint[], $3::float8[]) \
         AS t(m, v) ON CONFLICT DO NOTHING",
    )
    .bind(&mids)
    .bind(at)
    .bind(&vals)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

async fn mark(pool: &PgPool, key: &str) -> Option<DateTime<Utc>> {
    let v: Option<Value> = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(key)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    v.and_then(|v| v.as_str().and_then(|s| s.parse().ok()))
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RollupStats {
    pub hourly: u64,
    pub daily: u64,
    pub deleted_raw: u64,
    pub deleted_hourly: u64,
    pub deleted_daily: u64,
    pub deleted_results: u64,
}

/// Verdichtet und löscht nach Aufbewahrung. `now` als Parameter, damit Tests die Zeit vorgeben können.
pub async fn rollup(
    pool: &PgPool,
    set: &Settings,
    now: DateTime<Utc>,
) -> sqlx::Result<RollupStats> {
    let mut stats = RollupStats::default();
    // Ohne Marke (erster Lauf): alles verdichten, was da ist.
    let hourly_from = mark(pool, HOURLY_MARK)
        .await
        .map_or(DateTime::UNIX_EPOCH, |m| m - Duration::hours(2));
    stats.hourly = sqlx::query(
        "INSERT INTO monitor_samples_hourly (metric_id, bucket, cnt, sum, min, max) \
         SELECT metric_id, date_trunc('hour', at, 'UTC'), count(*), sum(value), min(value), max(value) \
         FROM monitor_samples WHERE at >= date_trunc('hour', $1::timestamptz, 'UTC') GROUP BY 1, 2 \
         ON CONFLICT (metric_id, bucket) DO UPDATE SET cnt = EXCLUDED.cnt, sum = EXCLUDED.sum, \
            min = EXCLUDED.min, max = EXCLUDED.max",
    )
    .bind(hourly_from)
    .execute(pool)
    .await?
    .rows_affected();
    crate::schedule::set(pool, HOURLY_MARK, &json!(now.to_rfc3339())).await?;

    let daily_from = mark(pool, DAILY_MARK)
        .await
        .map_or(DateTime::UNIX_EPOCH, |m| m - Duration::days(2));
    stats.daily = sqlx::query(
        "INSERT INTO monitor_samples_daily (metric_id, bucket, cnt, sum, min, max) \
         SELECT metric_id, date_trunc('day', bucket, 'UTC'), sum(cnt), sum(sum), min(min), max(max) \
         FROM monitor_samples_hourly WHERE bucket >= date_trunc('day', $1::timestamptz, 'UTC') GROUP BY 1, 2 \
         ON CONFLICT (metric_id, bucket) DO UPDATE SET cnt = EXCLUDED.cnt, sum = EXCLUDED.sum, \
            min = EXCLUDED.min, max = EXCLUDED.max",
    )
    .bind(daily_from)
    .execute(pool)
    .await?
    .rows_affected();
    crate::schedule::set(pool, DAILY_MARK, &json!(now.to_rfc3339())).await?;

    // Nur löschen, was älter als die Aufbewahrung und bereits verdichtet ist.
    let raw_cut = (now - Duration::hours(set.raw_hours)).min(now - Duration::hours(2));
    stats.deleted_raw = sqlx::query(
        "DELETE FROM monitor_samples WHERE at < date_trunc('hour', $1::timestamptz, 'UTC')",
    )
    .bind(raw_cut)
    .execute(pool)
    .await?
    .rows_affected();
    let hourly_cut = (now - Duration::days(set.hourly_days)).min(now - Duration::days(2));
    stats.deleted_hourly =
        sqlx::query("DELETE FROM monitor_samples_hourly WHERE bucket < date_trunc('day', $1::timestamptz, 'UTC')")
            .bind(hourly_cut)
            .execute(pool)
            .await?
            .rows_affected();
    stats.deleted_daily = sqlx::query("DELETE FROM monitor_samples_daily WHERE bucket < $1")
        .bind(now - Duration::days(set.daily_days))
        .execute(pool)
        .await?
        .rows_affected();
    stats.deleted_results = sqlx::query("DELETE FROM monitor_results WHERE at < $1")
        .bind(now - Duration::days(set.results_days))
        .execute(pool)
        .await?
        .rows_affected();
    Ok(stats)
}

/// Zeiträume der Graphen (Kennung, Dauer).
pub const RANGES: [(&str, i64); 7] = [
    ("1h", 3600),
    ("6h", 6 * 3600),
    ("24h", 86_400),
    ("7d", 7 * 86_400),
    ("30d", 30 * 86_400),
    ("90d", 90 * 86_400),
    ("365d", 365 * 86_400),
];

pub fn parse_range(s: &str) -> Option<i64> {
    RANGES.iter().find(|(k, _)| *k == s).map(|(_, v)| *v)
}

/// Auf das nächste Vielfache von `step` aufrunden (`i64::div_ceil` ist noch nicht stabil).
fn round_up(v: i64, step: i64) -> i64 {
    (v + step - 1) / step * step
}

/// Welche Tabelle und welche Eimerbreite (Sekunden) für einen Zeitraum gilt.
pub fn resolution(span_secs: i64, set: &Settings) -> (&'static str, i64) {
    let per_point = span_secs / MAX_POINTS;
    if span_secs <= set.raw_hours * 3600 {
        ("raw", per_point.max(60))
    } else if span_secs <= set.hourly_days * 86_400 {
        ("hour", round_up(per_point.max(3600), 3600))
    } else {
        ("day", round_up(per_point.max(86_400), 86_400))
    }
}

/// Punkte `[Zeit in ms, Mittel, Minimum, Maximum]` einer Reihe im Zeitraum bis `now`.
pub async fn series(
    pool: &PgPool,
    metric_id: i64,
    span_secs: i64,
    set: &Settings,
    now: DateTime<Utc>,
) -> sqlx::Result<(&'static str, i64, Vec<(i64, f64, f64, f64)>)> {
    let (res, bucket) = resolution(span_secs, set);
    let from = now - Duration::seconds(span_secs);
    let sql = match res {
        "raw" => {
            "SELECT (extract(epoch FROM date_bin(make_interval(secs => $2), at, TIMESTAMPTZ '2000-01-01')) * 1000)::bigint, \
                    avg(value), min(value), max(value) \
             FROM monitor_samples WHERE metric_id = $1 AND at >= $3 GROUP BY 1 ORDER BY 1"
        }
        "hour" => {
            "SELECT (extract(epoch FROM date_bin(make_interval(secs => $2), bucket, TIMESTAMPTZ '2000-01-01')) * 1000)::bigint, \
                    sum(sum) / sum(cnt), min(min), max(max) \
             FROM monitor_samples_hourly WHERE metric_id = $1 AND bucket >= $3 GROUP BY 1 ORDER BY 1"
        }
        _ => {
            "SELECT (extract(epoch FROM date_bin(make_interval(secs => $2), bucket, TIMESTAMPTZ '2000-01-01')) * 1000)::bigint, \
                    sum(sum) / sum(cnt), min(min), max(max) \
             FROM monitor_samples_daily WHERE metric_id = $1 AND bucket >= $3 GROUP BY 1 ORDER BY 1"
        }
    };
    let rows: Vec<(i64, f64, f64, f64)> = sqlx::query_as(sql)
        .bind(metric_id)
        .bind(bucket as f64)
        .bind(from)
        .fetch_all(pool)
        .await?;
    Ok((res, bucket, rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution_follows_the_retention() {
        let s = Settings::default();
        assert_eq!(resolution(3600, &s), ("raw", 60));
        assert_eq!(resolution(86_400, &s), ("raw", 360));
        assert_eq!(resolution(7 * 86_400, &s), ("hour", 3600));
        assert_eq!(resolution(90 * 86_400, &s), ("hour", 32_400));
        assert_eq!(resolution(365 * 86_400, &s), ("day", 172_800));
        for (k, v) in RANGES {
            assert_eq!(parse_range(k), Some(v));
            let (_, b) = resolution(v, &s);
            assert!(v / b <= MAX_POINTS, "{k}");
        }
        assert_eq!(parse_range("2h"), None);
    }
}
