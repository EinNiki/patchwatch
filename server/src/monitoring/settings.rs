//! Einstellungen des Monitorings (ein JSON-Objekt unter dem Schlüssel `monitoring` in `settings`). Ungültige oder fehlende
//! Felder fallen einzeln auf den Standard zurück.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use std::ops::RangeInclusive;

pub const KEY: &str = "monitoring";

pub const MAX_ATTEMPTS: RangeInclusive<i64> = 1..=10;
/// 0 = keine Wiederholung; sonst mindestens 10 Minuten, höchstens eine Woche.
pub const RENOTIFY_MINUTES: RangeInclusive<i64> = 0..=10_080;
pub const RAW_HOURS: RangeInclusive<i64> = 6..=168;
pub const HOURLY_DAYS: RangeInclusive<i64> = 7..=730;
pub const DAILY_DAYS: RangeInclusive<i64> = 30..=3650;
pub const RESULTS_DAYS: RangeInclusive<i64> = 7..=365;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub max_attempts: i64,
    pub renotify_minutes: i64,
    pub raw_hours: i64,
    pub hourly_days: i64,
    pub daily_days: i64,
    pub results_days: i64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            renotify_minutes: 240,
            raw_hours: 48,
            hourly_days: 90,
            daily_days: 730,
            results_days: 30,
        }
    }
}

fn field(v: &Value, k: &str, range: &RangeInclusive<i64>, default: i64) -> i64 {
    v.get(k)
        .and_then(Value::as_i64)
        .filter(|n| range.contains(n))
        .unwrap_or(default)
}

impl Settings {
    pub fn from_value(v: &Value) -> Self {
        let d = Self::default();
        let mut s = Self {
            max_attempts: field(v, "max_attempts", &MAX_ATTEMPTS, d.max_attempts),
            renotify_minutes: field(v, "renotify_minutes", &RENOTIFY_MINUTES, d.renotify_minutes),
            raw_hours: field(v, "raw_hours", &RAW_HOURS, d.raw_hours),
            hourly_days: field(v, "hourly_days", &HOURLY_DAYS, d.hourly_days),
            daily_days: field(v, "daily_days", &DAILY_DAYS, d.daily_days),
            results_days: field(v, "results_days", &RESULTS_DAYS, d.results_days),
        };
        if (1..10).contains(&s.renotify_minutes) {
            s.renotify_minutes = d.renotify_minutes;
        }
        s
    }

    /// Prüft Werte aus der Oberfläche; Meldung auf Deutsch.
    pub fn validate(&self) -> Result<(), String> {
        let check = |v: i64, r: &RangeInclusive<i64>, what: &str| {
            if r.contains(&v) {
                Ok(())
            } else {
                Err(format!("{what}: {} bis {}", r.start(), r.end()))
            }
        };
        check(
            self.max_attempts,
            &MAX_ATTEMPTS,
            "Fehlversuche bis zum Alarm",
        )?;
        check(
            self.renotify_minutes,
            &RENOTIFY_MINUTES,
            "Wiederholung in Minuten",
        )?;
        if (1..10).contains(&self.renotify_minutes) {
            return Err("Wiederholung: 0 (aus) oder mindestens 10 Minuten".into());
        }
        check(self.raw_hours, &RAW_HOURS, "Rohwerte in Stunden")?;
        check(self.hourly_days, &HOURLY_DAYS, "Stundenwerte in Tagen")?;
        check(self.daily_days, &DAILY_DAYS, "Tageswerte in Tagen")?;
        check(self.results_days, &RESULTS_DAYS, "Ergebnisverlauf in Tagen")?;
        if self.hourly_days * 24 < self.raw_hours {
            return Err("Stundenwerte müssen länger aufbewahrt werden als Rohwerte".into());
        }
        if self.daily_days < self.hourly_days {
            return Err("Tageswerte müssen länger aufbewahrt werden als Stundenwerte".into());
        }
        Ok(())
    }

    pub fn renotify(&self) -> Option<chrono::Duration> {
        (self.renotify_minutes > 0).then(|| chrono::Duration::minutes(self.renotify_minutes))
    }

    pub async fn load(pool: &PgPool) -> Self {
        let v: Option<Value> = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
            .bind(KEY)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
        v.map_or_else(Self::default, |v| Self::from_value(&v))
    }

    pub async fn save(&self, pool: impl sqlx::PgExecutor<'_>) -> sqlx::Result<()> {
        crate::schedule::set(pool, KEY, &serde_json::to_value(self).unwrap_or_default()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn invalid_fields_fall_back_one_by_one() {
        let s = Settings::from_value(
            &json!({"max_attempts": 99, "raw_hours": 24, "renotify_minutes": 5}),
        );
        assert_eq!(s.max_attempts, 3);
        assert_eq!(s.raw_hours, 24);
        assert_eq!(s.renotify_minutes, 240);
        assert_eq!(Settings::from_value(&json!(null)), Settings::default());
    }

    #[test]
    fn validation_keeps_the_retention_order() {
        assert!(Settings::default().validate().is_ok());
        let bad = Settings {
            daily_days: 60,
            hourly_days: 90,
            ..Settings::default()
        };
        assert!(bad.validate().is_err());
        let bad = Settings {
            renotify_minutes: 3,
            ..Settings::default()
        };
        assert!(bad.validate().is_err());
        let off = Settings {
            renotify_minutes: 0,
            ..Settings::default()
        };
        assert!(off.validate().is_ok() && off.renotify().is_none());
    }
}
