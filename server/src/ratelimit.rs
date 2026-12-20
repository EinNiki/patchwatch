use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Einfaches Fixed-Window-Limit im Speicher (eine Instanz; für Login, Reports, API).
#[derive(Default)]
pub struct RateLimiter {
    /// Je Schlüssel: Beginn des Fensters, Zähler und die Fensterlänge dieses Schlüssels.
    windows: Mutex<HashMap<String, (Instant, u32, Duration)>>,
}

/// Ab so vielen Schlüsseln werden abgelaufene Fenster entfernt.
const PRUNE_ABOVE: usize = 10_000;

impl RateLimiter {
    /// `Ok`, solange `limit` Anfragen je `window` nicht überschritten sind; sonst Wartezeit.
    pub fn check(&self, key: &str, limit: u32, window: Duration) -> Result<(), Duration> {
        let now = Instant::now();
        let mut map = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > PRUNE_ABOVE {
            // Jedes Fenster nach seiner eigenen Länge: Sonst löschte eine Prüfung mit 60-s-Fenster auch die
            // 10-Minuten-Zähler der Anmeldesperre (mit vielen Schlüsseln, z. B. IPv6-Adressen, ließe sie sich so umgehen).
            map.retain(|_, (start, _, w)| now.duration_since(*start) < *w);
        }
        let entry = map.entry(key.to_owned()).or_insert((now, 0, window));
        if now.duration_since(entry.0) >= entry.2 {
            *entry = (now, 0, window);
        }
        if entry.1 >= limit {
            return Err(window.saturating_sub(now.duration_since(entry.0)));
        }
        entry.1 += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_after_limit_and_separates_keys() {
        let rl = RateLimiter::default();
        let w = Duration::from_secs(60);
        assert!(rl.check("a", 2, w).is_ok());
        assert!(rl.check("a", 2, w).is_ok());
        assert!(rl.check("a", 2, w).is_err());
        assert!(rl.check("b", 2, w).is_ok());
    }

    #[test]
    fn pruning_keeps_longer_windows_alive() {
        let rl = RateLimiter::default();
        let long = Duration::from_secs(600);
        let short = Duration::from_millis(1);
        assert!(rl.check("login:victim", 1, long).is_ok());
        assert!(rl.check("login:victim", 1, long).is_err());
        // Viele kurze Fenster füllen die Tabelle und lösen das Aufräumen aus.
        for i in 0..=PRUNE_ABOVE {
            let _ = rl.check(&format!("api:{i}"), 100, short);
        }
        std::thread::sleep(Duration::from_millis(5));
        let _ = rl.check("api:trigger", 100, short);
        // Die Sperre mit 10-Minuten-Fenster besteht weiter.
        assert!(rl.check("login:victim", 1, long).is_err());
    }

    #[test]
    fn window_resets() {
        let rl = RateLimiter::default();
        let w = Duration::from_millis(20);
        assert!(rl.check("a", 1, w).is_ok());
        assert!(rl.check("a", 1, w).is_err());
        std::thread::sleep(Duration::from_millis(30));
        assert!(rl.check("a", 1, w).is_ok());
    }
}
