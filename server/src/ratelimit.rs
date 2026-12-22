use crate::error::{ApiError, ApiResult};
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Einfaches Fixed-Window-Limit im Speicher (eine Instanz; für Login, Reports, API).
#[derive(Default)]
pub struct RateLimiter(Mutex<Counters>);

#[derive(Default)]
struct Counters {
    /// Je Schlüssel: Ende des Fensters und Zahl der Anfragen darin.
    windows: HashMap<String, (Instant, u32)>,
    pruned: Option<Instant>,
}

/// An IPv6 client does not have an address but a network: a /64, often even a /56 or a /48. So these networks have limits of
/// their own (prefix length, multiple of the limit per address).
const IPV6_NETWORKS: [(u32, u32); 2] = [(64, 10), (48, 100)];

/// Ab so vielen Schlüsseln werden abgelaufene Fenster entfernt.
const PRUNE_ABOVE: usize = 10_000;
/// This looks at every single window, so it must not happen with every request.
const PRUNE_EVERY: Duration = Duration::from_secs(1);

impl RateLimiter {
    /// `Ok`, solange `limit` Anfragen je `window` nicht überschritten sind.
    pub fn check(&self, key: &str, limit: u32, window: Duration) -> ApiResult<()> {
        self.count(Instant::now(), vec![(key.to_owned(), limit)], window)
    }

    /// Forgets the attempts of `key`: whoever has proved who they are is not guessing.
    pub fn clear(&self, key: &str) {
        let mut c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        c.windows.remove(key);
    }

    /// Wie [`Self::check`], für die Adresse eines Clients.
    pub fn check_ip(&self, scope: &str, ip: &str, limit: u32, window: Duration) -> ApiResult<()> {
        let mut keys = vec![(format!("{scope}:{ip}"), limit)];
        if let Ok(ip) = ip.parse::<Ipv6Addr>() {
            keys.extend(IPV6_NETWORKS.map(|(bits, times)| {
                let net = u128::from(ip) >> (128 - bits);
                (format!("{scope}:{net:x}/{bits}"), limit * times)
            }));
        }
        self.count(Instant::now(), keys, window)
    }

    /// Counts the request for all keys, or for none of them if one has reached its limit. Otherwise a single blocked address
    /// would use up the limit of its neighbours, and a blocked network could fill the memory with new addresses.
    fn count(&self, now: Instant, keys: Vec<(String, u32)>, window: Duration) -> ApiResult<()> {
        let mut c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        c.prune(now);
        let blocked = |(key, limit): &(String, u32)| {
            let (end, n) = c.windows.get(key)?;
            (*end > now && n >= limit).then(|| *end - now)
        };
        if let Some(wait) = keys.iter().filter_map(blocked).max() {
            return Err(ApiError::TooManyRequests {
                retry_after_secs: wait.as_secs() + 1,
            });
        }
        for (key, _) in keys {
            let (end, n) = c.windows.entry(key).or_insert((now + window, 0));
            if *end <= now {
                (*end, *n) = (now + window, 0);
            }
            *n += 1;
        }
        Ok(())
    }
}

impl Counters {
    /// Entfernt abgelaufene Fenster, jedes nach seiner eigenen Länge: Die 60 s der API dürfen nicht die 10 Minuten einer
    /// gesperrten Anmeldung beenden.
    fn prune(&mut self, now: Instant) {
        let due = |last| now.saturating_duration_since(last) >= PRUNE_EVERY;
        if self.windows.len() > PRUNE_ABOVE && self.pruned.is_none_or(due) {
            self.windows.retain(|_, (end, _)| *end > now);
            self.windows.shrink_to(PRUNE_ABOVE);
            self.pruned = Some(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEN_MINUTES: Duration = Duration::from_secs(600);

    impl RateLimiter {
        fn len(&self) -> usize {
            self.0.lock().unwrap().windows.len()
        }
    }

    #[test]
    fn blocks_after_limit_and_separates_keys() {
        let rl = RateLimiter::default();
        assert!(rl.check("a", 2, TEN_MINUTES).is_ok());
        assert!(rl.check("a", 2, TEN_MINUTES).is_ok());
        assert!(rl.check("a", 2, TEN_MINUTES).is_err());
        assert!(rl.check("b", 2, TEN_MINUTES).is_ok());
    }

    #[test]
    fn whoever_waits_as_told_gets_through() {
        let rl = RateLimiter::default();
        let start = Instant::now();
        let request = |ms: u64| {
            let now = start + Duration::from_millis(ms);
            rl.count(now, vec![("a".into(), 1)], TEN_MINUTES)
        };
        assert!(request(0).is_ok());
        let Err(ApiError::TooManyRequests { retry_after_secs }) = request(500) else {
            panic!("the second request must be blocked");
        };
        assert_eq!(retry_after_secs, 600);
        assert!(request(500 + retry_after_secs * 1000).is_ok());
        assert!(request(500 + retry_after_secs * 1000).is_err());
    }

    #[test]
    fn pruning_removes_only_finished_windows_and_at_most_once_per_second() {
        let rl = RateLimiter::default();
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        // Many clients with a short window.
        let flood = |ms| {
            for i in 0..=PRUNE_ABOVE {
                let key = format!("api:{i}");
                let _ = rl.count(at(ms), vec![(key, 100)], Duration::from_millis(1));
            }
        };
        let login = |ms| rl.count(at(ms), vec![("login:victim".into(), 1)], TEN_MINUTES);
        assert!(login(0).is_ok());
        flood(0);
        assert!(login(2000).is_err());
        assert_eq!(rl.len(), 1);
        flood(2500);
        assert!(login(2900).is_err());
        assert_eq!(rl.len(), PRUNE_ABOVE + 2);
        assert!(login(3100).is_err());
        assert_eq!(rl.len(), 1);
    }

    /// Sends a request from each of these addresses. Returns how many of them were accepted.
    fn accepted(rl: &RateLimiter, limit: u32, ips: impl Iterator<Item = String>) -> usize {
        ips.filter(|ip| rl.check_ip("login", ip, limit, TEN_MINUTES).is_ok())
            .count()
    }

    #[test]
    fn a_new_ipv6_address_is_not_a_new_client() {
        let rl = RateLimiter::default();
        // An ordinary connection may choose any address of a /64.
        let hosts = |net: &'static str| (0..200).map(move |i| format!("{net}::{i:x}"));
        assert_eq!(accepted(&rl, 10, hosts("2001:db8:0:1")), 100);
        assert_eq!(accepted(&rl, 10, hosts("2001:db8:0:2")), 100);
        // Many get even more: a /56 or a /48.
        let nets = (0..2000).map(|i| format!("2001:db8:1:{i:x}::1"));
        assert_eq!(accepted(&rl, 10, nets), 1000);
        assert_eq!(accepted(&rl, 10, hosts("2001:db8:2:1")), 100);
        // Every IPv4 address stands for itself.
        let v4 = (0..2000).map(|i| format!("10.0.{}.{}", i / 250, i % 250));
        assert_eq!(accepted(&rl, 10, v4), 2000);
    }

    #[test]
    fn a_blocked_address_does_not_block_its_network() {
        let rl = RateLimiter::default();
        let same = |ip: &'static str| (0..5000).map(move |_| ip.to_owned());
        assert_eq!(accepted(&rl, 10, same("2001:db8::1")), 10);
        assert_eq!(accepted(&rl, 10, same("2001:db8::2")), 10);
    }

    #[test]
    fn a_blocked_network_needs_no_more_memory() {
        let rl = RateLimiter::default();
        let hosts = (0..5000).map(|i| format!("2001:db8::{i:x}"));
        accepted(&rl, 1, hosts);
        assert!(rl.len() <= 20, "{} counters", rl.len());
    }
}
