//! OSV.dev as an optional third source for host kernels (`GET /v1/vulns/{id}`).
//!
//! The evaluation uses OSV only where Debian and Ubuntu say nothing about a CVE. Exactly these CVEs are looked up, one by
//! one. Asking per kernel version (`/v1/query`) is not an option: a page has up to 78 MB, one Ubuntu kernel has over 80.
//!
//! Learned from real data: `affected[]` also lists other ecosystems (e.g. `Ubuntu:Pro:…`), and the OSV id of a CVE carries
//! the name of the distribution (`UBUNTU-CVE-…`, `DEBIAN-CVE-…`).

use super::http::{self, Limits};
use super::{
    is_cve_id, runs, truncate, valid_version, CveSource, Entry, FeedError, FeedState, FetchCtx,
    FetchOutcome, HostRef, Record, SourceStatus,
};
use crate::config::CveConfig;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use debversion::Version;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;

/// CVEs per run; what is left over follows in the next run.
const BATCH: usize = 50;
/// Ergebnisse gelten höchstens so lange als aktuell (neue Abfrage spätestens nach 6 h).
pub(super) const REFRESH_SECS: u64 = 6 * 3600;

pub struct Osv {
    base: String,
    /// An die geprüfte Adresse gebundener Client (nur bei Spiegel-Override), sonst der gemeinsame.
    client: Option<reqwest::Client>,
    lim: Limits,
    /// Nur Hosts dieses Ökosystems abfragen (z. B. `Debian:13`); sonst alle.
    eco: Option<String>,
}

impl Osv {
    pub fn new(c: &CveConfig) -> Self {
        Self::with_base(c, None, None)
    }

    pub fn with_base(c: &CveConfig, base: Option<String>, client: Option<reqwest::Client>) -> Self {
        Self {
            base: base.unwrap_or_else(|| c.osv_url.trim_end_matches('/').to_owned()),
            client,
            lim: Limits {
                // A single CVE has up to about 500 KB (Ubuntu lists every version).
                max_bytes: 5 * 1024 * 1024,
                timeout: Duration::from_secs(c.request_timeout_secs),
                attempts: c.retries,
                base_delay: Duration::from_millis(c.retry_base_delay_ms),
                retry_after_cap: super::http::RETRY_AFTER_CAP,
            },
            eco: None,
        }
    }

    pub fn with_ecosystem(mut self, eco: Option<String>) -> Self {
        self.eco = eco.filter(|e| !e.is_empty());
        self
    }

    /// The OSV data of one CVE; `None` if OSV does not know it.
    async fn lookup(&self, client: &reqwest::Client, id: &str) -> Result<Option<Value>, FeedError> {
        let url = format!("{}/v1/vulns/{id}", self.base);
        let body: Value = match http::get(client, &url, &[], self.lim).await {
            Ok(f) => serde_json::from_slice(&f.body)
                .map_err(|e| FeedError::Format(format!("kein JSON: {e}")))?,
            Err(FeedError::Http(404)) => return Ok(None),
            Err(e) => return Err(e),
        };
        if body["id"] != id {
            return Err(FeedError::Format(format!("Antwort gehört nicht zu {id}")));
        }
        Ok(Some(body))
    }
}

/// OSV-Ökosystem eines Hosts; `None` für nicht unterstützte Distributionen (z. B. Proxmox-Kernel).
pub fn ecosystem(distro_id: &str, os_version: &str) -> Option<String> {
    match distro_id {
        "ubuntu" => {
            let (year, month) = os_version.split_once('.')?;
            let lts = month == "04" && year.parse::<u32>().ok()? % 2 == 0;
            Some(if lts {
                format!("Ubuntu:{os_version}:LTS")
            } else {
                format!("Ubuntu:{os_version}")
            })
        }
        "debian" => Some(format!("Debian:{}", os_version.split('.').next()?)),
        _ => None,
    }
}

/// OSV id of a CVE in the data of a distribution.
fn osv_id(distro_id: &str, cve: &str) -> Option<String> {
    let prefix = match distro_id {
        "ubuntu" => "UBUNTU",
        "debian" => "DEBIAN",
        _ => return None,
    };
    is_cve_id(cve).then(|| format!("{prefix}-{cve}"))
}

/// What OSV says about one package version. If that cannot be told for sure the answer is "unknown", never "safe".
fn assess(affected: &Value, version: &Version) -> (SourceStatus, Option<String>) {
    const UNCLEAR: (SourceStatus, Option<String>) = (SourceStatus::Unknown, None);
    let mut open = false; // affected by a range that has no fix
    let mut next: Option<(Version, String)> = None; // the fix that is still missing
    let mut done: Option<(Version, String)> = None; // the latest fix that is already in
    for range in affected["ranges"].as_array().into_iter().flatten() {
        if range["type"] != "ECOSYSTEM" {
            continue;
        }
        let mut events = Vec::new();
        for (kind, at) in range["events"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .flatten()
        {
            let Some(text) = at.as_str() else {
                return UNCLEAR;
            };
            let Ok(at) = text.parse::<Version>() else {
                return UNCLEAR;
            };
            match kind.as_str() {
                "introduced" => events.push((at, None)),
                "fixed" if valid_version(text) => events.push((at, Some(text))),
                _ => return UNCLEAR, // e.g. `last_affected`; does not occur for Debian and Ubuntu
            }
        }
        events.sort_by(|a, b| a.0.cmp(&b.0));
        let later = events.iter().position(|e| e.0 > *version);
        let (past, future) = events.split_at(later.unwrap_or(events.len()));
        match past.last() {
            Some((_, None)) => match future.iter().find_map(|(v, f)| Some((v, (*f)?))) {
                Some((v, f)) if next.as_ref().is_none_or(|n| n.0 < *v) => {
                    next = Some((v.clone(), f.to_owned()));
                }
                Some(_) => {}
                None => open = true,
            },
            Some((v, Some(f))) if done.as_ref().is_none_or(|d| d.0 < *v) => {
                done = Some((v.clone(), (*f).to_owned()));
            }
            _ => {}
        }
    }
    if open {
        return (SourceStatus::Vulnerable, None);
    }
    match next.or(done) {
        Some((_, fix)) => (SourceStatus::Fixed, Some(fix)),
        None => UNCLEAR,
    }
}

/// Translates the answer for one CVE; `None` if OSV does not know it. Every host gets an entry, so the CVE counts as asked.
fn record(cve: &str, body: Option<&Value>, hosts: &[&HostRef]) -> Record {
    let entries = hosts
        .iter()
        .map(|h| {
            let eco = ecosystem(&h.distro_id, &h.os_version);
            // Only the entry for exactly this ecosystem and package counts.
            let affected = body
                .and_then(|b| b["affected"].as_array())
                .into_iter()
                .flatten()
                .find(|a| {
                    a["package"]["ecosystem"].as_str() == eco.as_deref()
                        && a["package"]["name"] == h.package.as_str()
                });
            let (status, fix_version) = match (affected, h.version.parse::<Version>()) {
                (Some(a), Ok(v)) => assess(a, &v),
                _ => (SourceStatus::Unknown, None),
            };
            Entry {
                release: h.codename.clone(),
                package: h.package.clone(),
                status,
                fix_version,
                raw: json!({ "found": affected.is_some(), "ecosystem": eco, "queried_version": h.version }),
            }
        })
        .collect();
    let text = |k: &str| body.and_then(|b| b[k].as_str());
    let time = |k: &str| {
        text(k)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc))
    };
    Record {
        cve_id: cve.to_owned(),
        description: text("details")
            .map(|d| truncate(d.trim(), 2000))
            .filter(|d| !d.is_empty()),
        published_at: time("published"),
        updated_at: time("modified"),
        entries,
        ..Record::default()
    }
}

/// What to look up: OSV id -> CVE and the hosts it is about.
type Todo<'a> = BTreeMap<String, (&'a str, Vec<&'a HostRef>)>;

fn digest(todo: &Todo) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    todo.hash(&mut h);
    h.finish()
}

#[async_trait]
impl CveSource for Osv {
    fn name(&self) -> &'static str {
        "osv"
    }

    async fn fetch(
        &self,
        shared: &reqwest::Client,
        state: &FeedState,
        ctx: &FetchCtx,
    ) -> Result<FetchOutcome, FeedError> {
        let client = self.client.as_ref().unwrap_or(shared);
        let mut todo = Todo::new();
        for (cve, host) in &ctx.gaps {
            let Some(host) = ctx.hosts.get(*host) else {
                continue;
            };
            let Some(eco) = ecosystem(&host.distro_id, &host.os_version) else {
                continue;
            };
            let wanted = |want: &str| eco.eq_ignore_ascii_case(want);
            let Some(id) = osv_id(&host.distro_id, cve) else {
                continue;
            };
            if !self.eco.as_deref().is_none_or(wanted) {
                continue;
            }
            if todo.len() < BATCH || todo.contains_key(&id) {
                todo.entry(id).or_insert((cve, Vec::new())).1.push(host);
            }
        }
        if todo.is_empty() {
            return Ok(FetchOutcome::NotModified);
        }
        // Cursor = Hash der Abfragen + 6-Stunden-Fenster: unverändert -> keine neue Anfrage.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let cursor = format!("{:x}:{}", digest(&todo), now / REFRESH_SECS);
        if state.cursor.as_deref() == Some(cursor.as_str()) {
            return Ok(FetchOutcome::NotModified);
        }

        let mut records = Vec::new();
        let mut next = FeedState {
            cursor: Some(cursor),
            ..state.clone()
        };
        for (id, (cve, hosts)) in &todo {
            match self.lookup(client, id).await {
                Ok(body) => records.push(record(cve, body.as_ref(), hosts)),
                Err(e) if records.is_empty() => return Err(e),
                // Keep what has arrived; without the new cursor the next run asks for the rest.
                Err(_) => {
                    next = state.clone();
                    break;
                }
            }
            ctx.progress.beat();
        }
        runs::report_phase(runs::Phase::Parse);
        Ok(FetchOutcome::Records {
            records,
            state: next,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(distro: &str, ver: &str, codename: &str, version: &str) -> HostRef {
        HostRef {
            distro_id: distro.into(),
            os_version: ver.into(),
            codename: codename.into(),
            package: "linux".into(),
            version: version.into(),
        }
    }

    fn load(name: &str) -> Value {
        let text = match name {
            "ubuntu" => include_str!("../../tests/fixtures/osv/query_ubuntu_real.json"),
            _ => include_str!("../../tests/fixtures/osv/query_debian_real.json"),
        };
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn ecosystem_names() {
        assert_eq!(
            ecosystem("ubuntu", "24.04").as_deref(),
            Some("Ubuntu:24.04:LTS")
        );
        assert_eq!(
            ecosystem("ubuntu", "22.04").as_deref(),
            Some("Ubuntu:22.04:LTS")
        );
        assert_eq!(
            ecosystem("ubuntu", "25.10").as_deref(),
            Some("Ubuntu:25.10")
        );
        assert_eq!(
            ecosystem("ubuntu", "23.04").as_deref(),
            Some("Ubuntu:23.04")
        );
        assert_eq!(ecosystem("debian", "13").as_deref(), Some("Debian:13"));
        assert_eq!(ecosystem("proxmox", "9"), None);
    }

    fn entry(name: &str, id: &str, h: &HostRef) -> Entry {
        let all = load(name);
        let vuln = all["vulns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["id"] == id);
        let mut r = record("CVE-2026-1", vuln, &[h]);
        assert_eq!(r.entries.len(), 1);
        r.entries.remove(0)
    }

    /// Echte Antworten; fremde Ökosysteme (Ubuntu Pro) zählen nicht.
    #[test]
    fn real_responses_and_ecosystem_filter() {
        let noble = host("ubuntu", "24.04", "noble", "6.8.0-31.31");
        let e = entry("ubuntu", "UBUNTU-CVE-2020-12351", &noble);
        assert_eq!(
            (e.status, e.fix_version.as_deref(), e.release.as_str()),
            (SourceStatus::Fixed, Some("6.8.0-35.35"), "noble")
        );
        let e = entry("ubuntu", "UBUNTU-CVE-2012-4542", &noble);
        assert_eq!((e.status, e.fix_version), (SourceStatus::Vulnerable, None));

        let trixie = host("debian", "13", "trixie", "6.12.48-1");
        let e = entry("debian", "DEBIAN-CVE-2024-14027", &trixie);
        assert_eq!(e.fix_version.as_deref(), Some("6.12.85-1"));
        // Not listed for this release, or not known at all: unknown, not safe.
        let old = host("debian", "99", "x", "6.12.48-1");
        for id in ["DEBIAN-CVE-2024-14027", "DEBIAN-CVE-1999-1"] {
            assert_eq!(entry("debian", id, &old).status, SourceStatus::Unknown);
        }
    }

    #[test]
    fn assesses_the_installed_version() {
        let aff = |events: Value| json!({"ranges": [{"type": "ECOSYSTEM", "events": events}]});
        let check = |a: &Value, v: &str| {
            let (status, fix) = assess(a, &v.parse().unwrap());
            (status, fix.unwrap_or_default())
        };
        let two = aff(
            json!([{"introduced": "0"}, {"fixed": "6.1.76-1"}, {"introduced": "6.2"}, {"fixed": "6.12.10-1"}]),
        );
        let fixed = |v: &str| (SourceStatus::Fixed, v.to_owned());
        assert_eq!(check(&two, "6.1.10-1"), fixed("6.1.76-1"));
        assert_eq!(check(&two, "6.5.0-1"), fixed("6.12.10-1"));
        // Already contained; the evaluation compares with the installed version.
        assert_eq!(check(&two, "6.1.76-1"), fixed("6.1.76-1"));
        assert_eq!(check(&two, "7.0-1"), fixed("6.12.10-1"));

        let unknown = (SourceStatus::Unknown, String::new());
        for events in [
            json!([{"introduced": "8.0"}]),
            json!([{"introduced": "0"}, {"last_affected": "6.0"}]),
            json!([{"introduced": "0"}, {"fixed": "no version"}]),
            json!([]),
        ] {
            assert_eq!(check(&aff(events.clone()), "7.0-1"), unknown, "{events}");
        }
        assert_eq!(check(&json!({}), "7.0-1"), unknown);
        // One range without a fix is enough to be vulnerable.
        let mixed = json!({"ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.1-1"}]},
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}]},
        ]});
        assert_eq!(
            check(&mixed, "7.0-1"),
            (SourceStatus::Vulnerable, String::new())
        );
    }

    #[test]
    fn osv_ids() {
        assert_eq!(
            osv_id("ubuntu", "CVE-2024-14027").as_deref(),
            Some("UBUNTU-CVE-2024-14027")
        );
        // The id becomes part of the address.
        assert_eq!(osv_id("debian", "../query"), None);
        assert_eq!(osv_id("proxmox", "CVE-2024-14027"), None);
    }
}
