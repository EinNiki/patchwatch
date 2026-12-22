//! Debian Security Tracker (`/tracker/data/json`, ca. 87 MB entpackt, 14 MB gzip).
//! Liefert keinen ETag, aber `Last-Modified` (geprüft); `If-Modified-Since` ergibt bei Unverändertem 304.
//! Geparst wird schon während des Ladens, jeweils ein CVE; alle Softwarepakete werden berücksichtigt.

use super::http::{self, header_str, Answer, Limits};
use super::stream::{self, Emit};
use super::{
    is_cve_id, truncate, valid_source_package, valid_version, CveSource, Entry, FeedError,
    FeedState, FetchCtx, FetchOutcome, Record, SourceStatus,
};
use crate::config::CveConfig;
use async_trait::async_trait;
use reqwest::header::{HeaderValue, IF_MODIFIED_SINCE};
use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, Visitor};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufReader, Read};
use std::time::Duration;

pub struct Debian {
    url: String,
    lim: Limits,
}

impl Debian {
    pub fn new(c: &CveConfig) -> Self {
        Self {
            url: c.debian_url.clone(),
            lim: Limits {
                max_bytes: c.debian_max_bytes,
                timeout: Duration::from_secs(c.request_timeout_secs),
                attempts: c.retries,
                base_delay: Duration::from_millis(c.retry_base_delay_ms),
                retry_after_cap: super::http::RETRY_AFTER_CAP,
            },
        }
    }
}

#[derive(Deserialize)]
struct DebCve {
    description: Option<String>,
    #[serde(default)]
    releases: BTreeMap<String, DebRelease>,
}

#[derive(Deserialize)]
struct DebRelease {
    #[serde(default)]
    status: String,
    fixed_version: Option<String>,
    urgency: Option<String>,
    /// Version des Quellpakets je Suite (z. B. `trixie`, `trixie-security`), wie der Tracker sie führt.
    #[serde(default)]
    repositories: BTreeMap<String, String>,
}

/// Status je Suite. Der Tracker führt nur EINEN Status und EINE Fix-Version je Release; die Seite des Trackers leitet
/// den Status je Suite aus dem Vergleich der Suite-Version mit der Fix-Version ab. Dasselbe geschieht hier:
/// Suite-Version >= Fix-Version ist gefixt (Archiv UND Security getrennt), darunter verwundbar.
fn suites(r: &DebRelease) -> Option<Value> {
    if r.repositories.is_empty() {
        return None;
    }
    let fix = r
        .fixed_version
        .as_deref()
        .filter(|f| r.status == "resolved" && *f != "0")
        .and_then(|f| f.parse::<debversion::Version>().ok());
    let out: serde_json::Map<String, Value> = r
        .repositories
        .iter()
        .map(|(suite, ver)| {
            let status = match (r.status.as_str(), r.fixed_version.as_deref()) {
                ("resolved", Some("0")) => "not_affected",
                ("resolved", Some(_)) => match (&fix, ver.parse::<debversion::Version>()) {
                    (Some(f), Ok(v)) if v >= *f => "fixed",
                    (Some(_), Ok(_)) => "vulnerable",
                    _ => "unknown",
                },
                ("open", _) => "vulnerable",
                _ => "unknown",
            };
            (suite.clone(), json!({ "version": ver, "status": status }))
        })
        .collect();
    Some(Value::Object(out))
}

fn map_status(r: &DebRelease) -> (SourceStatus, Option<String>) {
    match (r.status.as_str(), r.fixed_version.as_deref()) {
        // "0" heißt im Tracker: war nie betroffen.
        ("resolved", Some("0")) => (SourceStatus::NotAffected, None),
        ("resolved", Some(v)) if valid_version(v) => (SourceStatus::Fixed, Some(v.to_owned())),
        ("open", _) => (SourceStatus::Vulnerable, None),
        // "undetermined" und jede unerwartete Kombination bleiben UNKNOWN, nie grün.
        _ => (SourceStatus::Unknown, None),
    }
}

fn urgency_rank(u: &str) -> u8 {
    match u {
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "unimportant" => 1,
        _ => 0,
    }
}

/// Everything the tracker says about one CVE in one source package.
fn record(cve_id: String, package: &str, c: DebCve) -> Record {
    let mut best = (0, None::<String>);
    let entries = c
        .releases
        .iter()
        .map(|(rel, r)| {
            let (status, fix_version) = map_status(r);
            if let Some(u) = r.urgency.as_deref() {
                if urgency_rank(u) > best.0 {
                    best = (urgency_rank(u), Some(u.to_owned()));
                }
            }
            let mut raw = json!({ "status": r.status, "fixed_version": r.fixed_version, "urgency": r.urgency });
            if let Some(su) = suites(r) {
                raw["suites"] = su;
            }
            Entry {
                release: rel.clone(),
                package: package.to_owned(),
                status,
                fix_version,
                raw,
            }
        })
        .collect();
    Record {
        cve_id,
        description: c
            .description
            .as_deref()
            .map(|d| truncate(d.trim(), 2000))
            .filter(|d| !d.is_empty()),
        priority: best.1,
        entries,
        ..Record::default()
    }
}

/// The whole file: package -> CVE -> details. The value says whether the package `linux` has any entries.
struct Root<'a>(Emit<'a>);

impl<'de> Visitor<'de> for Root<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("ein Objekt Paket -> CVE -> Details")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let mut saw_linux = false;
        while let Some(name) = map.next_key::<String>()? {
            if !valid_source_package(&name) {
                map.next_value::<IgnoredAny>()?;
                continue;
            }
            let emit = &mut *self.0;
            let found = map.next_value_seed(Package { name: &name, emit })?;
            saw_linux |= found && name == "linux";
        }
        Ok(saw_linux)
    }
}

/// One source package: CVE -> details. The value says whether it has any entries.
struct Package<'a> {
    name: &'a str,
    emit: Emit<'a>,
}

impl<'de> DeserializeSeed<'de> for Package<'_> {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Package<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("ein Objekt CVE -> Details")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let mut found = false;
        while let Some((id, cve)) = map.next_entry::<String, DebCve>()? {
            found = true;
            // z. B. "TEMP-0000000-…" überspringen
            if is_cve_id(&id) {
                (self.emit)(record(id, self.name, cve)).map_err(A::Error::custom)?;
            }
        }
        Ok(found)
    }
}

/// Reads the file from beginning to end. What `emit` has received counts only if this succeeds.
fn parse(input: impl Read, emit: Emit) -> Result<(), FeedError> {
    let mut de = serde_json::Deserializer::from_reader(BufReader::with_capacity(64 * 1024, input));
    let saw_linux = de
        .deserialize_map(Root(emit))
        .and_then(|found| de.end().map(|()| found))
        .map_err(|e| FeedError::Format(e.to_string()))?;
    // Ohne `linux`-Eintrag hat sich das Format geändert; nicht stillschweigend alles als "weg" werten.
    if !saw_linux {
        return Err(FeedError::Format(
            "kein Eintrag für das Quellpaket `linux`".into(),
        ));
    }
    Ok(())
}

impl Debian {
    /// One attempt to load the file. If it fails, its part of the staging area does not count.
    async fn load(
        &self,
        client: &reqwest::Client,
        state: &FeedState,
        ctx: &FetchCtx,
    ) -> Result<FetchOutcome, FeedError> {
        let mut req = client.get(&self.url);
        if let Some(Ok(date)) = state.last_modified.as_deref().map(HeaderValue::from_str) {
            req = req.header(IF_MODIFIED_SINCE, date);
        }
        let body = match http::open(req, self.lim).await? {
            Answer::NotModified(_) => return Ok(FetchOutcome::NotModified),
            Answer::Data(body) => body,
        };
        let last_modified = header_str(body.headers(), "last-modified");
        let mut part = ctx.stage.part().await?;
        stream::import(body, &mut part, &ctx.progress, |input, out| {
            parse(input, &mut |r| out.push(r))
        })
        .await?;
        part.keep().await;
        Ok(FetchOutcome::Records {
            records: Vec::new(),
            state: FeedState {
                last_modified,
                ..state.clone()
            },
        })
    }
}

#[async_trait]
impl CveSource for Debian {
    fn name(&self) -> &'static str {
        "debian"
    }

    async fn fetch(
        &self,
        client: &reqwest::Client,
        state: &FeedState,
        ctx: &FetchCtx,
    ) -> Result<FetchOutcome, FeedError> {
        http::retry(self.lim, || self.load(client, state, ctx)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All records of a file, or the error.
    fn parse(bytes: &[u8]) -> Result<Vec<Record>, FeedError> {
        let mut records = Vec::new();
        super::parse(bytes, &mut |r| {
            records.push(r);
            Ok(())
        })?;
        Ok(records)
    }

    fn parsed() -> Vec<Record> {
        parse(include_bytes!(
            "../../tests/fixtures/debian/tracker_subset_real.json"
        ))
        .unwrap()
    }

    fn entry<'a>(rs: &'a [Record], cve: &str, pkg: &str, rel: &str) -> &'a Entry {
        rs.iter()
            .filter(|r| r.cve_id == cve)
            .flat_map(|r| &r.entries)
            .find(|e| e.package == pkg && e.release == rel)
            .unwrap_or_else(|| panic!("{cve} {pkg} {rel}"))
    }

    /// Echte Tracker-Daten: auch Anwendungen, Nicht-CVE-IDs (TEMP-…) übersprungen.
    #[test]
    fn real_subset_filters_packages_and_ids() {
        let rs = parsed();
        assert!(rs.iter().all(|r| r.cve_id.starts_with("CVE-")));
        assert!(rs
            .iter()
            .flat_map(|r| &r.entries)
            .any(|e| e.package == "openssl"));
        assert!(rs
            .iter()
            .flat_map(|r| &r.entries)
            .all(|e| valid_source_package(&e.package)));
    }

    #[test]
    fn real_trixie_statuses() {
        let rs = parsed();
        let e = entry(&rs, "CVE-2024-1086", "linux", "trixie");
        assert_eq!(
            (e.status, e.fix_version.as_deref()),
            (SourceStatus::Fixed, Some("6.6.15-1"))
        );
        assert_eq!(
            entry(&rs, "CVE-2004-0230", "linux", "trixie").status,
            SourceStatus::Vulnerable
        );
        assert_eq!(
            entry(&rs, "CVE-2020-0347", "linux", "trixie").status,
            SourceStatus::Unknown
        );
        let zero = entry(&rs, "CVE-2003-1604", "linux", "trixie");
        assert_eq!(
            (zero.status, zero.fix_version.as_deref()),
            (SourceStatus::NotAffected, None)
        );
    }

    #[test]
    fn format_change_is_an_error_not_silence() {
        assert!(matches!(parse(b"[]"), Err(FeedError::Format(_))));
        assert!(matches!(
            parse(b"{\"openssl\":{}}"),
            Err(FeedError::Format(_))
        ));
        assert!(matches!(
            parse(b"{\"linux\":{}}"),
            Err(FeedError::Format(_))
        ));
        assert!(matches!(parse(b"kein json"), Err(FeedError::Format(_))));
    }

    #[test]
    fn unexpected_status_combinations_stay_unknown() {
        let r = |status: &str, fv: Option<&str>| DebRelease {
            status: status.into(),
            fixed_version: fv.map(str::to_owned),
            urgency: None,
            repositories: BTreeMap::new(),
        };
        assert_eq!(map_status(&r("resolved", None)).0, SourceStatus::Unknown);
        assert_eq!(
            map_status(&r("resolved", Some("kaputt version"))).0,
            SourceStatus::Unknown
        );
        assert_eq!(map_status(&r("neu", None)).0, SourceStatus::Unknown);
    }

    fn rel(status: &str, fv: Option<&str>, repos: &[(&str, &str)]) -> DebRelease {
        DebRelease {
            status: status.into(),
            fixed_version: fv.map(str::to_owned),
            urgency: None,
            repositories: repos
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    fn st(v: &Value, suite: &str) -> String {
        v[suite]["status"].as_str().unwrap_or("fehlt").to_owned()
    }

    /// Archiv unter der Fix-Version (verwundbar), Security darüber (gefixt): beide Suiten getrennt festgehalten.
    #[test]
    fn suites_archive_open_security_fixed() {
        let v = suites(&rel(
            "resolved",
            Some("6.12.113-1"),
            &[("trixie", "6.12.107-1"), ("trixie-security", "6.12.115-2")],
        ))
        .unwrap();
        assert_eq!(st(&v, "trixie"), "vulnerable");
        assert_eq!(st(&v, "trixie-security"), "fixed");
        assert_eq!(v["trixie"]["version"], "6.12.107-1");
    }

    #[test]
    fn suites_only_archive_only_security_equal_and_both_open() {
        // nur Archiv (z. B. forky/sid): keine Security-Suite erfunden
        let v = suites(&rel("resolved", Some("7.2.10-1"), &[("sid", "7.2.10-1")])).unwrap();
        assert_eq!(st(&v, "sid"), "fixed");
        assert!(v.get("sid-security").is_none());
        // nur Security
        let v = suites(&rel(
            "resolved",
            Some("1.0-1"),
            &[("trixie-security", "1.0-2")],
        ))
        .unwrap();
        assert_eq!(st(&v, "trixie-security"), "fixed");
        assert!(v.get("trixie").is_none());
        // beide gleich (beide gefixt)
        let v = suites(&rel(
            "resolved",
            Some("1.0-1"),
            &[("trixie", "1.0-1"), ("trixie-security", "1.0-1")],
        ))
        .unwrap();
        assert_eq!(
            (st(&v, "trixie"), st(&v, "trixie-security")),
            ("fixed".into(), "fixed".into())
        );
        // beide offen (Tracker: open)
        let v = suites(&rel(
            "open",
            None,
            &[("trixie", "1.0-1"), ("trixie-security", "1.0-2")],
        ))
        .unwrap();
        assert_eq!(
            (st(&v, "trixie"), st(&v, "trixie-security")),
            ("vulnerable".into(), "vulnerable".into())
        );
        // Fix nur in einem Zwischenarchiv: weder Archiv noch Security enthalten ihn
        let v = suites(&rel(
            "resolved",
            Some("2.0-1"),
            &[("trixie", "1.0-1"), ("trixie-security", "1.0-2")],
        ))
        .unwrap();
        assert_eq!(
            (st(&v, "trixie"), st(&v, "trixie-security")),
            ("vulnerable".into(), "vulnerable".into())
        );
        // "0" = nie betroffen, kaputte Version = unbekannt, nie grün; ohne Suiten keine Angabe
        let v = suites(&rel("resolved", Some("0"), &[("trixie", "1.0-1")])).unwrap();
        assert_eq!(st(&v, "trixie"), "not_affected");
        let v = suites(&rel(
            "resolved",
            Some("1.0-1"),
            &[("trixie", "kaputt version")],
        ))
        .unwrap();
        assert_eq!(st(&v, "trixie"), "unknown");
        assert!(suites(&rel("resolved", Some("1.0-1"), &[])).is_none());
    }
}
