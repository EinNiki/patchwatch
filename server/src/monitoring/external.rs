//! Externe Checks des Servers: Erreichbarkeit per Ping (ICMP-Echo), TCP-Verbindung oder HTTP(S)-Abruf.
//!
//! Schutz gegen Missbrauch (der Server soll kein Werkzeug zum Abtasten des internen Netzes sein):
//! * Ziele werden bei **jedem** Lauf aufgelöst, jede Adresse geprüft und die Verbindung auf genau diese Adressen
//!   festgelegt (kein zweites DNS-Lookup, Schutz vor DNS-Rebinding).
//! * Öffentliche Adressen sind erlaubt; interne (privat, CGNAT, ULA …) nur, wenn Name, Adresse oder Netz in
//!   `PATCHWATCH_MONITOR_ALLOWED_TARGETS` steht. Loopback, Link-Local (inkl. 169.254.169.254), Multicast und
//!   unspezifizierte Adressen bleiben immer gesperrt.
//! * HTTP: keine Weiterleitungen, kein Umgebungs-Proxy, der Inhalt der Antwort wird nie gelesen (nur der Status).
//! * Höchstens `MAX_EXTERNAL` Checks, Intervall ab 60 s, Timeout höchstens 10 s, höchstens `CONCURRENCY` gleichzeitig.
use super::settings::Settings;
use super::store::{self, Incoming, Source};
use crate::notify::ssrf;
use crate::state::AppState;
use chrono::Utc;
use nagios_plugin::State;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const MAX_EXTERNAL: i64 = 100;
pub const CONCURRENCY: usize = 8;
pub const INTERVAL_RANGE: std::ops::RangeInclusive<i64> = 60..=86_400;
pub const TIMEOUT_RANGE: std::ops::RangeInclusive<i64> = 1..=10;
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);
const PINGS: u16 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Allow {
    Host(String),
    Net(IpAddr, u8),
}

/// Erlaubte interne Ziele (aus `PATCHWATCH_MONITOR_ALLOWED_TARGETS`).
#[derive(Debug, Clone, Default)]
pub struct Policy {
    entries: Vec<Allow>,
    /// Nur in Unit-Tests (lokale Testserver); im Betrieb nicht einstellbar.
    permit_loopback: bool,
}

/// IPv4-gemappte IPv6-Adressen wie IPv4 behandeln.
pub(crate) fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

pub(crate) fn in_net(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (canonical(ip), net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(bits))
            };
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(bits))
            };
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

/// Hostname (auch einteilig wie `nas`) oder IP-Adresse.
pub fn valid_host(s: &str) -> bool {
    if s.parse::<IpAddr>().is_ok() {
        return true;
    }
    (1..=253).contains(&s.len())
        && s.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

impl Policy {
    /// Einträge: exakter Name oder IP, oder Netz in CIDR-Schreibweise (`192.168.1.0/24`, `fd00::/8`).
    pub fn parse(list: &[String]) -> Result<Self, String> {
        let mut entries = Vec::new();
        for raw in list {
            let e = raw.trim().to_ascii_lowercase();
            if let Some((net, bits)) = e.split_once('/') {
                let net: IpAddr = net
                    .parse()
                    .map_err(|_| format!("MONITOR_ALLOWED_TARGETS: ungültiges Netz {raw}"))?;
                let max = if net.is_ipv4() { 32 } else { 128 };
                let bits: u8 = bits.parse().ok().filter(|b| *b <= max).ok_or_else(|| {
                    format!("MONITOR_ALLOWED_TARGETS: ungültige Präfixlänge in {raw}")
                })?;
                entries.push(Allow::Net(canonical(net), bits));
            } else if valid_host(&e) {
                entries.push(Allow::Host(e));
            } else {
                return Err(format!("MONITOR_ALLOWED_TARGETS: ungültiger Eintrag {raw}"));
            }
        }
        Ok(Self {
            entries,
            permit_loopback: false,
        })
    }

    /// Darf zu `ip` (aufgelöst aus `host`) verbunden werden?
    pub fn check(&self, host: &str, ip: IpAddr) -> Result<(), &'static str> {
        let ip = canonical(ip);
        if ssrf::always_blocked(ip) && !(self.permit_loopback && ip.is_loopback()) {
            return Err("gesperrte Adresse (Loopback, Link-Local, Multicast)");
        }
        if ssrf::is_global(ip) || (self.permit_loopback && ip.is_loopback()) {
            return Ok(());
        }
        let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
        let listed = self.entries.iter().any(|e| match e {
            Allow::Host(h) => *h == host || h.parse::<IpAddr>().is_ok_and(|a| canonical(a) == ip),
            Allow::Net(n, b) => in_net(ip, *n, *b),
        });
        if listed {
            Ok(())
        } else {
            Err("internes Ziel nicht freigegeben (PATCHWATCH_MONITOR_ALLOWED_TARGETS)")
        }
    }

    /// Löst `host` auf und prüft **alle** Adressen; eine gesperrte Adresse verbietet das ganze Ziel.
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        let bare = host.trim_matches(['[', ']']);
        let ips: Vec<IpAddr> = match bare.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((bare, port)))
                .await
                .map_err(|_| "Name nicht auflösbar (Zeitüberschreitung)".to_owned())?
                .map_err(|_| "Name nicht auflösbar".to_owned())?
                .map(|a| a.ip())
                .collect(),
        };
        if ips.is_empty() {
            return Err("Name nicht auflösbar".into());
        }
        for ip in &ips {
            self.check(bare, *ip).map_err(str::to_owned)?;
        }
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }
}

/// Ein Ergebnis im Plugin-Format (Exit-Code und Ausgabe), damit externe Checks denselben Weg nehmen wie alle anderen.
#[derive(Debug, Clone, PartialEq)]
pub struct Probe {
    pub state: State,
    pub output: String,
}

fn probe(state: State, output: String) -> Probe {
    Probe { state, output }
}

pub async fn tcp(addrs: &[SocketAddr], timeout: Duration) -> Probe {
    let start = Instant::now();
    let mut last = "nicht erreichbar".to_owned();
    for a in addrs {
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, tokio::net::TcpStream::connect(a)).await {
            Ok(Ok(_)) => {
                let t = start.elapsed().as_secs_f64();
                return probe(
                    State::Ok,
                    format!(
                        "TCP OK - Port {} antwortet nach {:.0} ms | time={t:.6}s;;;0",
                        a.port(),
                        t * 1000.0
                    ),
                );
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                last = "Verbindung abgelehnt".into();
            }
            Ok(Err(_)) => last = "nicht erreichbar".into(),
            Err(_) => last = format!("Zeitüberschreitung nach {} s", timeout.as_secs()),
        }
    }
    probe(State::Critical, format!("TCP CRITICAL - {last}"))
}

pub async fn http(url: &reqwest::Url, addrs: &[SocketAddr], timeout: Duration) -> Probe {
    let target = ssrf::Target {
        url: url.clone(),
        host: url.host_str().unwrap_or_default().to_owned(),
        addrs: addrs.to_vec(),
    };
    let client = match ssrf::pinned_client(&target) {
        Ok(c) => c,
        Err(_) => {
            return probe(
                State::Unknown,
                "HTTP UNKNOWN - Client nicht erstellbar".into(),
            )
        }
    };
    let start = Instant::now();
    let resp = tokio::time::timeout(timeout, client.get(url.clone()).send()).await;
    let t = start.elapsed().as_secs_f64();
    match resp {
        Err(_) => probe(
            State::Critical,
            format!(
                "HTTP CRITICAL - Zeitüberschreitung nach {} s",
                timeout.as_secs()
            ),
        ),
        Ok(Err(e)) => {
            let why = if e.is_connect() {
                "Verbindung fehlgeschlagen"
            } else if e.is_timeout() {
                "Zeitüberschreitung"
            } else {
                "Anfrage fehlgeschlagen (TLS oder Protokoll)"
            };
            probe(State::Critical, format!("HTTP CRITICAL - {why}"))
        }
        Ok(Ok(r)) => {
            // Der Inhalt wird nie gelesen; nur Status und Zeit bis zum Antwortkopf zählen.
            let code = r.status().as_u16();
            let state = match code {
                200..=399 => State::Ok,
                400..=499 => State::Warning,
                _ => State::Critical,
            };
            probe(
                state,
                format!(
                    "HTTP {} - Status {code} nach {:.0} ms | time={t:.6}s;;;0",
                    state.name(),
                    t * 1000.0
                ),
            )
        }
    }
}

/// ICMP-Echo über einen ungebundenen Datagramm-Socket (ohne Root; erlaubt, wenn die Gruppe des Prozesses in
/// `net.ipv4.ping_group_range` liegt, was Docker und aktuelle Distributionen standardmäßig setzen). Der Kernel setzt
/// Kennung und Prüfsumme selbst.
pub async fn ping(ip: IpAddr, timeout: Duration) -> Probe {
    tokio::task::spawn_blocking(move || ping_blocking(ip, timeout))
        .await
        .unwrap_or_else(|_| probe(State::Unknown, "PING UNKNOWN - interner Fehler".into()))
}

fn ping_blocking(ip: IpAddr, timeout: Duration) -> Probe {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::io::{Read, Write};
    let (domain, proto, req, rep) = match ip {
        IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4, 8u8, 0u8),
        IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6, 128u8, 129u8),
    };
    let mut sock = match Socket::new(domain, Type::DGRAM, Some(proto)) {
        Ok(s) => s,
        Err(_) => {
            return probe(
                State::Unknown,
                "PING UNKNOWN - ICMP nicht erlaubt (net.ipv4.ping_group_range)".into(),
            )
        }
    };
    let per = timeout / u32::from(PINGS);
    if sock.set_read_timeout(Some(per)).is_err()
        || sock.connect(&SocketAddr::new(ip, 0).into()).is_err()
    {
        return probe(
            State::Unknown,
            "PING UNKNOWN - Ziel nicht erreichbar".into(),
        );
    }
    let mut times = Vec::new();
    for seq in 0..PINGS {
        let mut pkt = [0u8; 16];
        pkt[0] = req;
        pkt[6..8].copy_from_slice(&seq.to_be_bytes());
        pkt[8..16].copy_from_slice(b"patchwat");
        let start = Instant::now();
        if sock.write_all(&pkt).is_err() {
            continue;
        }
        let mut buf = [0u8; 128];
        // Antworten früherer Pakete überspringen, bis die passende Sequenz kommt oder die Zeit abläuft.
        while start.elapsed() < per {
            match sock.read(&mut buf) {
                Ok(n) if n >= 8 && buf[0] == rep && buf[6..8] == seq.to_be_bytes() => {
                    times.push(start.elapsed().as_secs_f64());
                    break;
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
    }
    let got = times.len() as u16;
    let loss = f64::from(PINGS - got) * 100.0 / f64::from(PINGS);
    if got == 0 {
        return probe(
            State::Critical,
            format!("PING CRITICAL - keine Antwort ({PINGS} Pakete) | pl=100%;;;0;100"),
        );
    }
    let avg = times.iter().sum::<f64>() / times.len() as f64;
    let state = if got < PINGS {
        State::Warning
    } else {
        State::Ok
    };
    probe(
        state,
        format!(
            "PING {} - {got}/{PINGS} Antworten, Mittel {:.1} ms | rta={avg:.6}s;;;0 pl={loss:.0}%;;;0;100",
            state.name(),
            avg * 1000.0
        ),
    )
}

/// Konfiguration eines externen Checks, wie sie in der Datenbank steht.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Spec {
    pub id: i64,
    pub host_id: Option<i64>,
    pub ext_type: String,
    pub ext_target: String,
    pub ext_port: Option<i32>,
    pub ext_timeout_secs: i16,
}

/// Führt einen Check aus (Auflösung und Adressprüfung eingeschlossen).
pub async fn run_one(spec: &Spec, policy: &Policy) -> Probe {
    let timeout = Duration::from_secs(spec.ext_timeout_secs.clamp(1, 10) as u64);
    let deny = |why: String| {
        probe(
            State::Unknown,
            format!("UNKNOWN - Ziel nicht geprüft: {why}"),
        )
    };
    match spec.ext_type.as_str() {
        "http" => {
            let url = match ssrf::parse_url(&spec.ext_target, true) {
                Ok(u) => u,
                Err(e) => return deny(e.message().to_owned()),
            };
            let host = url.host_str().unwrap_or_default().to_owned();
            let port = url.port_or_known_default().unwrap_or(443);
            match policy.resolve(&host, port).await {
                Ok(addrs) => http(&url, &addrs, timeout).await,
                Err(e) => deny(e),
            }
        }
        "tcp" => {
            let port = spec
                .ext_port
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(0);
            if port == 0 {
                return deny("Port fehlt".into());
            }
            match policy.resolve(&spec.ext_target, port).await {
                Ok(addrs) => tcp(&addrs, timeout).await,
                Err(e) => deny(e),
            }
        }
        "ping" => match policy.resolve(&spec.ext_target, 0).await {
            Ok(addrs) => ping(addrs[0].ip(), timeout).await,
            Err(e) => deny(e),
        },
        _ => deny("unbekannter Typ".into()),
    }
}

/// Beansprucht fällige Checks atomar (auch bei mehreren Server-Instanzen nur einmal) und setzt den nächsten Termin.
async fn claim(pool: &sqlx::PgPool) -> sqlx::Result<Vec<Spec>> {
    sqlx::query_as(
        "UPDATE monitor_services s SET next_check_at = now() + make_interval(secs => s.interval_secs) \
         WHERE s.id IN (SELECT id FROM monitor_services WHERE kind = 'external' AND retired_at IS NULL \
             AND (next_check_at IS NULL OR next_check_at <= now()) \
             ORDER BY next_check_at NULLS FIRST LIMIT 32 FOR UPDATE SKIP LOCKED) \
         RETURNING s.id, s.host_id, s.ext_type, s.ext_target, s.ext_port, s.ext_timeout_secs",
    )
    .fetch_all(pool)
    .await
}

async fn record(pool: &sqlx::PgPool, spec: &Spec, p: &Probe, duration_ms: i64) -> sqlx::Result<()> {
    let set = Settings::load(pool).await;
    let mut inc = Incoming::from_output(p.state, p.output.as_bytes(), Utc::now(), Source::External);
    inc.duration_ms = Some(duration_ms);
    let mut tx = pool.begin().await?;
    store::apply(&mut tx, spec.id, &inc, &set).await?;
    crate::live::notify(&mut tx, "service_state", spec.host_id, None).await;
    tx.commit().await
}

/// Hintergrundschleife: alle 5 s fällige externe Checks ausführen.
pub async fn run(state: AppState) {
    let policy = match Policy::parse(&state.cfg.monitor_allowed_targets) {
        Ok(p) => Arc::new(p),
        Err(e) => {
            tracing::error!(error = %e, "Externe Checks abgeschaltet");
            return;
        }
    };
    let slots = Arc::new(tokio::sync::Semaphore::new(CONCURRENCY));
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tick.tick().await;
        let due = match claim(&state.pool).await {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(error = %e, "Externe Checks: Abfrage fehlgeschlagen");
                continue;
            }
        };
        for spec in due {
            let Ok(permit) = slots.clone().acquire_owned().await else {
                return;
            };
            let (pool, policy) = (state.pool.clone(), policy.clone());
            tokio::spawn(async move {
                let start = Instant::now();
                let p = run_one(&spec, &policy).await;
                if let Err(e) = record(&pool, &spec, &p, start.elapsed().as_millis() as i64).await {
                    tracing::warn!(service = spec.id, error = %e, "Externer Check nicht gespeichert");
                }
                drop(permit);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local() -> Policy {
        Policy {
            entries: vec![],
            permit_loopback: true,
        }
    }

    #[test]
    fn internal_targets_need_the_allowlist_and_some_never_pass() {
        let p = Policy::parse(&[
            "nas.lan".into(),
            "192.168.1.0/24".into(),
            "10.0.0.5".into(),
            "fd00::/8".into(),
        ])
        .unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(p.check("example.org", ip("93.184.215.14")).is_ok());
        assert!(p.check("x", ip("192.168.1.77")).is_ok());
        assert!(p.check("x", ip("192.168.2.1")).is_err());
        assert!(p.check("x", ip("10.0.0.5")).is_ok());
        assert!(p.check("x", ip("10.0.0.6")).is_err());
        assert!(p.check("nas.lan", ip("172.16.0.9")).is_ok());
        assert!(p.check("x", ip("fd12::1")).is_ok());
        assert!(
            p.check("x", ip("::ffff:192.168.1.5")).is_ok(),
            "IPv4-mapped"
        );
        for blocked in [
            "127.0.0.1",
            "169.254.169.254",
            "::1",
            "fe80::1",
            "0.0.0.0",
            "224.0.0.1",
        ] {
            assert!(p.check("x", ip(blocked)).is_err(), "{blocked}");
        }
        // Auch eine Freigabe des ganzen Adressraums öffnet Loopback und Metadaten nicht.
        let all = Policy::parse(&["0.0.0.0/0".into(), "::/0".into()]).unwrap();
        assert!(all.check("x", ip("169.254.169.254")).is_err());
        assert!(all.check("localhost", ip("127.0.0.1")).is_err());
        assert!(all.check("x", ip("10.1.2.3")).is_ok());
        for bad in ["10.0.0.0/33", "nope/8", "a b", "-x.lan", "x..y"] {
            assert!(Policy::parse(&[bad.into()]).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn names_resolving_to_blocked_addresses_are_refused() {
        let p = Policy::default();
        assert!(p.resolve("localhost", 80).await.is_err());
        assert!(p.resolve("127.0.0.1", 80).await.is_err());
        assert!(p.resolve("10.0.0.1", 80).await.is_err());
        assert!(p.resolve("[::1]", 80).await.is_err());
    }

    #[tokio::test]
    async fn tcp_open_closed_and_timeout() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = l.local_addr().unwrap();
        let ok = tcp(&[open], Duration::from_secs(2)).await;
        assert_eq!(ok.state, State::Ok, "{}", ok.output);
        assert!(nagios_plugin::parse_output(ok.output.as_bytes()).perf[0].label == "time");
        drop(l);
        let closed = tcp(&[open], Duration::from_secs(2)).await;
        assert_eq!(closed.state, State::Critical);
        assert!(closed.output.contains("abgelehnt"), "{}", closed.output);
    }

    #[tokio::test]
    async fn http_status_maps_to_states_without_following_redirects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn serve(status: &'static str) -> SocketAddr {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let body = format!(
                        "HTTP/1.1 {status}\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(body.as_bytes()).await;
                }
            });
            a
        }
        for (status, want) in [
            ("200 OK", State::Ok),
            ("302 Found", State::Ok),
            ("404 Not Found", State::Warning),
            ("503 Service Unavailable", State::Critical),
        ] {
            let a = serve(status).await;
            let url: reqwest::Url = format!("http://127.0.0.1:{}/health", a.port())
                .parse()
                .unwrap();
            let p = http(&url, &[a], Duration::from_secs(3)).await;
            assert_eq!(p.state, want, "{status}: {}", p.output);
        }
        // Hängender Server: Zeitüberschreitung innerhalb des Timeouts.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move {
            let _keep = l.accept().await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let url: reqwest::Url = format!("http://127.0.0.1:{}/", a.port()).parse().unwrap();
        let start = Instant::now();
        let p = http(&url, &[a], Duration::from_secs(1)).await;
        assert_eq!(p.state, State::Critical);
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn run_one_refuses_internal_targets_before_connecting() {
        let spec = |t: &str, target: &str, port: Option<i32>| Spec {
            id: 1,
            host_id: None,
            ext_type: t.into(),
            ext_target: target.into(),
            ext_port: port,
            ext_timeout_secs: 1,
        };
        let p = Policy::default();
        for s in [
            spec("tcp", "127.0.0.1", Some(22)),
            spec("tcp", "192.168.1.1", Some(22)),
            spec("ping", "169.254.169.254", None),
            spec("http", "http://10.0.0.1/", None),
            spec("http", "file:///etc/passwd", None),
            spec("tcp", "example.org", None),
        ] {
            let r = run_one(&s, &p).await;
            assert_eq!(r.state, State::Unknown, "{s:?}");
            assert!(r.output.contains("nicht geprüft"), "{}", r.output);
        }
        // Mit Testfreigabe für Loopback geht derselbe Weg bis zur Verbindung.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = i32::from(l.local_addr().unwrap().port());
        let r = run_one(&spec("tcp", "127.0.0.1", Some(port)), &local()).await;
        assert_eq!(r.state, State::Ok, "{}", r.output);
    }

    #[tokio::test]
    async fn ping_loopback_when_icmp_sockets_are_allowed() {
        let p = ping("127.0.0.1".parse().unwrap(), Duration::from_secs(3)).await;
        // Ohne Freigabe in ping_group_range ist UNKNOWN die richtige Antwort, nie OK.
        assert!(
            p.state == State::Ok
                || (p.state == State::Unknown && p.output.contains("ping_group_range")),
            "{}",
            p.output
        );
    }
}
