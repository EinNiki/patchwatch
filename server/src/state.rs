use crate::config::Config;
use crate::ratelimit::RateLimiter;
use sqlx::PgPool;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub cfg: Arc<Config>,
    pub limiter: Arc<RateLimiter>,
    pub http: reqwest::Client,
    /// Regelt parallele Feed-Läufe: Distributionsquellen (Debian, Ubuntu) laufen gemeinsam (Lesesperre, je Typ nur eine),
    /// Anreicherungsquellen (OSV, NVD, KEV) und der synchrone Sammelabruf laufen allein (Schreibsperre).
    pub run_gate: Arc<tokio::sync::RwLock<()>>,
    /// Eine Sperre je Quellentyp: zwei Quellen desselben Typs bewerten dieselben Hosts und laufen nie gleichzeitig.
    pub kind_locks:
        Arc<std::sync::Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Live-Ereignisse (JSON-Text) aus Postgres NOTIFY an alle WebSocket-Verbindungen.
    pub live: tokio::sync::broadcast::Sender<Arc<str>>,
    /// Begrenzt gleichzeitige WebSocket-Verbindungen.
    pub live_slots: Arc<tokio::sync::Semaphore>,
    pub software_scan_slots: Arc<tokio::sync::Semaphore>,
    /// Offene Check-in-Long-Polls: höchstens ein wartender Aufruf je Host (neuer ersetzt alten) ...
    pub checkin_waiters: Arc<std::sync::Mutex<std::collections::HashMap<i64, u64>>>,
    /// ... und höchstens `MAX_OPEN_CHECKINS` gleichzeitig; weitere Aufrufe werden sofort beantwortet.
    pub checkin_slots: Arc<tokio::sync::Semaphore>,
    /// Öffentliche Schlüssel des OIDC-Anbieters (JWKS) mit Ablauf und Neuabruf-Begrenzung.
    pub jwks: Arc<crate::oidc::JwksCache>,
    /// Zugang zu den Registries für die Image-Prüfung (Tests setzen hier einen lokalen Mock).
    pub registries: crate::containers::registry::Registries,
}

/// Globale Obergrenze offener Check-in-Long-Polls.
pub const MAX_OPEN_CHECKINS: usize = 256;

impl AppState {
    pub fn new(pool: PgPool, cfg: Config) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .user_agent(concat!(
                "patchwatch-server/",
                env!("CARGO_PKG_VERSION"),
                " (+https://github.com/EinNiki/patchwatch)"
            ))
            .build()?;
        Ok(Self {
            pool,
            cfg: Arc::new(cfg),
            limiter: Arc::new(RateLimiter::default()),
            http,
            run_gate: Arc::default(),
            kind_locks: Arc::default(),
            live: tokio::sync::broadcast::channel(256).0,
            live_slots: Arc::new(tokio::sync::Semaphore::new(64)),
            software_scan_slots: Arc::new(tokio::sync::Semaphore::new(2)),
            checkin_waiters: Arc::default(),
            checkin_slots: Arc::new(tokio::sync::Semaphore::new(MAX_OPEN_CHECKINS)),
            jwks: Arc::default(),
            registries: crate::containers::registry::Registries::production(),
        })
    }
}
