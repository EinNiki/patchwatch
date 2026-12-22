use super::runs::{self, Phase};
use super::FeedError;
use axum::body::Bytes;
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Client, RequestBuilder, Response, StatusCode};
use std::future::Future;
use std::time::{Duration, Instant};

pub struct Fetched {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_bytes: u64,
    pub timeout: Duration,
    pub attempts: u32,
    pub base_delay: Duration,
    /// Obergrenze für eine Wartezeit aus `Retry-After` (und für jede einzelne Backoff-Pause).
    pub retry_after_cap: Duration,
}

/// Standard-Obergrenze für `Retry-After`: 15 Minuten.
pub const RETRY_AFTER_CAP: Duration = Duration::from_secs(15 * 60);

/// Liest `Retry-After` (Sekunden oder HTTP-Datum) und deckelt den Wert. Unlesbares oder Vergangenes ergibt `None`
/// bzw. 0 s; die Obergrenze verhindert, dass eine Quelle uns beliebig lange blockiert.
pub fn parse_retry_after(
    value: &str,
    now: chrono::DateTime<chrono::Utc>,
    cap: Duration,
) -> Option<Duration> {
    let v = value.trim();
    let d = if let Ok(secs) = v.parse::<u64>() {
        Duration::from_secs(secs)
    } else {
        let at = chrono::DateTime::parse_from_rfc2822(v).ok()?;
        (at.with_timezone(&chrono::Utc) - now)
            .to_std()
            .unwrap_or(Duration::ZERO)
    };
    Some(d.min(cap))
}

/// Kleiner Zufallsanteil ohne zusätzliche Abhängigkeit (Jitter für Backoff und Scheduler).
pub fn jitter(max_ms: u64) -> Duration {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    Duration::from_millis(if max_ms == 0 { 0 } else { h.finish() % max_ms })
}

/// Wartezeit vor Versuch `n` (0-basiert): Basis · 2ⁿ plus Jitter.
pub fn backoff(base: Duration, n: u32) -> Duration {
    base * 2u32.saturating_pow(n.min(8)) + jitter(base.as_millis() as u64)
}

fn retryable(e: &FeedError) -> bool {
    matches!(e, FeedError::Network(_) | FeedError::Throttled { .. })
}

/// Overrides the total time limit of the shared client. How long a transfer may take is up to [`Body`].
const NO_TIMEOUT: Duration = Duration::from_secs(24 * 3600);

/// What a server answered to a (conditional) request.
pub enum Answer {
    NotModified(HeaderMap),
    Data(Body),
}

/// The body of an answer, read piece by piece and never beyond the size limit.
pub struct Body {
    resp: Response,
    started: Instant,
    max_bytes: u64,
    /// How long the run may still wait for the server. The time between two pieces does not count, because it is spent
    /// on parsing and storing: a slow database must not look like a slow source.
    left: Duration,
    got: u64,
    /// HTTP status for the statistics of the run, 0 after a network error.
    status: u16,
    /// The file itself is compressed (bzip2), so the pieces are exactly what was transferred.
    pub raw: bool,
}

/// Waits for the server, but no longer than the rest of the time limit.
async fn within<T>(
    left: &mut Duration,
    fut: impl Future<Output = reqwest::Result<T>>,
) -> Result<T, FeedError> {
    let begin = Instant::now();
    let res = tokio::time::timeout(*left, fut).await;
    let waited = begin.elapsed();
    runs::report_transfer(waited);
    *left = left.saturating_sub(waited);
    match res {
        Ok(r) => r.map_err(|e| FeedError::Network(e.without_url().to_string())),
        Err(_) => Err(FeedError::Network("Zeitüberschreitung".into())),
    }
}

/// Sends a request and checks the answer. The body follows with [`Body::chunk`].
pub async fn open(req: RequestBuilder, lim: Limits) -> Result<Answer, FeedError> {
    runs::report_phase(Phase::Connect);
    let started = Instant::now();
    let mut left = lim.timeout;
    let resp = match within(&mut left, req.timeout(NO_TIMEOUT).send()).await {
        Ok(r) => r,
        Err(e) => {
            runs::report_request(0, 0, started);
            return Err(e);
        }
    };
    let status = resp.status();
    let code = status.as_u16();
    if status == StatusCode::NOT_MODIFIED {
        runs::report_request(code, 0, started);
        return Ok(Answer::NotModified(resp.headers().clone()));
    }
    if !status.is_success() {
        runs::report_request(code, 0, started);
        if code == 429 || code >= 500 {
            let retry_after = header_str(resp.headers(), "retry-after")
                .and_then(|v| parse_retry_after(&v, chrono::Utc::now(), lim.retry_after_cap));
            return Err(FeedError::Throttled {
                status: code,
                retry_after,
            });
        }
        return Err(FeedError::Http(code));
    }
    let body = Body {
        resp,
        started,
        max_bytes: lim.max_bytes,
        left,
        got: 0,
        status: code,
        raw: false,
    };
    if body
        .resp
        .content_length()
        .is_some_and(|n| n > lim.max_bytes)
    {
        return Err(FeedError::TooLarge(lim.max_bytes));
    }
    runs::report_phase(Phase::Download);
    Ok(Answer::Data(body))
}

impl Body {
    pub fn headers(&self) -> &HeaderMap {
        self.resp.headers()
    }

    /// The next piece, `None` at the end. The size limit applies to the unpacked data (gzip).
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, FeedError> {
        let chunk = match within(&mut self.left, self.resp.chunk()).await {
            Ok(Some(c)) => c,
            Ok(None) => return Ok(None),
            Err(e) => {
                self.status = 0;
                return Err(e);
            }
        };
        let n = chunk.len() as u64;
        if self.got + n > self.max_bytes {
            return Err(FeedError::TooLarge(self.max_bytes));
        }
        self.got += n;
        runs::report_bytes(n);
        if self.raw {
            runs::report_wire(n);
        } else {
            // reqwest entpackt gzip selbst: gezählt wird, was der Parser sieht; die Übertragungsmenge ist hier nicht messbar.
            runs::report_unpacked(n);
            runs::report_wire_unknown();
        }
        Ok(Some(chunk))
    }
}

impl Drop for Body {
    /// However reading ended, the request shows up once in the statistics of the run.
    fn drop(&mut self) {
        runs::report_request(self.status, self.got, self.started);
    }
}

async fn once(req: RequestBuilder, lim: Limits) -> Result<Fetched, FeedError> {
    let mut resp = match open(req, lim).await? {
        Answer::NotModified(headers) => {
            return Ok(Fetched {
                status: 304,
                headers,
                body: Vec::new(),
            })
        }
        Answer::Data(b) => b,
    };
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        body.extend_from_slice(&chunk);
    }
    // Ab hier wird ausgewertet, bis der Adapter seine Records liefert.
    runs::report_phase(Phase::Parse);
    Ok(Fetched {
        status: resp.status,
        headers: resp.headers().clone(),
        body,
    })
}

/// Wiederholt einen Versuch (Backoff + Jitter) bei Netzwerkfehlern, 429 und 5xx.
pub async fn retry<T, F>(lim: Limits, mut attempt: impl FnMut() -> F) -> Result<T, FeedError>
where
    F: Future<Output = Result<T, FeedError>>,
{
    let mut last = FeedError::Network("kein Versuch".into());
    for n in 0..lim.attempts.max(1) {
        if n > 0 {
            // Die Gegenseite bestimmt die Pause, wenn sie eine nennt; sonst exponentiell mit Jitter. Beides gedeckelt.
            let wait = match &last {
                FeedError::Throttled {
                    retry_after: Some(d),
                    ..
                } => *d,
                _ => backoff(lim.base_delay, n - 1),
            };
            runs::report_retry();
            runs::wait(wait.min(lim.retry_after_cap)).await;
        }
        match attempt().await {
            Err(e) if retryable(&e) => last = e,
            done => return done,
        }
    }
    Err(last)
}

/// Führt die Anfrage mit Wiederholungen aus und liest die ganze Antwort.
pub async fn execute(make: impl Fn() -> RequestBuilder, lim: Limits) -> Result<Fetched, FeedError> {
    retry(lim, || once(make(), lim)).await
}

pub async fn get(
    client: &Client,
    url: &str,
    extra: &[(&str, &str)],
    lim: Limits,
) -> Result<Fetched, FeedError> {
    execute(
        || {
            let mut r = client.get(url);
            for (k, v) in extra {
                if let Ok(v) = HeaderValue::from_str(v) {
                    r = r.header(*k, v);
                }
            }
            r
        },
        lim,
    )
    .await
}

pub async fn post_json(
    client: &Client,
    url: &str,
    body: &serde_json::Value,
    lim: Limits,
) -> Result<Fetched, FeedError> {
    execute(|| client.post(url).json(body), lim).await
}

pub fn header_str(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(name).and_then(|v| v.to_str().ok()).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers one request with these pieces (pause in ms before each) and then stays silent without hanging up.
    fn serve(announced: usize, pieces: Vec<(u64, &'static str)>) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.read(&mut [0u8; 4096]);
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {announced}\r\n\r\n");
            let _ = sock.write_all(head.as_bytes());
            for (pause, text) in pieces {
                std::thread::sleep(Duration::from_millis(pause));
                if sock.write_all(text.as_bytes()).is_err() {
                    return;
                }
            }
            std::thread::sleep(Duration::from_secs(10));
        });
        url
    }

    /// Reads everything with a time limit of 400 ms and a break of `pause_ms` after each piece.
    async fn read(url: &str, pause_ms: u64) -> Result<String, FeedError> {
        let lim = Limits {
            max_bytes: 1000,
            timeout: Duration::from_millis(400),
            attempts: 1,
            base_delay: Duration::ZERO,
            retry_after_cap: Duration::ZERO,
        };
        let Answer::Data(mut body) = open(Client::new().get(url), lim).await? else {
            panic!("304 without a condition");
        };
        let mut all = Vec::new();
        while let Some(chunk) = body.chunk().await? {
            all.extend_from_slice(&chunk);
            tokio::time::sleep(Duration::from_millis(pause_ms)).await;
        }
        Ok(String::from_utf8(all).unwrap())
    }

    /// While the data is being stored, the source does not have to answer. A slow database is not a slow source.
    #[tokio::test]
    async fn time_between_two_pieces_does_not_count_towards_the_limit() {
        let url = serve(11, vec![(0, "first "), (50, "piece")]);
        assert_eq!(read(&url, 600).await.unwrap(), "first piece");
    }

    /// The limit applies to the whole transfer. With a limit per piece a trickling server could hold a run forever.
    #[tokio::test]
    async fn a_silent_or_trickling_server_runs_into_the_limit() {
        for (what, pieces) in [
            ("silent", vec![(0, "first")]),
            ("trickling", vec![(50, "x"); 100]),
        ] {
            let started = Instant::now();
            let res = read(&serve(1000, pieces), 0).await;
            assert!(matches!(res, Err(FeedError::Network(_))), "{what}: {res:?}");
            assert!(started.elapsed() < Duration::from_secs(3), "{what}");
        }
    }

    /// A source with several pages is asked again after the first page was parsed. Waiting for it must not look like our own work.
    #[tokio::test]
    async fn waiting_for_a_later_page_counts_as_download() {
        let sink = std::sync::Arc::new(runs::Sink::default());
        runs::SINK
            .scope(sink.clone(), async {
                runs::report_phase(Phase::Parse);
                read(&serve(5, vec![(300, "piece")]), 0).await.unwrap();
            })
            .await;
        let phases = sink.take(true).unwrap().phases;
        assert!(phases["download"].as_u64().unwrap() >= 250, "{phases}");
        assert!(phases["parse"].as_u64().unwrap() < 200, "{phases}");
    }

    #[test]
    fn backoff_doubles() {
        let base = Duration::from_millis(100);
        assert!(backoff(base, 0) >= Duration::from_millis(100));
        assert!(backoff(base, 3) >= Duration::from_millis(800));
        assert!(backoff(base, 30) < Duration::from_secs(60));
    }

    #[test]
    fn retry_classification() {
        assert!(retryable(&FeedError::Network("x".into())));
        assert!(!retryable(&FeedError::Http(404)));
        assert!(retryable(&FeedError::Throttled {
            status: 503,
            retry_after: None
        }));
        assert!(!retryable(&FeedError::TooLarge(1)));
    }

    #[test]
    fn retry_after_seconds_date_garbage_and_cap() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-11-06T17:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let cap = RETRY_AFTER_CAP;
        assert_eq!(
            parse_retry_after("120", now, cap),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            parse_retry_after(" 7 ", now, cap),
            Some(Duration::from_secs(7))
        );
        assert_eq!(
            parse_retry_after("Fri, 06 Nov 2026 17:05:00 GMT", now, cap),
            Some(Duration::from_secs(300))
        );
        // Datum in der Vergangenheit: sofort wieder erlaubt.
        assert_eq!(
            parse_retry_after("Fri, 06 Nov 2026 16:00:00 GMT", now, cap),
            Some(Duration::ZERO)
        );
        // Deckel bei 15 Minuten, auch bei absurden Werten.
        assert_eq!(parse_retry_after("86400", now, cap), Some(cap));
        assert_eq!(
            parse_retry_after("Sat, 07 Nov 2026 17:00:00 GMT", now, cap),
            Some(cap)
        );
        assert_eq!(parse_retry_after("bald", now, cap), None);
        assert_eq!(parse_retry_after("", now, cap), None);
        assert_eq!(parse_retry_after("-5", now, cap), None);
    }
}
