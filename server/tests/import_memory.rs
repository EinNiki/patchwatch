//! Memory use of the feed imports. The feeds are large (Debian: about 100 MB of JSON with 310,000 entries, Ubuntu: a
//! similar amount of XML per release), while patchwatch is meant to run on small machines. The server has to work through
//! them piece by piece: its memory may depend on the size of a batch, never on the size of the file.
//!
//! This file holds a single test function on purpose: the counting allocator covers the whole process, so a second test
//! running in parallel would disturb the measurement.

use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use patchwatch_server::config::Config;
use patchwatch_server::cve::refresh::{self, Outcome};
use patchwatch_server::AppState;
use sqlx::PgPool;
use std::alloc::{GlobalAlloc, Layout, System};
use std::convert::Infallible;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;

// ---------- Counting allocator ----------

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn grow(n: usize) {
    PEAK.fetch_max(LIVE.fetch_add(n, Relaxed) + n, Relaxed);
}

fn shrink(n: usize) {
    LIVE.fetch_sub(n, Relaxed);
}

// SAFETY: every call goes unchanged to the system allocator, only the sizes are counted.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() {
            grow(l.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = System.alloc_zeroed(l);
        if !p.is_null() {
            grow(l.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        shrink(l.size());
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = System.realloc(p, l, new);
        if !q.is_null() {
            shrink(l.size());
            grow(new);
        }
        q
    }
}

/// Highest memory use in MiB above the level at the start while `run` is working.
async fn peak_mib<T>(run: impl std::future::Future<Output = T>) -> (T, usize) {
    let before = LIVE.load(Relaxed);
    PEAK.store(before, Relaxed);
    let out = run.await;
    (
        out,
        PEAK.load(Relaxed).saturating_sub(before) / (1024 * 1024),
    )
}

// ---------- Feeds ----------

const PACKAGES: usize = 300;
const CVES: usize = 40;
const RELEASES: [&str; 5] = ["bullseye", "bookworm", "trixie", "forky", "sid"];
const DEBIAN_ENTRIES: usize = PACKAGES * CVES * RELEASES.len();

/// One source package of the Debian file, in the layout of the real tracker data.
fn debian_package(p: usize, edition: usize) -> String {
    let name = if p == 0 {
        "linux".to_owned()
    } else {
        format!("package-{p}")
    };
    let mut s = format!("{}\"{name}\": {{", if p == 0 { "{" } else { ", " });
    for c in 0..CVES {
        // Every CVE number belongs to two packages, as with `linux` and `linux-6.12`.
        let id = p / 2 * CVES + c;
        let _ = write!(
            s,
            "{}\"CVE-2026-{}\": {{\"description\": \"{}\", \"debianbug\": 1, \"scope\": \"local\", \"releases\": {{",
            if c == 0 { "" } else { ", " },
            10_000 + id,
            "An issue in the parser leads to an out-of-bounds write. ".repeat(4),
        );
        for (i, rel) in RELEASES.iter().enumerate() {
            let _ = write!(
                s,
                "{}\"{rel}\": {{\"status\": \"resolved\", \"repositories\": {{\"{rel}\": \"6.1.{c}-1\", \"{rel}-security\": \"6.1.{c}-2\"}}, \
                 \"fixed_version\": \"6.1.{c}-{edition}\", \"urgency\": \"not yet assigned\"}}",
                if i == 0 { "" } else { ", " },
            );
        }
        s.push_str("}}");
    }
    s.push_str(if p + 1 == PACKAGES { "}}" } else { "}" });
    s
}

const DEFINITIONS: usize = 3000;
const KERNELS: usize = 20;
const UBUNTU_ENTRIES: usize = DEFINITIONS * KERNELS;

/// The data file of one Ubuntu release: every CVE is fixed in many kernel variants.
fn ubuntu_oval() -> Vec<u8> {
    use std::io::Write;
    let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
    e.write_all(b"<oval_definitions xmlns=\"http://oval.mitre.org/XMLSchema/oval-definitions-5\"><generator/><definitions>")
        .unwrap();
    for d in 0..DEFINITIONS {
        let cve = format!("CVE-2025-{}", 10_000 + d);
        let mut x = format!(
            "<definition id=\"oval:{cve}\" class=\"vulnerability\" version=\"1\"><metadata><title>{cve}</title>\
             <reference source=\"CVE\" ref_id=\"{cve}\" ref_url=\"https://x\" /><description>{}</description>\
             <advisory><cve href=\"https://x\" priority=\"high\" public=\"20250709\">{cve}</cve></advisory></metadata><criteria>",
            "In the Linux kernel, the following vulnerability has been resolved. ".repeat(4)
        );
        for k in 0..KERNELS {
            let _ = write!(
                x,
                "<criterion test_ref=\"oval:t\" comment=\"'linux-variant{k}' kernel in noble was vulnerable but has been fixed (note: '6.8.0-{d}.{k}').\" />"
            );
        }
        x.push_str("</criteria></definition>");
        e.write_all(x.as_bytes()).unwrap();
    }
    e.write_all(b"</definitions></oval_definitions>").unwrap();
    e.finish().unwrap()
}

/// Ubuntu's CVE list: 200 changed CVEs with 600 entries each, so ten full pages.
const LISTED: usize = 200;
const LISTED_PACKAGES: usize = 60;
const LISTED_RELEASES: usize = 10;
const LISTED_ENTRIES: usize = LISTED * LISTED_PACKAGES * LISTED_RELEASES;

fn listed_cve(i: usize) -> String {
    let mut s = format!(
        "{{\"id\": \"CVE-2024-{}\", \"description\": \"{}\", \"priority\": \"medium\", \"published\": \"2024-05-01T00:00:00\", \
         \"updated_at\": \"2026-10-02T00:00:00\", \"packages\": [",
        10_000 + i,
        "A use after free exists in the driver. ".repeat(4),
    );
    for p in 0..LISTED_PACKAGES {
        let _ = write!(
            s,
            "{}{{\"name\": \"linux-flavour{p}\", \"source\": \"https://ubuntu.com/security/cve?package=linux-flavour{p}\", \"statuses\": [",
            if p == 0 { "" } else { ", " },
        );
        for r in 0..LISTED_RELEASES {
            let _ = write!(
                s,
                "{}{{\"release_codename\": \"release{r}\", \"status\": \"needed\", \"description\": \"\", \"component\": null, \"pocket\": \"security\"}}",
                if r == 0 { "" } else { ", " },
            );
        }
        s.push_str("]}");
    }
    s.push_str("]}");
    s
}

#[derive(Clone)]
struct Feeds {
    edition: Arc<AtomicUsize>,
    oval: Bytes,
    /// Number of CVEs in Ubuntu's list.
    listed: Arc<AtomicUsize>,
}

/// Generates the file while it is being sent, so the test itself needs next to no memory.
async fn debian(State(f): State<Feeds>) -> Response {
    let edition = f.edition.load(Relaxed);
    let parts = (0..PACKAGES)
        .map(move |p| Ok::<_, Infallible>(Bytes::from(debian_package(p, edition).into_bytes())));
    (
        [(
            header::LAST_MODIFIED,
            format!("Fri, 30 Oct 2026 21:23:0{edition} GMT"),
        )],
        Body::from_stream(futures_util::stream::iter(parts)),
    )
        .into_response()
}

async fn oval(State(f): State<Feeds>) -> Response {
    ([(header::ETAG, "\"v1\"")], f.oval.clone()).into_response()
}

#[derive(serde::Deserialize)]
struct PageQuery {
    limit: usize,
    offset: usize,
}

/// One page of Ubuntu's CVE list, also generated while it is being sent.
async fn cve_list(State(f): State<Feeds>, Query(q): Query<PageQuery>) -> Response {
    let total = f.listed.load(Relaxed);
    let from = q.offset.min(total);
    let cves = (from..(from + q.limit).min(total)).map(move |i| {
        let comma = if i == from { "" } else { ", " };
        format!("{comma}{}", listed_cve(i))
    });
    let parts = std::iter::once(format!("{{\"total_results\": {total}, \"cves\": ["))
        .chain(cves)
        .chain(std::iter::once("]}".to_owned()))
        .map(|s| Ok::<_, Infallible>(Bytes::from(s.into_bytes())));
    Body::from_stream(futures_util::stream::iter(parts)).into_response()
}

async fn start(feeds: Feeds) -> String {
    let app = Router::new()
        .route("/tracker/data/json", get(debian))
        .route("/oval/{name}", get(oval))
        .route("/security/cves.json", get(cve_list))
        .with_state(feeds);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

async fn entries(pool: &PgPool, source: &str) -> usize {
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM cve_source_status WHERE source = $1")
        .bind(source)
        .fetch_one(pool)
        .await
        .unwrap();
    n as usize
}

// ---------- Test ----------

/// Far below the size of the generated data in memory (60,000 entries take well over 100 MiB when they are held at once),
/// and with some headroom above what batches, buffers and the mock server need.
const LIMIT_MIB: usize = 32;

#[sqlx::test(migrations = "./migrations")]
async fn imports_work_through_large_files_in_small_pieces(pool: PgPool) {
    let edition = Arc::new(AtomicUsize::new(1));
    let listed = Arc::new(AtomicUsize::new(0));
    let base = start(Feeds {
        edition: edition.clone(),
        oval: ubuntu_oval().into(),
        listed: listed.clone(),
    })
    .await;
    let toml = format!(
        "[cve]\nsources = [\"debian\", \"ubuntu\"]\ndebian_url = \"{base}/tracker/data/json\"\nubuntu_url = \"{base}\"\n\
         ubuntu_oval_url = \"{base}/oval\"\nubuntu_mode = \"hybrid\"\nubuntu_bulk_releases = [\"noble\"]\n\
         ubuntu_page_pause_ms = 0\nretries = 1\n\
         [ntfy]\nurl = \"http://127.0.0.1:9\"\ntopic = \"t\"\n"
    );
    let st = AppState::new(
        pool.clone(),
        Config::from_sources(Some(&toml), &|_| None).unwrap(),
    )
    .unwrap();
    patchwatch_server::cve::sources::ensure_seeded(&st)
        .await
        .unwrap();

    let mut peaks = Vec::new();
    // First import, then one where every entry changed: the stored state must not be loaded at once either.
    for (step, source) in [
        ("Debian, first import", "debian"),
        ("Debian, everything changed", "debian"),
        ("Debian, nothing changed", "debian"),
        ("Ubuntu, data file", "ubuntu"),
        ("Ubuntu, ten pages of the list", "ubuntu"),
    ] {
        // Debian's file is always due again, and Ubuntu's list has been read up to October 1.
        sqlx::query(
            "UPDATE feed_state SET last_modified = NULL, cursor = '2026-10-01T00:00:00+00:00'",
        )
        .execute(&pool)
        .await
        .unwrap();
        let (out, peak) = peak_mib(refresh::refresh_one(&st, source)).await;
        assert!(matches!(out, Outcome::Updated { .. }), "{step}: {out:?}");
        println!("{step}: {peak} MiB");
        peaks.push((step, peak));
        edition.store(2, Relaxed);
        if source == "ubuntu" {
            listed.store(LISTED, Relaxed);
        }
    }
    assert_eq!(entries(&pool, "debian").await, DEBIAN_ENTRIES);
    assert_eq!(
        entries(&pool, "ubuntu").await,
        UBUNTU_ENTRIES + LISTED_ENTRIES
    );
    let too_much: Vec<_> = peaks.iter().filter(|(_, p)| *p > LIMIT_MIB).collect();
    assert!(
        too_much.is_empty(),
        "more than {LIMIT_MIB} MiB: {too_much:?}"
    );
}
