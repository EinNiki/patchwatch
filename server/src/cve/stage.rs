//! Staging area of a feed import.
//!
//! A large feed (Debian lists more than 300,000 entries) must never sit in the server's memory as a whole. Sources write
//! what they read into temporary tables in small batches; [`super::ingest::apply`] then compares the result with the
//! stored data inside Postgres. So the memory an import needs depends on the batch size and not on the size of the feed.

use super::{Entry, FeedError, Record, SourceStatus};
use sqlx::{ConnectOptions, Connection, Executor, PgConnection, PgPool};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use tokio::sync::Mutex;

/// Rows per statement; limits the memory of a single write.
pub(super) const BATCH: usize = 1000;

const TABLES: &str = "\
CREATE TEMP TABLE pw_stage_cves (part int NOT NULL, seq bigint NOT NULL, cve_id text NOT NULL, description text, \
  priority text, published_at timestamptz, updated_at timestamptz); \
CREATE TEMP TABLE pw_stage_entries (part int NOT NULL, seq bigint NOT NULL, cve_id text NOT NULL, \
  release text NOT NULL, package text NOT NULL, status text NOT NULL, caution smallint NOT NULL, fix_version text, \
  raw jsonb NOT NULL)";

/// Everything one run of a source delivers. Clones share the same content.
#[derive(Debug, Clone, Default)]
pub struct Stage(Arc<Mutex<Inner>>);

#[derive(Debug, Default)]
struct Inner {
    pool: Option<PgPool>,
    /// Session that owns the temporary tables (nobody else can see them); opened on first use.
    conn: Option<PgConnection>,
    /// Records per part that counts (see [`Part::keep`]).
    kept: BTreeMap<i32, usize>,
    last_part: i32,
    /// Numbers all rows, so the order in which the source delivered them is preserved.
    seq: i64,
}

/// One piece of a run that is valid as a whole or not at all: an attempt to load a file, one page of a list. It counts
/// only after [`Part::keep`]; whatever a failed or cancelled attempt has already written has no effect.
pub struct Part {
    stage: Stage,
    id: i32,
    records: usize,
}

/// How cautious a status is. If a source delivers the same entry more than once, the most cautious one counts.
fn caution(s: SourceStatus) -> i16 {
    match s {
        SourceStatus::Vulnerable => 4,
        SourceStatus::Unknown => 3,
        SourceStatus::FixPending => 2,
        SourceStatus::Fixed => 1,
        SourceStatus::NotAffected => 0,
    }
}

fn store_error(e: sqlx::Error) -> FeedError {
    FeedError::Store(e.to_string())
}

impl Stage {
    pub fn new(pool: PgPool) -> Self {
        Self(Arc::new(Mutex::new(Inner {
            pool: Some(pool),
            ..Inner::default()
        })))
    }

    /// Starts a new part.
    pub async fn part(&self) -> Result<Part, FeedError> {
        let mut inner = self.0.lock().await;
        if inner.kept.is_empty() {
            // Nothing counts yet, so the tables hold at most the remains of failed attempts.
            if let Some(conn) = inner.conn.as_mut() {
                sqlx::query("TRUNCATE pw_stage_cves, pw_stage_entries")
                    .execute(conn)
                    .await
                    .map_err(store_error)?;
            }
        }
        inner.last_part += 1;
        Ok(Part {
            stage: self.clone(),
            id: inner.last_part,
            records: 0,
        })
    }

    /// Stages a complete list as one part (sources whose answers are small).
    pub async fn put_all(&self, records: &[Record]) -> Result<(), FeedError> {
        if records.is_empty() {
            return Ok(());
        }
        let mut part = self.part().await?;
        part.put(records).await?;
        part.keep().await;
        Ok(())
    }

    /// Number of records that count.
    pub async fn len(&self) -> usize {
        self.0.lock().await.kept.values().sum()
    }

    pub async fn is_empty(&self) -> bool {
        self.len().await == 0
    }

    /// Which of these CVEs has this run already delivered?
    pub async fn delivered(&self, cve_ids: &[String]) -> Result<HashSet<String>, FeedError> {
        let mut inner = self.0.lock().await;
        let parts: Vec<i32> = inner.kept.keys().copied().collect();
        let Some(conn) = inner.conn.as_mut() else {
            return Ok(HashSet::new());
        };
        let found: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT cve_id FROM pw_stage_cves WHERE part = ANY($1) AND cve_id = ANY($2)",
        )
        .bind(parts)
        .bind(cve_ids)
        .fetch_all(conn)
        .await
        .map_err(store_error)?;
        Ok(found.into_iter().collect())
    }

    /// Hands over the session with the tables and the numbers of the parts that count. The stage is empty afterwards.
    pub async fn take(&self) -> Result<(PgConnection, Vec<i32>), FeedError> {
        let mut inner = self.0.lock().await;
        let conn = match inner.conn.take() {
            Some(c) => c,
            None => inner.open().await.map_err(store_error)?,
        };
        let parts = std::mem::take(&mut inner.kept).into_keys().collect();
        Ok((conn, parts))
    }

    /// Discards everything. Temporary tables end with their session.
    pub async fn close(&self) {
        let mut inner = self.0.lock().await;
        inner.kept.clear();
        if let Some(conn) = inner.conn.take() {
            let _ = conn.close().await;
        }
    }
}

impl Part {
    pub async fn put(&mut self, records: &[Record]) -> Result<(), FeedError> {
        let mut inner = self.stage.0.lock().await;
        for chunk in records.chunks(BATCH) {
            inner.put_cves(self.id, chunk).await.map_err(store_error)?;
        }
        // Batches of entries, not of records: a single CVE can have thousands of entries.
        let entries: Vec<(&str, &Entry)> = records
            .iter()
            .flat_map(|r| r.entries.iter().map(|e| (r.cve_id.as_str(), e)))
            .collect();
        for chunk in entries.chunks(BATCH) {
            inner
                .put_entries(self.id, chunk)
                .await
                .map_err(store_error)?;
        }
        self.records += records.len();
        Ok(())
    }

    /// Makes the part count and returns its number of records.
    pub async fn keep(self) -> usize {
        let mut inner = self.stage.0.lock().await;
        inner.kept.insert(self.id, self.records);
        self.records
    }
}

impl Inner {
    /// Opens the session. It does not come from the pool, because it lasts as long as a download and its tables must
    /// never end up with another user of the pool. No statement log: a slow batch would log its whole text.
    async fn open(&self) -> Result<PgConnection, sqlx::Error> {
        let pool = self.pool.as_ref().ok_or(sqlx::Error::PoolClosed)?;
        let options = pool.connect_options().as_ref().clone();
        let mut conn = options.disable_statement_logging().connect().await?;
        conn.execute(TABLES).await?;
        Ok(conn)
    }

    async fn conn(&mut self) -> Result<&mut PgConnection, sqlx::Error> {
        if self.conn.is_none() {
            self.conn = Some(self.open().await?);
        }
        self.conn.as_mut().ok_or(sqlx::Error::PoolClosed)
    }

    /// Reserves `n` row numbers and returns the last one used before them.
    fn reserve(&mut self, n: usize) -> i64 {
        let base = self.seq;
        self.seq += n as i64;
        base
    }

    async fn put_cves(&mut self, part: i32, records: &[Record]) -> Result<(), sqlx::Error> {
        let base = self.reserve(records.len());
        let conn = self.conn().await?;
        sqlx::query(
            "INSERT INTO pw_stage_cves (part, seq, cve_id, description, priority, published_at, updated_at) \
             SELECT $1, $2 + t.n, t.c, t.d, t.p, t.pub, t.upd \
             FROM UNNEST($3::text[], $4::text[], $5::text[], $6::timestamptz[], $7::timestamptz[]) \
               WITH ORDINALITY AS t(c, d, p, pub, upd, n)",
        )
        .bind(part)
        .bind(base)
        .bind(records.iter().map(|r| r.cve_id.as_str()).collect::<Vec<_>>())
        .bind(records.iter().map(|r| r.description.as_deref()).collect::<Vec<_>>())
        .bind(records.iter().map(|r| r.priority.as_deref()).collect::<Vec<_>>())
        .bind(records.iter().map(|r| r.published_at).collect::<Vec<_>>())
        .bind(records.iter().map(|r| r.updated_at).collect::<Vec<_>>())
        .execute(conn)
        .await?;
        Ok(())
    }

    async fn put_entries(&mut self, part: i32, rows: &[(&str, &Entry)]) -> Result<(), sqlx::Error> {
        let base = self.reserve(rows.len());
        let conn = self.conn().await?;
        sqlx::query(
            "INSERT INTO pw_stage_entries (part, seq, cve_id, release, package, status, caution, fix_version, raw) \
             SELECT $1, $2 + t.n, t.c, t.r, t.p, t.s, t.k, t.f, t.w::jsonb \
             FROM UNNEST($3::text[], $4::text[], $5::text[], $6::text[], $7::smallint[], $8::text[], $9::text[]) \
               WITH ORDINALITY AS t(c, r, p, s, k, f, w, n)",
        )
        .bind(part)
        .bind(base)
        .bind(rows.iter().map(|(c, _)| *c).collect::<Vec<_>>())
        .bind(rows.iter().map(|(_, e)| e.release.as_str()).collect::<Vec<_>>())
        .bind(rows.iter().map(|(_, e)| e.package.as_str()).collect::<Vec<_>>())
        .bind(rows.iter().map(|(_, e)| e.status.as_str()).collect::<Vec<_>>())
        .bind(rows.iter().map(|(_, e)| caution(e.status)).collect::<Vec<_>>())
        .bind(rows.iter().map(|(_, e)| e.fix_version.as_deref()).collect::<Vec<_>>())
        .bind(rows.iter().map(|(_, e)| e.raw.to_string()).collect::<Vec<_>>())
        .execute(conn)
        .await?;
        Ok(())
    }
}
