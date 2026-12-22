//! Imports a large file while it is still being downloaded: network -> parser -> staging area.
//!
//! The steps run at the same time and wait for each other, so at most a few pieces are in memory at any time. What an
//! import needs therefore does not depend on the size of the file.

use super::http::Body;
use super::runs::{self, Phase};
use super::stage::{Part, BATCH};
use super::{FeedError, Heartbeat, Record};
use axum::body::Bytes;
use std::io::{self, Read};
use tokio::sync::mpsc::{channel, Receiver, Sender};

/// Takes the records one by one while a parser reads its file.
pub type Emit<'a> = &'a mut dyn FnMut(Record) -> Result<(), FeedError>;

/// The pieces of a download as `Read`, for a parser on a thread of its own. If the download breaks off, the parser just
/// sees the end of the file; [`import`] reports the real reason.
pub struct Input {
    rx: Receiver<Bytes>,
    cur: Bytes,
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.cur.is_empty() {
            match self.rx.blocking_recv() {
                Some(chunk) => self.cur = chunk,
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.cur.len());
        buf[..n].copy_from_slice(&self.cur.split_to(n));
        Ok(n)
    }
}

/// Collects what the parser finds and passes it on in batches.
pub struct Output {
    tx: Sender<Vec<Record>>,
    records: Vec<Record>,
    entries: usize,
}

impl Output {
    /// Takes one record. Fails if storing has failed in the meantime; the parser then simply stops.
    pub fn push(&mut self, record: Record) -> Result<(), FeedError> {
        // A batch should fit into one statement (see `Part::put`).
        if self.records.len() >= BATCH || self.entries + record.entries.len() > BATCH {
            self.flush()?;
        }
        self.entries += record.entries.len();
        self.records.push(record);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), FeedError> {
        self.entries = 0;
        let batch = std::mem::take(&mut self.records);
        if batch.is_empty() {
            return Ok(());
        }
        self.tx
            .blocking_send(batch)
            .map_err(|_| FeedError::Format("Auswertung abgebrochen".into()))
    }
}

/// Downloads `body`, runs `parse` on it and writes the records to `part`. Returns the size of the download. The caller
/// decides with [`Part::keep`] whether the part counts, which is only right after a success: before that, the rest of the
/// file could still turn out to be broken.
pub async fn import<F>(
    mut body: Body,
    part: &mut Part,
    beat: &Heartbeat,
    parse: F,
) -> Result<u64, FeedError>
where
    F: FnOnce(Input, &mut Output) -> Result<(), FeedError> + Send + 'static,
{
    let (chunk_tx, chunk_rx) = channel::<Bytes>(8);
    let (batch_tx, mut batch_rx) = channel::<Vec<Record>>(1);
    let parser = tokio::task::spawn_blocking(move || {
        let input = Input {
            rx: chunk_rx,
            cur: Bytes::new(),
        };
        let mut out = Output {
            tx: batch_tx,
            records: Vec::new(),
            entries: 0,
        };
        parse(input, &mut out)?;
        out.flush()
    });
    // Each block owns its ends of the channels. When one of the three steps stops, for whatever reason, its ends are
    // dropped and the others finish as well.
    let download = async move {
        let mut bytes = 0;
        while let Some(chunk) = body.chunk().await? {
            beat.beat();
            bytes += chunk.len() as u64;
            if chunk_tx.send(chunk).await.is_err() {
                break; // the parser has stopped, its result follows below
            }
        }
        runs::report_phase(Phase::Parse);
        Ok(bytes)
    };
    let store = async move {
        while let Some(batch) = batch_rx.recv().await {
            part.put(&batch).await?;
            beat.beat();
        }
        Ok(())
    };
    let (downloaded, stored) = tokio::join!(download, store);
    let parsed = parser
        .await
        .map_err(|e| FeedError::Format(format!("Auswertung abgebrochen: {e}")));
    // An interrupted download or a failed write makes the parser fail too, so its error comes last.
    let bytes = downloaded?;
    stored?;
    parsed??;
    Ok(bytes)
}
