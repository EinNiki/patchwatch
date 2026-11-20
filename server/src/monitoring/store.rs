//! Ein Ergebnis auf einen Service anwenden: Zustandsmaschine, Verlauf, Messwerte und (bei Bedarf) ein Ereignis für die
//! Benachrichtigungen, alles in der Transaktion des Aufrufers.
use super::metrics;
use super::settings::Settings;
use super::state::{self, Context, Current, Input, Notification, StateType};
use chrono::{DateTime, Utc};
use nagios_plugin::{Perf, State};
use serde_json::json;
use sqlx::PgConnection;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Agent,
    Passive,
    External,
    /// Frist abgelaufen: vom Server erzeugt, ohne Messwerte.
    Freshness,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Passive => "passive",
            Self::External => "external",
            Self::Freshness => "freshness",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Incoming {
    pub state: State,
    pub text: String,
    pub long_text: String,
    pub perf: Vec<Perf>,
    pub duration_ms: Option<i64>,
    pub at: DateTime<Utc>,
    pub source: Source,
    pub force_hard: bool,
}

impl Incoming {
    /// Aus Plugin-Ausgabe (stdout) und Zustand; leere Ausgabe wird sichtbar gemacht.
    pub fn from_output(state: State, raw: &[u8], at: DateTime<Utc>, source: Source) -> Self {
        let o = nagios_plugin::parse_output(raw);
        let mut long_text = o.long_text;
        if o.truncated {
            if !long_text.is_empty() {
                long_text.push('\n');
            }
            long_text.push_str("[Ausgabe gekürzt]");
        }
        Self {
            state,
            text: if o.text.is_empty() {
                "(keine Ausgabe)".to_owned()
            } else {
                o.text
            },
            long_text,
            perf: o.perf,
            duration_ms: None,
            at,
            source,
            force_hard: false,
        }
    }
}

fn st(v: Option<i16>) -> Option<State> {
    v.and_then(|c| State::from_code(i64::from(c)))
}

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    kind: String,
    host_id: Option<i64>,
    host_name: Option<String>,
    name: String,
    category: String,
    max_attempts: Option<i16>,
    notify: bool,
    state: Option<i16>,
    state_type: String,
    attempt: i16,
    hard_state: Option<i16>,
    history: Vec<i16>,
    flapping: bool,
    acked: bool,
    notified_state: Option<i16>,
    notified_at: Option<DateTime<Utc>>,
}

/// Liegt für den Service (oder seinen Host, oder global) gerade ein Wartungsfenster?
pub async fn in_maintenance(
    conn: &mut PgConnection,
    service_id: i64,
    host_id: Option<i64>,
    at: DateTime<Utc>,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM monitor_maintenance WHERE starts_at <= $3 AND ends_at > $3 \
           AND ((host_id IS NULL AND service_id IS NULL) OR service_id = $1 OR host_id = $2))",
    )
    .bind(service_id)
    .bind(host_id)
    .bind(at)
    .fetch_one(conn)
    .await
}

/// Wendet `inc` auf den Service an; liefert die ausgelöste Benachrichtigung (falls eine).
pub async fn apply(
    conn: &mut PgConnection,
    service_id: i64,
    inc: &Incoming,
    set: &Settings,
) -> sqlx::Result<Option<Notification>> {
    let r: Row = sqlx::query_as(
        "SELECT s.id, s.kind, s.host_id, h.name AS host_name, s.name, s.category, s.max_attempts, s.notify, \
                s.state, s.state_type, s.attempt, s.hard_state, s.history, s.flapping, s.ack_at IS NOT NULL AS acked, \
                s.notified_state, s.notified_at \
         FROM monitor_services s LEFT JOIN hosts h ON h.id = s.host_id WHERE s.id = $1 FOR UPDATE OF s",
    )
    .bind(service_id)
    .fetch_one(&mut *conn)
    .await?;
    let silenced = !r.notify || in_maintenance(conn, r.id, r.host_id, inc.at).await?;
    let cur = Current {
        state: st(r.state),
        state_type: StateType::parse(&r.state_type),
        attempt: u8::try_from(r.attempt).unwrap_or(1),
        hard_state: st(r.hard_state),
        history: r.history.iter().filter_map(|c| st(Some(*c))).collect(),
        flapping: r.flapping,
        acked: r.acked,
        notified_state: st(r.notified_state),
        notified_at: r.notified_at,
    };
    let max = r
        .max_attempts
        .map_or(set.max_attempts, i64::from)
        .clamp(1, 10) as u8;
    let out = state::evaluate(
        &cur,
        Input {
            state: inc.state,
            now: inc.at,
            max_attempts: max,
            force_hard: inc.force_hard,
        },
        Context {
            silenced,
            renotify: set.renotify(),
        },
    );
    let n = &out.next;
    let code = |s: Option<State>| s.map(|s| i16::from(s.code()));
    sqlx::query(
        "UPDATE monitor_services SET state = $2, state_type = $3, attempt = $4, hard_state = $5, history = $6, \
            flapping = $7, flap_percent = $8, \
            ack_at = CASE WHEN $9 THEN ack_at END, ack_by = CASE WHEN $9 THEN ack_by END, \
            ack_comment = CASE WHEN $9 THEN ack_comment END, \
            notified_state = $10, notified_at = $11, last_check_at = $12, \
            last_result_at = CASE WHEN $13 THEN last_result_at ELSE $12 END, \
            last_change_at = CASE WHEN $14 THEN $12 ELSE last_change_at END, \
            last_hard_change_at = CASE WHEN $15 OR last_hard_change_at IS NULL THEN $12 ELSE last_hard_change_at END, \
            last_ok_at = CASE WHEN $2 = 0 THEN $12 ELSE last_ok_at END, \
            output = $16, long_output = $17, duration_ms = $18 \
         WHERE id = $1",
    )
    .bind(r.id)
    .bind(code(n.state))
    .bind(n.state_type.as_str())
    .bind(i16::from(n.attempt))
    .bind(code(n.hard_state))
    .bind(n.history.iter().map(|s| i16::from(s.code())).collect::<Vec<_>>())
    .bind(n.flapping)
    .bind(out.flap_percent)
    .bind(n.acked)
    .bind(code(n.notified_state))
    .bind(n.notified_at)
    .bind(inc.at)
    .bind(inc.source == Source::Freshness)
    .bind(out.changed)
    .bind(out.hard_changed)
    .bind(&inc.text)
    .bind(&inc.long_text)
    .bind(inc.duration_ms.map(|d| d.clamp(0, i64::from(i32::MAX)) as i32))
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO monitor_results (service_id, at, state, state_type, output, duration_ms, source) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(r.id)
    .bind(inc.at)
    .bind(i16::from(inc.state.code()))
    .bind(n.state_type.as_str())
    .bind(&inc.text)
    .bind(inc.duration_ms.map(|d| d.clamp(0, i64::from(i32::MAX)) as i32))
    .bind(inc.source.as_str())
    .execute(&mut *conn)
    .await?;
    if inc.source != Source::Freshness {
        metrics::record(conn, r.id, &inc.perf, inc.at).await?;
    }
    if let Some(kind) = out.notification {
        sqlx::query("INSERT INTO events (kind, payload) VALUES ('service_notification', $1)")
            .bind(json!({
                "service_id": r.id, "service": r.name, "kind": r.kind, "category": r.category,
                "host_id": r.host_id, "host": r.host_name,
                "type": kind.as_str(), "state": inc.state.name(), "output": inc.text,
            }))
            .execute(&mut *conn)
            .await?;
        sqlx::query("SELECT pg_notify('pw_events', '')")
            .execute(&mut *conn)
            .await?;
    }
    Ok(out.notification)
}
