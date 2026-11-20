//! Zustandsmaschine eines Services nach dem Vorbild von Nagios (reine Funktion, ohne Datenbank).
//!
//! * **Soft/Hard:** Ein Problem ist zunächst „soft“; erst nach `max_attempts` Fehlversuchen in Folge wird es „hard“.
//!   Nur harte Zustände lösen Benachrichtigungen aus. OK ist immer hart. Ein ausgebliebenes Ergebnis (Frist abgelaufen)
//!   ist sofort hart (`force_hard`).
//! * **Flapping:** Anteil der Zustandswechsel in den letzten 21 Ergebnissen, neuere Wechsel stärker gewichtet (0,8 bis
//!   1,2). Über `FLAP_HIGH` beginnt, unter `FLAP_LOW` endet das Flattern; solange es anhält, gibt es nur je eine Meldung
//!   für Beginn und Ende.
//! * **Bestätigung:** unterdrückt Meldungen zum aktuellen harten Problem; sie endet bei jedem harten Zustandswechsel.
//! * **Wartung** oder abgeschaltete Benachrichtigung: Zustände werden erfasst, Meldungen nicht versendet. Was während
//!   der Wartung passiert ist, wird mit dem nächsten Ergebnis danach gemeldet.
//! * **Wiederholung:** derselbe harte Problemzustand wird nach `renotify` erneut gemeldet (aus = `None`).
//! * **Entwarnung:** nur, wenn vorher ein Problem gemeldet wurde.
use chrono::{DateTime, Duration, Utc};
use nagios_plugin::State;

pub const HISTORY_LEN: usize = 21;
/// Schwellen in Prozent wie die Standardwerte von Nagios (`high_service_flap_threshold`, `low_service_flap_threshold`).
pub const FLAP_HIGH: f32 = 20.0;
pub const FLAP_LOW: f32 = 5.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateType {
    Soft,
    Hard,
}

impl StateType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Soft => "soft",
            Self::Hard => "hard",
        }
    }
    pub fn parse(s: &str) -> Self {
        if s == "soft" {
            Self::Soft
        } else {
            Self::Hard
        }
    }
}

/// Gespeicherter Zustand eines Services.
#[derive(Debug, Clone, PartialEq)]
pub struct Current {
    pub state: Option<State>,
    pub state_type: StateType,
    pub attempt: u8,
    pub hard_state: Option<State>,
    pub history: Vec<State>,
    pub flapping: bool,
    pub acked: bool,
    pub notified_state: Option<State>,
    pub notified_at: Option<DateTime<Utc>>,
}

impl Default for Current {
    fn default() -> Self {
        Self {
            state: None,
            state_type: StateType::Hard,
            attempt: 1,
            hard_state: None,
            history: Vec::new(),
            flapping: false,
            acked: false,
            notified_state: None,
            notified_at: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Input {
    pub state: State,
    pub now: DateTime<Utc>,
    pub max_attempts: u8,
    pub force_hard: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Context {
    /// Wartungsfenster aktiv oder Benachrichtigungen für den Service abgeschaltet.
    pub silenced: bool,
    pub renotify: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notification {
    Problem,
    Repeat,
    Recovery,
    FlappingStart,
    FlappingStop,
}

impl Notification {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Problem => "problem",
            Self::Repeat => "repeat",
            Self::Recovery => "recovery",
            Self::FlappingStart => "flapping_start",
            Self::FlappingStop => "flapping_stop",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub next: Current,
    pub flap_percent: f32,
    /// Zustand (inklusive soft) hat sich geändert.
    pub changed: bool,
    /// Harter Zustand hat sich geändert.
    pub hard_changed: bool,
    pub notification: Option<Notification>,
}

/// Gewichteter Anteil der Zustandswechsel in `history` (älteste zuerst), in Prozent. Der Nenner ist immer 20 (die volle
/// Fensterbreite), damit wenige Ergebnisse nach dem Start nicht gleich als Flattern gelten.
pub fn flap_percent(history: &[State]) -> f32 {
    let changes: Vec<bool> = history.windows(2).map(|w| w[0] != w[1]).collect();
    let n = HISTORY_LEN - 1;
    let step = 0.4 / (n as f32 - 1.0);
    let weighted: f32 = changes
        .iter()
        .rev()
        .take(n)
        .enumerate()
        .filter(|(_, c)| **c)
        .map(|(j, _)| 1.2 - j as f32 * step)
        .sum();
    weighted / n as f32 * 100.0
}

pub fn evaluate(cur: &Current, input: Input, ctx: Context) -> Outcome {
    let s = input.state;
    let max = input.max_attempts.max(1);
    let (state_type, attempt, hard_state) = if s.is_ok() {
        (StateType::Hard, 1, Some(State::Ok))
    } else if cur.state_type == StateType::Hard && cur.hard_state.is_some_and(|h| !h.is_ok()) {
        // Bereits hartes Problem: bleibt hart; ein Wechsel zwischen WARNING, CRITICAL und UNKNOWN ist ein harter Wechsel.
        (StateType::Hard, max, Some(s))
    } else {
        let attempt = if cur.state.is_none_or(State::is_ok) {
            1
        } else {
            cur.attempt.saturating_add(1)
        };
        if input.force_hard || attempt >= max {
            (StateType::Hard, max, Some(s))
        } else {
            (StateType::Soft, attempt, cur.hard_state)
        }
    };
    let hard_changed = hard_state != cur.hard_state && cur.hard_state.is_some();
    let mut history = cur.history.clone();
    history.push(s);
    if history.len() > HISTORY_LEN {
        history.drain(..history.len() - HISTORY_LEN);
    }
    let pct = flap_percent(&history);
    let flapping = if cur.flapping {
        pct >= FLAP_LOW
    } else {
        pct > FLAP_HIGH
    };
    let acked = cur.acked && !hard_changed && !s.is_ok();
    let mut next = Current {
        state: Some(s),
        state_type,
        attempt,
        hard_state,
        history,
        flapping,
        acked,
        notified_state: cur.notified_state,
        notified_at: cur.notified_at,
    };
    let hard_problem = state_type == StateType::Hard && !s.is_ok();
    let notification = if ctx.silenced {
        None
    } else if flapping && !cur.flapping {
        Some(Notification::FlappingStart)
    } else if !flapping && cur.flapping {
        Some(Notification::FlappingStop)
    } else if flapping {
        None
    } else if hard_problem && !acked {
        if cur.notified_state != Some(s) {
            Some(Notification::Problem)
        } else if ctx
            .renotify
            .zip(cur.notified_at)
            .is_some_and(|(d, at)| at + d <= input.now)
        {
            Some(Notification::Repeat)
        } else {
            None
        }
    } else if s.is_ok() && cur.notified_state.is_some() {
        Some(Notification::Recovery)
    } else {
        None
    };
    match notification {
        Some(Notification::Problem | Notification::Repeat) => {
            next.notified_state = Some(s);
            next.notified_at = Some(input.now);
        }
        Some(Notification::Recovery) => {
            next.notified_state = None;
            next.notified_at = Some(input.now);
        }
        // Endet das Flattern im Zustand OK, ist das zugleich die Entwarnung (keine zweite Meldung).
        Some(Notification::FlappingStop) if s.is_ok() => {
            next.notified_state = None;
            next.notified_at = Some(input.now);
        }
        _ => {}
    }
    Outcome {
        changed: cur.state != Some(s),
        hard_changed,
        flap_percent: pct,
        next,
        notification,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nagios_plugin::State::{Critical, Ok as OK, Unknown, Warning};

    fn t(min: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + min * 60, 0).unwrap()
    }

    /// Spielt eine Folge von Ergebnissen durch und liefert die Meldungen.
    fn play(states: &[State], max: u8, ctx: Context) -> (Current, Vec<(usize, Notification)>) {
        let mut cur = Current::default();
        let mut out = Vec::new();
        for (i, s) in states.iter().enumerate() {
            let o = evaluate(
                &cur,
                Input {
                    state: *s,
                    now: t(i as i64),
                    max_attempts: max,
                    force_hard: false,
                },
                ctx,
            );
            if let Some(n) = o.notification {
                out.push((i, n));
            }
            cur = o.next;
        }
        (cur, out)
    }

    #[test]
    fn first_ok_is_silent_and_hard() {
        let (c, n) = play(&[OK], 3, Context::default());
        assert!(n.is_empty());
        assert_eq!(c.state_type, StateType::Hard);
        assert_eq!(c.hard_state, Some(OK));
    }

    #[test]
    fn problem_becomes_hard_after_max_attempts_and_notifies_once() {
        let (c, n) = play(
            &[OK, Critical, Critical, Critical, Critical],
            3,
            Context::default(),
        );
        assert_eq!(n, [(3, Notification::Problem)]);
        assert_eq!(c.state_type, StateType::Hard);
        assert_eq!(c.attempt, 3);
        assert_eq!(c.notified_state, Some(Critical));
    }

    #[test]
    fn soft_problems_recover_silently_and_hard_ones_with_recovery() {
        let (_, n) = play(&[OK, Warning, OK], 3, Context::default());
        assert!(n.is_empty(), "{n:?}");
        let (c, n) = play(
            &[OK, Critical, Critical, Critical, OK],
            3,
            Context::default(),
        );
        assert_eq!(n, [(3, Notification::Problem), (4, Notification::Recovery)]);
        assert_eq!(c.notified_state, None);
        // A soft WARNING followed by a soft CRITICAL keeps counting attempts.
        let (c, _) = play(&[OK, Warning, Critical], 3, Context::default());
        assert_eq!((c.state_type, c.attempt), (StateType::Soft, 2));
    }

    #[test]
    fn single_attempt_and_forced_results_are_immediately_hard() {
        let (_, n) = play(&[OK, Critical], 1, Context::default());
        assert_eq!(n, [(1, Notification::Problem)]);
        // First ever result is a problem (backup "never ran"): forced hard.
        let o = evaluate(
            &Current::default(),
            Input {
                state: Critical,
                now: t(0),
                max_attempts: 5,
                force_hard: true,
            },
            Context::default(),
        );
        assert_eq!(o.next.state_type, StateType::Hard);
        assert_eq!(o.notification, Some(Notification::Problem));
    }

    #[test]
    fn change_between_problem_states_is_a_new_hard_problem_and_clears_the_ack() {
        let (mut c, _) = play(&[Warning], 1, Context::default());
        c.acked = true;
        let step = |c: &Current, s| {
            evaluate(
                c,
                Input {
                    state: s,
                    now: t(5),
                    max_attempts: 1,
                    force_hard: false,
                },
                Context::default(),
            )
        };
        let same = step(&c, Warning);
        assert_eq!(same.notification, None);
        assert!(same.next.acked);
        let worse = step(&c, Critical);
        assert!(worse.hard_changed);
        assert!(!worse.next.acked);
        assert_eq!(worse.notification, Some(Notification::Problem));
    }

    #[test]
    fn acknowledged_problems_are_not_repeated() {
        let ctx = Context {
            silenced: false,
            renotify: Some(Duration::minutes(2)),
        };
        let (mut c, n) = play(&[Critical, Critical], 1, ctx);
        assert_eq!(n, [(0, Notification::Problem)]);
        c.acked = true;
        let o = evaluate(
            &c,
            Input {
                state: Critical,
                now: t(10),
                max_attempts: 1,
                force_hard: false,
            },
            ctx,
        );
        assert_eq!(o.notification, None);
        // Recovery still ends the problem and is announced (the problem was notified).
        let o = evaluate(
            &o.next,
            Input {
                state: OK,
                now: t(11),
                max_attempts: 1,
                force_hard: false,
            },
            ctx,
        );
        assert_eq!(o.notification, Some(Notification::Recovery));
        assert!(!o.next.acked);
    }

    #[test]
    fn repeats_follow_the_interval() {
        let ctx = Context {
            silenced: false,
            renotify: Some(Duration::minutes(3)),
        };
        let (_, n) = play(&[Critical; 8], 1, ctx);
        assert_eq!(
            n,
            [
                (0, Notification::Problem),
                (3, Notification::Repeat),
                (6, Notification::Repeat)
            ]
        );
        let (_, n) = play(&[Critical; 8], 1, Context::default());
        assert_eq!(n, [(0, Notification::Problem)]);
    }

    #[test]
    fn silenced_services_notify_after_the_window() {
        let quiet = Context {
            silenced: true,
            renotify: None,
        };
        let (c, n) = play(&[OK, Critical, Critical], 1, quiet);
        assert!(n.is_empty());
        assert_eq!(c.notified_state, None);
        let o = evaluate(
            &c,
            Input {
                state: Critical,
                now: t(9),
                max_attempts: 1,
                force_hard: false,
            },
            Context::default(),
        );
        assert_eq!(o.notification, Some(Notification::Problem));
        // Recovery during a window is not announced if the problem never was.
        let (_, n) = play(&[OK, Critical, OK], 1, quiet);
        assert!(n.is_empty());
    }

    #[test]
    fn flapping_is_detected_announced_once_and_ends() {
        let mut seq = vec![OK; 5];
        for i in 0..10 {
            seq.push(if i % 2 == 0 { Critical } else { OK });
        }
        seq.extend([OK; 21]);
        let (c, n) = play(&seq, 1, Context::default());
        let kinds: Vec<Notification> = n.iter().map(|x| x.1).collect();
        assert_eq!(kinds[0], Notification::Problem, "{n:?}");
        assert!(kinds.contains(&Notification::FlappingStart), "{n:?}");
        assert_eq!(*kinds.last().unwrap(), Notification::FlappingStop, "{n:?}");
        assert_eq!(
            kinds
                .iter()
                .filter(|k| matches!(k, Notification::FlappingStart))
                .count(),
            1
        );
        assert!(!c.flapping);
        assert_eq!(c.history.len(), HISTORY_LEN);
    }

    #[test]
    fn flap_percent_weights_recent_changes_more() {
        assert_eq!(flap_percent(&[OK; 21]), 0.0);
        let alt: Vec<State> = (0..21)
            .map(|i| if i % 2 == 0 { OK } else { Unknown })
            .collect();
        assert!((flap_percent(&alt) - 100.0).abs() < 0.01);
        let old = [vec![OK, Critical], vec![Critical; 19]].concat();
        let new = [vec![OK; 20], vec![Critical]].concat();
        assert!(flap_percent(&new) > flap_percent(&old));
        // A few results right after the start are never flapping.
        assert!(flap_percent(&[OK, Critical, OK]) < FLAP_HIGH);
    }
}
