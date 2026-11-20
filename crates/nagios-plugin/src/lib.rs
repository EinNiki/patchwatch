//! Parser for the Nagios plugin API (Nagios Plugin Development Guidelines):
//!
//! * exit code: 0 = OK, 1 = WARNING, 2 = CRITICAL, 3 = UNKNOWN, everything else is UNKNOWN;
//! * first line of the output: status text, optionally followed by `|` and performance data;
//! * further lines: long text; the first of them that contains `|` starts more performance data, which then
//!   continues up to the end of the output;
//! * performance data: `'label'=value[UOM];[warn];[crit];[min];[max]`, separated by spaces.
//!
//! The input is untrusted (plugins and passive senders are written by users, and a compromised host could send
//! anything). Every function here is total: it never panics, it bounds every length, it only accepts finite
//! numbers and it removes control and bidirectional formatting characters from all text.

use std::fmt;

/// Largest accepted plugin output in bytes; the rest is cut off (and `truncated` is set).
pub const MAX_INPUT: usize = 16 * 1024;
/// Longest status text (first line) in characters.
pub const MAX_TEXT: usize = 1024;
/// Longest long text in characters.
pub const MAX_LONG_TEXT: usize = 8 * 1024;
/// Most performance data entries kept per result.
pub const MAX_PERF: usize = 64;
/// Longest performance data label in characters.
pub const MAX_LABEL: usize = 128;
/// Longest raw threshold range in characters.
const MAX_RANGE: usize = 48;

/// Service state as defined by the plugin API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    Ok = 0,
    Warning = 1,
    Critical = 2,
    Unknown = 3,
}

impl State {
    /// Maps a process exit code; codes outside 0..=3 (and a missing code, e.g. killed by a signal) are UNKNOWN.
    pub fn from_exit(code: Option<i32>) -> Self {
        match code {
            Some(0) => Self::Ok,
            Some(1) => Self::Warning,
            Some(2) => Self::Critical,
            _ => Self::Unknown,
        }
    }

    /// Strict inverse of [`State::code`]: only 0..=3.
    pub fn from_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::Ok),
            1 => Some(Self::Warning),
            2 => Some(Self::Critical),
            3 => Some(Self::Unknown),
            _ => None,
        }
    }

    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Warning => "WARNING",
            Self::Critical => "CRITICAL",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn is_ok(self) -> bool {
        self == Self::Ok
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Canonical unit after normalisation: times become seconds, sizes become bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Unit {
    None,
    Seconds,
    Percent,
    Bytes,
    Counter,
}

impl Unit {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Seconds => "s",
            Self::Percent => "%",
            Self::Bytes => "B",
            Self::Counter => "c",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "" => Some(Self::None),
            "s" => Some(Self::Seconds),
            "%" => Some(Self::Percent),
            "B" => Some(Self::Bytes),
            "c" => Some(Self::Counter),
            _ => None,
        }
    }
}

/// UOM of the plugin API with its factor to the canonical unit. Sizes use 1024 (as `check_disk` does).
/// The list is exactly the one of the guidelines; anything else is rejected instead of guessed.
fn uom(s: &str) -> Option<(Unit, f64)> {
    Some(match s {
        "" => (Unit::None, 1.0),
        "s" => (Unit::Seconds, 1.0),
        "ms" => (Unit::Seconds, 1e-3),
        "us" => (Unit::Seconds, 1e-6),
        "%" => (Unit::Percent, 1.0),
        "B" => (Unit::Bytes, 1.0),
        "KB" => (Unit::Bytes, 1024.0),
        "MB" => (Unit::Bytes, 1024.0 * 1024.0),
        "GB" => (Unit::Bytes, 1024.0 * 1024.0 * 1024.0),
        "TB" => (Unit::Bytes, 1024.0 * 1024.0 * 1024.0 * 1024.0),
        "c" => (Unit::Counter, 1.0),
        _ => return None,
    })
}

/// Threshold range (`10`, `10:`, `~:10`, `10:20`, `@10:20`). Alert when the value is outside `start..=end`
/// (or inside, with `@`). `None` bounds are infinite. Bounds are already scaled to the canonical unit.
#[derive(Debug, Clone, PartialEq)]
pub struct Range {
    pub start: Option<f64>,
    pub end: Option<f64>,
    pub inside: bool,
    /// The range as written by the plugin (sanitised, bounded).
    pub raw: String,
}

impl Range {
    /// Parses a range; `factor` scales the bounds to the canonical unit. Empty or malformed ranges are `None`.
    pub fn parse(s: &str, factor: f64) -> Option<Self> {
        let raw = s.trim();
        if raw.is_empty() || raw.chars().count() > MAX_RANGE {
            return None;
        }
        let (inside, body) = match raw.strip_prefix('@') {
            Some(rest) => (true, rest),
            None => (false, raw),
        };
        let (start, end) = match body.split_once(':') {
            None => (Some(0.0), Some(number(body)? * factor)),
            Some((a, b)) => {
                let start = match a {
                    "~" => None,
                    "" => Some(0.0),
                    _ => Some(number(a)? * factor),
                };
                let end = if b.is_empty() {
                    None
                } else {
                    Some(number(b)? * factor)
                };
                (start, end)
            }
        };
        if let (Some(a), Some(b)) = (start, end) {
            if a > b {
                return None;
            }
        }
        if start.is_some_and(|v| !v.is_finite()) || end.is_some_and(|v| !v.is_finite()) {
            return None;
        }
        Some(Self {
            start,
            end,
            inside,
            raw: raw.to_owned(),
        })
    }

    /// Would `value` raise an alert for this range?
    pub fn alerts(&self, value: f64) -> bool {
        let within = self.start.is_none_or(|s| value >= s) && self.end.is_none_or(|e| value <= e);
        if self.inside {
            within
        } else {
            !within
        }
    }
}

/// One performance data entry. `value` is `None` for `U` (value could not be determined).
#[derive(Debug, Clone, PartialEq)]
pub struct Perf {
    pub label: String,
    pub value: Option<f64>,
    pub unit: Unit,
    pub warn: Option<Range>,
    pub crit: Option<Range>,
    pub min: Option<f64>,
    pub max: Option<f64>,
}

/// Parsed plugin output.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Output {
    pub text: String,
    pub long_text: String,
    pub perf: Vec<Perf>,
    /// Input, text or long text was cut to the limits above.
    pub truncated: bool,
    /// Performance data entries that were malformed or beyond [`MAX_PERF`] and therefore dropped.
    pub perf_rejected: usize,
}

/// Plain decimal number as the guidelines allow it (`[-0-9.]`, plus an exponent and a leading `+`, which some
/// plugins print). Only finite values; `NaN`, `inf` and overflowing exponents are rejected.
fn number(s: &str) -> Option<f64> {
    if s.is_empty()
        || s.len() > 32
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+' | b'e' | b'E'))
        || !s.bytes().any(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse::<f64>().ok().filter(|v| v.is_finite())
}

/// Characters that are never kept: C0/C1 controls (except newline, handled by the caller) and the bidirectional
/// formatting characters that can make text look different from what it is (Trojan Source, CVE-2021-42574).
fn is_forbidden(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t')
        || matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        || c == '\u{FEFF}'
}

/// Removes forbidden characters, turns tabs into spaces and cuts to `max` characters.
/// Returns the cleaned text and whether it was cut.
pub fn sanitize(s: &str, max: usize) -> (String, bool) {
    let mut out = String::with_capacity(s.len().min(max.saturating_mul(4)));
    let mut n = 0usize;
    for c in s.chars() {
        if is_forbidden(c) {
            continue;
        }
        if n == max {
            return (out, true);
        }
        out.push(if c == '\t' { ' ' } else { c });
        n += 1;
    }
    (out, false)
}

/// Bytes to text: cuts at [`MAX_INPUT`], replaces invalid UTF-8, drops carriage returns.
fn decode(raw: &[u8]) -> (String, bool) {
    let truncated = raw.len() > MAX_INPUT;
    let bytes = &raw[..raw.len().min(MAX_INPUT)];
    let text = String::from_utf8_lossy(bytes).replace('\r', "");
    (text, truncated)
}

/// Parses complete plugin output (stdout).
pub fn parse_output(raw: &[u8]) -> Output {
    let (text, mut truncated) = decode(raw);
    let mut lines = text.split('\n');
    let first = lines.next().unwrap_or("");
    let (status, mut perf_text) = match first.split_once('|') {
        Some((a, b)) => (a, b.to_owned()),
        None => (first, String::new()),
    };
    // Long text up to the first line with '|'; that line's rest and every following line are performance data.
    let mut long_lines: Vec<&str> = Vec::new();
    let mut in_perf = false;
    for line in lines {
        if in_perf {
            perf_text.push(' ');
            perf_text.push_str(line);
        } else if let Some((a, b)) = line.split_once('|') {
            long_lines.push(a);
            perf_text.push(' ');
            perf_text.push_str(b);
            in_perf = true;
        } else {
            long_lines.push(line);
        }
    }
    while long_lines.last().is_some_and(|l| l.trim().is_empty()) {
        long_lines.pop();
    }
    let (status, cut_text) = sanitize(status.trim(), MAX_TEXT);
    let (long_text, cut_long) = sanitize(long_lines.join("\n").trim_end(), MAX_LONG_TEXT);
    truncated |= cut_text || cut_long;
    let (perf, perf_rejected) = parse_perfdata(&perf_text);
    Output {
        text: status,
        long_text,
        perf,
        truncated,
        perf_rejected,
    }
}

/// Splits performance data into tokens (label and value part). Quoted labels may contain spaces and `=`;
/// a quote inside a quoted label is written as two quotes. Returns `(label, value)` or `None` for junk.
fn tokens(s: &str) -> Vec<Option<(String, String)>> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let n = chars.len();
    while i < n {
        while i < n && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        let mut label = String::new();
        let mut ok = true;
        if chars[i] == '\'' {
            i += 1;
            let mut closed = false;
            while i < n {
                if chars[i] == '\'' {
                    if i + 1 < n && chars[i + 1] == '\'' {
                        label.push('\'');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                label.push(chars[i]);
                i += 1;
            }
            if !closed || i >= n || chars[i] != '=' {
                ok = false;
            }
        } else {
            while i < n && chars[i] != '=' && !chars[i].is_whitespace() {
                label.push(chars[i]);
                i += 1;
            }
            if i >= n || chars[i] != '=' {
                ok = false;
            }
        }
        if !ok {
            // Skip to the next whitespace: the rest of this token is unusable.
            while i < n && !chars[i].is_whitespace() {
                i += 1;
            }
            out.push(None);
            continue;
        }
        i += 1; // '='
        let mut value = String::new();
        while i < n && !chars[i].is_whitespace() {
            value.push(chars[i]);
            i += 1;
        }
        out.push(Some((label, value)));
    }
    out
}

/// Parses one value part `value[UOM];warn;crit;min;max` for `label`.
fn entry(label: String, value: &str) -> Option<Perf> {
    let (label, _) = sanitize(label.trim(), usize::MAX);
    if label.is_empty() || label.chars().count() > MAX_LABEL {
        return None;
    }
    let fields: Vec<&str> = value.split(';').collect();
    if fields.len() > 5 || fields[0].is_empty() {
        return None;
    }
    let (value, unit, factor) = if fields[0] == "U" {
        (None, Unit::None, 1.0)
    } else {
        let split = fields[0]
            .find(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | 'e' | 'E')))
            .unwrap_or(fields[0].len());
        let (num, raw_unit) = fields[0].split_at(split);
        let (unit, factor) = uom(raw_unit)?;
        (Some(number(num)? * factor), unit, factor)
    };
    let field = |i: usize| fields.get(i).copied().unwrap_or("");
    // Empty fields are allowed ("a=1;;;0;100"); malformed thresholds and limits are dropped, not the whole entry.
    let bound = |s: &str| number(s).map(|v| v * factor);
    Some(Perf {
        label,
        value,
        unit,
        warn: Range::parse(field(1), factor),
        crit: Range::parse(field(2), factor),
        min: bound(field(3)),
        max: bound(field(4)),
    })
}

/// Parses performance data; returns the entries and the number of rejected ones.
pub fn parse_perfdata(s: &str) -> (Vec<Perf>, usize) {
    let mut perf: Vec<Perf> = Vec::new();
    let mut rejected = 0usize;
    for t in tokens(s) {
        match t.and_then(|(l, v)| entry(l, &v)) {
            // Duplicate labels: the first one wins (graphs need one series per label).
            Some(p) if perf.len() < MAX_PERF && !perf.iter().any(|q| q.label == p.label) => {
                perf.push(p)
            }
            _ => rejected += 1,
        }
    }
    (perf, rejected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Output {
        parse_output(s.as_bytes())
    }

    #[test]
    fn exit_codes_map_to_states() {
        assert_eq!(State::from_exit(Some(0)), State::Ok);
        assert_eq!(State::from_exit(Some(1)), State::Warning);
        assert_eq!(State::from_exit(Some(2)), State::Critical);
        assert_eq!(State::from_exit(Some(3)), State::Unknown);
        for c in [4, 127, 255, -1, i32::MAX] {
            assert_eq!(State::from_exit(Some(c)), State::Unknown, "{c}");
        }
        assert_eq!(State::from_exit(None), State::Unknown);
        assert_eq!(State::from_code(2), Some(State::Critical));
        assert_eq!(State::from_code(4), None);
        assert_eq!(State::Critical.to_string(), "CRITICAL");
    }

    #[test]
    fn status_text_and_simple_perfdata() {
        let o = p("DISK OK - free space: / 3326 MB (56%); | /=2643MB;5948;5958;0;5968\n");
        assert_eq!(o.text, "DISK OK - free space: / 3326 MB (56%);");
        assert_eq!(o.long_text, "");
        assert_eq!(o.perf.len(), 1);
        let d = &o.perf[0];
        assert_eq!(d.label, "/");
        assert_eq!(d.unit, Unit::Bytes);
        assert_eq!(d.value, Some(2643.0 * 1024.0 * 1024.0));
        assert_eq!(d.warn.as_ref().unwrap().end, Some(5948.0 * 1024.0 * 1024.0));
        assert_eq!(d.max, Some(5968.0 * 1024.0 * 1024.0));
        assert!(!o.truncated);
        assert_eq!(o.perf_rejected, 0);
    }

    #[test]
    fn long_text_and_multiline_perfdata() {
        let o = p(
            "DISK OK - free space: / 3326 MB (56%); | /=2643MB;5948;5958;0;5968\n\
                   / 15272 MB (77%);\n\
                   /boot 68 MB (69%);\n\
                   /home 69357 MB (27%);\n\
                   /var/log 819 MB (84%); | /boot=68MB;88;93;0;98\n\
                   /home=69357MB;253404;253409;0;253414 \n\
                   /var/log=818MB;970;975;0;980\n",
        );
        assert_eq!(
            o.long_text,
            "/ 15272 MB (77%);\n/boot 68 MB (69%);\n/home 69357 MB (27%);\n/var/log 819 MB (84%);"
        );
        let labels: Vec<&str> = o.perf.iter().map(|x| x.label.as_str()).collect();
        assert_eq!(labels, ["/", "/boot", "/home", "/var/log"]);
    }

    #[test]
    fn quoted_labels_with_spaces_equals_and_escaped_quotes() {
        let o = p("OK | 'C:\\ Label'=10% 'a=b'=1 'it''s'=2c 'x y z'=3s");
        let labels: Vec<&str> = o.perf.iter().map(|x| x.label.as_str()).collect();
        assert_eq!(labels, ["C:\\ Label", "a=b", "it's", "x y z"]);
        assert_eq!(o.perf[2].unit, Unit::Counter);
        assert_eq!(o.perf[3].unit, Unit::Seconds);
    }

    #[test]
    fn every_uom_is_normalised() {
        let o = p("OK | a=1s b=250ms c=500us d=5% e=1B f=2KB g=3MB h=4GB i=5TB j=7c k=9");
        let v: Vec<(Unit, f64)> = o.perf.iter().map(|x| (x.unit, x.value.unwrap())).collect();
        let k = 1024.0;
        assert_eq!(
            v,
            [
                (Unit::Seconds, 1.0),
                (Unit::Seconds, 0.25),
                (Unit::Seconds, 0.0005),
                (Unit::Percent, 5.0),
                (Unit::Bytes, 1.0),
                (Unit::Bytes, 2.0 * k),
                (Unit::Bytes, 3.0 * k * k),
                (Unit::Bytes, 4.0 * k * k * k),
                (Unit::Bytes, 5.0 * k * k * k * k),
                (Unit::Counter, 7.0),
                (Unit::None, 9.0),
            ]
        );
        // Thresholds and limits scale with the unit.
        let o = p("PING OK | rta=12.5ms;100;500;0");
        let r = &o.perf[0];
        assert_eq!(r.value, Some(0.0125));
        assert_eq!(r.warn.as_ref().unwrap().end, Some(0.1));
        assert_eq!(r.crit.as_ref().unwrap().end, Some(0.5));
        assert_eq!(r.min, Some(0.0));
    }

    #[test]
    fn unknown_units_and_bad_numbers_are_rejected_not_guessed() {
        let o = p("OK | a=1KiB b=1,5 c=NaN d=inf e=1e309 f=- g=. h=0x10 i=12 j=1e3");
        let labels: Vec<&str> = o.perf.iter().map(|x| x.label.as_str()).collect();
        assert_eq!(labels, ["i", "j"]);
        assert_eq!(o.perf[1].value, Some(1000.0));
        assert_eq!(o.perf_rejected, 8);
    }

    #[test]
    fn empty_fields_and_undetermined_values() {
        let o = p("OK | load1=0.42;;;0; load5=U;;; used=5;;;;100 x=1;2;3;4;5;6");
        assert_eq!(o.perf.len(), 3);
        assert_eq!(o.perf[0].warn, None);
        assert_eq!(o.perf[0].min, Some(0.0));
        assert_eq!(o.perf[0].max, None);
        assert_eq!(o.perf[1].value, None);
        assert_eq!(o.perf[2].max, Some(100.0));
        assert_eq!(o.perf_rejected, 1, "six fields are too many");
    }

    #[test]
    fn ranges_follow_the_guidelines() {
        let r = |s: &str| Range::parse(s, 1.0).unwrap();
        // 10: alert outside 0..10
        assert!(r("10").alerts(11.0) && r("10").alerts(-1.0) && !r("10").alerts(5.0));
        // 10: alert below 10
        assert!(r("10:").alerts(9.0) && !r("10:").alerts(1e9));
        // ~:10 alert above 10
        assert!(r("~:10").alerts(11.0) && !r("~:10").alerts(-1e9));
        // 10:20 alert outside, @10:20 alert inside
        assert!(r("10:20").alerts(9.0) && !r("10:20").alerts(15.0));
        assert!(r("@10:20").alerts(15.0) && !r("@10:20").alerts(25.0));
        assert_eq!(r("~:10").start, None);
        for bad in ["", "20:10", "a", "1:2:3", "@", "~", "nan:1", ":x"] {
            assert!(Range::parse(bad, 1.0).is_none(), "{bad}");
        }
        // A malformed threshold drops only the threshold.
        let o = p("OK | a=1;x;2");
        assert_eq!(o.perf[0].warn, None);
        assert_eq!(o.perf[0].crit.as_ref().unwrap().end, Some(2.0));
    }

    #[test]
    fn junk_tokens_are_counted_and_skipped() {
        let o = p("OK | a=1 =2 b c= 'q'x=3 d=4");
        let labels: Vec<&str> = o.perf.iter().map(|x| x.label.as_str()).collect();
        assert_eq!(labels, ["a", "d"]);
        assert_eq!(o.perf_rejected, 4);
        // An unterminated quote swallows the rest of the line; nothing is invented.
        let o = p("OK | 'unterminated=1 a=1");
        assert!(o.perf.is_empty());
        assert_eq!(o.perf_rejected, 1);
        // Malformed limits are dropped, the value stays.
        let o = p("OK | a=1;;;x;y");
        assert_eq!(
            (o.perf[0].value, o.perf[0].min, o.perf[0].max),
            (Some(1.0), None, None)
        );
    }

    #[test]
    fn control_bidi_and_invalid_utf8_are_removed() {
        let raw = b"OK \x1b[31mrot\x1b[0m \xff\xfe Ende\x00\r\nzwei\tTab \xe2\x80\xae gespiegelt";
        let o = parse_output(raw);
        assert!(!o.text.contains('\u{1b}') && !o.text.contains('\0'));
        assert!(
            o.text.contains('\u{FFFD}'),
            "invalid UTF-8 is replaced: {:?}",
            o.text
        );
        assert!(o.long_text.starts_with("zwei Tab"));
        assert!(!o.long_text.contains('\u{202E}'));
        let o = p("OK | '\u{202E}abc'=1");
        assert_eq!(o.perf[0].label, "abc");
    }

    #[test]
    fn very_long_and_huge_inputs_are_bounded() {
        let big = format!("{}\n{}", "x".repeat(100_000), "y\n".repeat(100_000));
        let o = p(&big);
        assert!(o.truncated);
        assert_eq!(o.text.chars().count(), MAX_TEXT);
        assert!(o.long_text.chars().count() <= MAX_LONG_TEXT);

        let many: String = (0..500).map(|i| format!("m{i}=1 ")).collect();
        let o = p(&format!("OK | {many}"));
        assert_eq!(o.perf.len(), MAX_PERF);
        assert_eq!(o.perf_rejected, 500 - MAX_PERF);

        let label = "l".repeat(MAX_LABEL + 1);
        assert!(p(&format!("OK | {label}=1")).perf.is_empty());
        let label = "l".repeat(MAX_LABEL);
        assert_eq!(p(&format!("OK | {label}=1")).perf.len(), 1);
    }

    #[test]
    fn empty_output_and_duplicates() {
        let o = parse_output(b"");
        assert_eq!(o, Output::default());
        let o = p("OK | a=1 a=2");
        assert_eq!(o.perf.len(), 1);
        assert_eq!(o.perf[0].value, Some(1.0));
        assert_eq!(o.perf_rejected, 1);
    }

    /// Deterministic random inputs: nothing panics and every limit holds.
    #[test]
    fn random_inputs_never_panic_and_stay_bounded() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let alphabet = b"'= ;:|@~.-+eE0123456789abcUMBKGTs%\n\r\t\x00\xff\xc3";
        for round in 0..3000 {
            let len = (round * 7) % 600;
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                buf.push(alphabet[(seed % alphabet.len() as u64) as usize]);
            }
            let o = parse_output(&buf);
            assert!(o.text.chars().count() <= MAX_TEXT);
            assert!(o.long_text.chars().count() <= MAX_LONG_TEXT);
            assert!(o.perf.len() <= MAX_PERF);
            for x in &o.perf {
                assert!(x.value.is_none_or(f64::is_finite));
                assert!(!x.label.is_empty() && x.label.chars().count() <= MAX_LABEL);
                assert!(!x.label.chars().any(is_forbidden));
            }
            assert!(!o.text.chars().any(is_forbidden));
        }
    }
}
