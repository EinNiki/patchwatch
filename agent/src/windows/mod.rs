//! The agent on Windows. It only reports: installed software, pending updates, reboot state. Nothing here changes the system.
//!
//! Registry access and PowerShell sit behind small functions, everything that interprets their output is plain code and
//! is tested on every platform.
#[cfg(windows)]
pub mod cli;
mod os;
mod registry;
#[cfg(windows)]
pub mod report;
mod software;
mod updates;

/// The server accepts at most this many bytes per name or version.
const MAX_TEXT: usize = 128;

/// Free text from the registry or Windows Update as the server accepts it: no control characters, at most `MAX_TEXT` bytes.
fn clean(text: &str) -> Option<String> {
    let mut out = String::new();
    for c in text.trim().chars() {
        let c = if c.is_control() { ' ' } else { c };
        if out.len() + c.len_utf8() > MAX_TEXT {
            break;
        }
        out.push(c);
    }
    let out = out.trim_end();
    (!out.is_empty()).then(|| out.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_cut_at_a_character_and_has_no_control_characters() {
        assert_eq!(clean("  7-Zip\t24.09\r\n"), Some("7-Zip 24.09".into()));
        assert_eq!(clean(" \0\n "), None);
        let long = clean(&format!("{}ü", "x".repeat(127))).unwrap();
        assert_eq!(long, "x".repeat(127), "never half an umlaut");
    }
}
