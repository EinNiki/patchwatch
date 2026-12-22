//! Pending updates from the Windows Update Agent, read by one fixed PowerShell script.
use super::clean;
use crate::collect::updates::{Kind, UpdateItem, Updates};
use serde::Deserialize;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The server accepts at most this many entries.
const MAX_ITEMS: usize = 1000;
const MAX_OUTPUT: u64 = 4 * 1024 * 1024;

/// Fixed text, nothing is ever inserted. It evaluates what Windows itself found in its last search (`Online = $false`) and
/// when that was. A security update is recognised by the ID of its category, which is the same in every language.
/// The bytes are written directly because the encoding of the console depends on the system.
const SCRIPT: &str = "$ErrorActionPreference = 'Stop'; \
    $last = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastSearchSuccessDate; \
    $searched = $null; \
    if ($last) { $searched = [int64]($last - [datetime]'1970-01-01').TotalSeconds }; \
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); \
    $searcher.Online = $false; \
    $found = $searcher.Search('IsInstalled=0 and IsHidden=0 and Type=''Software'''); \
    if ($found.ResultCode -ne 2) { throw 'search failed' }; \
    $items = @(foreach ($u in $found.Updates) { \
    $security = [bool]$u.MsrcSeverity; \
    foreach ($c in $u.Categories) { if ($c.CategoryID -eq '0fa1201d-4330-4fa8-8ae9-b877473b6441') { $security = $true } }; \
    @{ title = [string]$u.Title; kb = @(foreach ($k in $u.KBArticleIDs) { [string]$k }); security = $security } }); \
    $json = ConvertTo-Json -InputObject @{ searched = $searched; items = $items } -Depth 4 -Compress; \
    $bytes = [Text.Encoding]::UTF8.GetBytes($json); \
    $out = [Console]::OpenStandardOutput(); \
    $out.Write($bytes, 0, $bytes.Length); \
    $out.Flush()";

#[derive(Deserialize)]
struct Found {
    /// Last successful search of Windows, Unix seconds.
    searched: Option<u64>,
    items: Vec<Item>,
}

#[derive(Deserialize)]
struct Item {
    title: String,
    kb: Vec<String>,
    security: bool,
}

/// Time of the last search and the pending updates; `None` if either is unknown.
#[cfg(windows)]
pub fn collect() -> Option<(u64, Updates)> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // Absolute path: the search path of the system plays no part.
    let root = std::env::var_os("SystemRoot")?;
    let program =
        std::path::Path::new(&root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let out = run_limited(
        Command::new(program)
            .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
            .creation_flags(CREATE_NO_WINDOW),
        Duration::from_secs(300),
    )?;
    parse(&out)
}

fn parse(out: &[u8]) -> Option<(u64, Updates)> {
    let out = out.strip_prefix(b"\xef\xbb\xbf").unwrap_or(out);
    let found: Found = serde_json::from_slice(out).ok()?;
    let searched = found.searched?;
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    let pending = count(found.items.len());
    let security = count(found.items.iter().filter(|i| i.security).count());
    let mut items: Vec<UpdateItem> = found
        .items
        .into_iter()
        .filter_map(|i| {
            let kb = i.kb.first().and_then(|kb| clean(&format!("KB{kb}")));
            Some(UpdateItem {
                name: clean(&i.title)?,
                kind: Kind::Upgrade,
                from: None,
                to: Some(kb.unwrap_or_else(|| "-".into())),
                origin: "Windows Update".into(),
                security: i.security,
            })
        })
        .collect();
    items.sort_by_key(|i| !i.security);
    items.truncate(MAX_ITEMS);
    let updates = Updates {
        pending,
        security,
        remove: 0,
        items,
    };
    Some((searched, updates))
}

/// Standard output of a program that ended successfully within `limit`; otherwise it is stopped.
fn run_limited(command: &mut Command, limit: Duration) -> Option<Vec<u8>> {
    let deadline = Instant::now() + limit;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let read = stdout.take(MAX_OUTPUT + 1).read_to_end(&mut out);
        let _ = tx.send(read.ok().map(|_| out));
    });
    let out = rx.recv_timeout(limit).ok().flatten();
    // The output ends when the program does; what is still missing is its exit code.
    while out.is_some() && Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => {
                return out.filter(|o| status.success() && o.len() as u64 <= MAX_OUTPUT)
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUT: &str = r#"{"searched":1733900000,"items":[
      {"title":"2024-12 Kumulatives Update für Windows 11 (KB5048667)","kb":["5048667"],"security":true},
      {"title":"Tool zum Entfernen bösartiger Software","kb":["890830","1"],"security":false},
      {"title":"Ohne Nummer","kb":[],"security":false}]}"#;

    #[test]
    fn updates_with_kb_number_security_first() {
        // Windows PowerShell may put a byte order mark in front.
        let (searched, u) = parse(format!("\u{feff}{OUT}\r\n").as_bytes()).unwrap();
        assert_eq!(searched, 1_733_900_000);
        assert_eq!((u.pending, u.security, u.remove), (3, 1, 0));
        let first = &u.items[0];
        assert!(first.security && first.name.ends_with("(KB5048667)"));
        assert_eq!(first.to.as_deref(), Some("KB5048667"));
        assert_eq!(first.kind, Kind::Upgrade);
        assert_eq!(first.origin, "Windows Update");
        let to = |name: &str| {
            let i = u.items.iter().find(|i| i.name.starts_with(name)).unwrap();
            i.to.as_deref().unwrap().to_owned()
        };
        assert_eq!(to("Tool"), "KB890830");
        assert_eq!(to("Ohne"), "-");
    }

    #[test]
    fn without_a_successful_search_the_state_is_unknown_not_zero() {
        assert!(parse(br#"{"searched":null,"items":[]}"#).is_none());
        assert!(parse(br#"{"items":[]}"#).is_none());
        assert!(parse(b"").is_none());
        assert!(parse(b"Zugriff verweigert").is_none());
        let (_, none) = parse(br#"{"searched":1733900000,"items":[]}"#).unwrap();
        assert_eq!((none.pending, none.security), (0, 0));
    }

    #[test]
    fn the_script_only_reads() {
        assert!(!SCRIPT.contains('"'), "it is passed as one quoted argument");
        for word in ["Install", "Download", "Remove", "Hide", "Set-"] {
            let without_criteria = SCRIPT
                .replace("IsInstalled=0", "")
                .replace("IsHidden=0", "");
            assert!(!without_criteria.contains(word), "{word}");
        }
        assert!(
            SCRIPT.contains("Online = $false"),
            "no network access of its own"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_hanging_program_is_stopped() {
        let sh = |script: &str, limit| {
            run_limited(
                std::process::Command::new("sh").args(["-c", script]),
                std::time::Duration::from_millis(limit),
            )
        };
        assert_eq!(sh("echo ok", 5000).as_deref(), Some(&b"ok\n"[..]));
        assert_eq!(sh("echo ok; exit 3", 5000), None);
        let started = std::time::Instant::now();
        assert_eq!(sh("exec sleep 30", 300), None);
        assert!(started.elapsed().as_secs() < 5);
    }
}
