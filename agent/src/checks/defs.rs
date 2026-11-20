//! Lokale Check-Definitionen aus `/etc/patchwatch/checks.d/*.toml`.
//!
//! Sicherheitsrahmen: Ausgeführt wird nur, was hier steht. Der Server kann weder Befehle noch Pfade vorgeben. Eine Datei
//! zählt nur, wenn sie eine normale Datei (kein Symlink) ist, einem vertrauten Benutzer (root) gehört und weder für die
//! Gruppe noch für andere beschreibbar ist; dasselbe gilt für das Plugin und jedes Verzeichnis auf dem Weg dorthin
//! (Verzeichnisse mit Sticky-Bit wie `/tmp` sind erlaubt). So kann der unprivilegierte Agentbenutzer weder eine Definition
//! anlegen noch ein Plugin austauschen.
use serde::Deserialize;
use std::fs::Metadata;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub const DEFAULT_DIR: &str = "/etc/patchwatch/checks.d";
/// Höchstens so viele Checks je Host (Rest wird gemeldet und ignoriert).
pub const MAX_CHECKS: usize = 64;
const MAX_FILE_BYTES: u64 = 16 * 1024;
const MAX_ARGS: usize = 64;
const MAX_ARG_BYTES: usize = 1024;
pub const INTERVAL_RANGE: std::ops::RangeInclusive<u64> = 30..=86_400;
pub const TIMEOUT_RANGE: std::ops::RangeInclusive<u64> = 1..=120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    System,
    Backup,
    Other,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    name: String,
    /// Programm mit absolutem Pfad und feste Argumente. Keine Shell: jedes Element ist genau ein Argument.
    command: Vec<String>,
    #[serde(default = "default_interval")]
    interval_secs: u64,
    #[serde(default = "default_timeout")]
    timeout_secs: u64,
    #[serde(default = "default_category")]
    category: Category,
    /// Fehlversuche bis zum harten Zustand (Standard: Einstellung des Servers).
    max_check_attempts: Option<u8>,
}

fn default_interval() -> u64 {
    300
}
fn default_timeout() -> u64 {
    30
}
fn default_category() -> Category {
    Category::System
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub category: Category,
    pub max_check_attempts: Option<u8>,
}

/// Ergebnis des Einlesens: gültige Checks, Checks mit gültigem Namen, aber unzulässiger Definition (werden nie
/// ausgeführt, nur als UNKNOWN gemeldet) und sonstige Probleme (nur fürs Journal).
#[derive(Debug, Default)]
pub struct Loaded {
    pub checks: Vec<Check>,
    pub invalid: Vec<(String, String)>,
    pub problems: Vec<String>,
}

/// Wem Definitionen und Plugins gehören dürfen. Im Betrieb nur root; Tests ergänzen den eigenen Benutzer.
#[derive(Debug, Clone)]
pub struct Trust {
    pub owners: Vec<u32>,
}

impl Trust {
    pub fn system() -> Self {
        Self { owners: vec![0] }
    }

    fn meta_ok(&self, m: &Metadata, what: &str, p: &Path) -> Result<(), String> {
        if !self.owners.contains(&m.uid()) {
            return Err(format!("{what} {} gehört nicht root", p.display()));
        }
        let mode = m.permissions().mode();
        let sticky_dir = m.is_dir() && mode & 0o1000 != 0;
        if mode & 0o022 != 0 && !sticky_dir {
            return Err(format!(
                "{what} {} ist für Gruppe oder andere beschreibbar",
                p.display()
            ));
        }
        Ok(())
    }

    /// Jedes Verzeichnis vom Wurzelverzeichnis bis `dir` (einschließlich) muss vertrauenswürdig sein.
    fn dirs_ok(&self, dir: &Path) -> Result<(), String> {
        let mut cur = PathBuf::new();
        for c in dir.components() {
            cur.push(c);
            let m = std::fs::metadata(&cur)
                .map_err(|e| format!("Verzeichnis {} nicht lesbar: {e}", cur.display()))?;
            self.meta_ok(&m, "Verzeichnis", &cur)?;
        }
        Ok(())
    }
}

pub fn valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Prüft das Plugin: absoluter Pfad ohne `..`, aufgelöst eine ausführbare, vertrauenswürdige Datei in
/// vertrauenswürdigen Verzeichnissen. Liefert den aufgelösten Pfad (der ausgeführt wird).
fn program_ok(raw: &str, trust: &Trust) -> Result<PathBuf, String> {
    let p = Path::new(raw);
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "Plugin-Pfad muss absolut sein und darf kein .. enthalten: {raw}"
        ));
    }
    let real = std::fs::canonicalize(p).map_err(|e| format!("Plugin {raw} nicht gefunden: {e}"))?;
    let m = std::fs::metadata(&real).map_err(|e| format!("Plugin {raw}: {e}"))?;
    if !m.is_file() {
        return Err(format!("Plugin {raw} ist keine Datei"));
    }
    if m.permissions().mode() & 0o111 == 0 {
        return Err(format!("Plugin {raw} ist nicht ausführbar"));
    }
    trust.meta_ok(&m, "Plugin", &real)?;
    if let Some(parent) = real.parent() {
        trust.dirs_ok(parent)?;
    }
    Ok(real)
}

fn check_from(f: File, trust: &Trust) -> Result<Check, String> {
    let (prog, args) = f
        .command
        .split_first()
        .ok_or("command ist leer (erstes Element: Plugin mit absolutem Pfad)")?;
    if args.len() > MAX_ARGS {
        return Err(format!("höchstens {MAX_ARGS} Argumente"));
    }
    if f.command
        .iter()
        .any(|a| a.len() > MAX_ARG_BYTES || a.contains('\0'))
    {
        return Err(format!(
            "Argumente höchstens {MAX_ARG_BYTES} Byte, ohne NUL"
        ));
    }
    if !INTERVAL_RANGE.contains(&f.interval_secs) {
        return Err("interval_secs muss zwischen 30 und 86400 liegen".into());
    }
    if !TIMEOUT_RANGE.contains(&f.timeout_secs) {
        return Err("timeout_secs muss zwischen 1 und 120 liegen".into());
    }
    if f.max_check_attempts.is_some_and(|n| !(1..=10).contains(&n)) {
        return Err("max_check_attempts muss zwischen 1 und 10 liegen".into());
    }
    let program = program_ok(prog, trust)?;
    Ok(Check {
        name: f.name,
        program,
        args: args.to_vec(),
        interval_secs: f.interval_secs,
        timeout_secs: f.timeout_secs,
        category: f.category,
        max_check_attempts: f.max_check_attempts,
    })
}

/// Liest alle `*.toml` in `dir` (alphabetisch). Fehlt das Verzeichnis, gibt es schlicht keine Checks.
pub fn load_dir(dir: &Path, trust: &Trust) -> Loaded {
    let mut out = Loaded::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return out,
        Err(e) => {
            out.problems
                .push(format!("{} nicht lesbar: {e}", dir.display()));
            return out;
        }
    };
    let real_dir = match std::fs::canonicalize(dir) {
        Ok(d) => d,
        Err(e) => {
            out.problems
                .push(format!("{} nicht lesbar: {e}", dir.display()));
            return out;
        }
    };
    if let Err(e) = trust.dirs_ok(&real_dir) {
        out.problems.push(e);
        return out;
    }
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    files.sort();
    for path in files {
        let m = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                out.problems.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        if !m.file_type().is_file() {
            out.problems.push(format!(
                "{} ist keine normale Datei (Symlinks werden nicht gelesen)",
                path.display()
            ));
            continue;
        }
        if let Err(e) = trust.meta_ok(&m, "Definition", &path) {
            out.problems.push(e);
            continue;
        }
        if m.len() > MAX_FILE_BYTES {
            out.problems
                .push(format!("{} ist größer als 16 KiB", path.display()));
            continue;
        }
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                out.problems.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        let file: File = match toml::from_str(&text) {
            Ok(f) => f,
            Err(e) => {
                out.problems.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        if !valid_name(&file.name) {
            out.problems.push(format!(
                "{}: name muss 1–64 Zeichen aus A–Z, a–z, 0–9, '.', '_', '-' sein",
                path.display()
            ));
            continue;
        }
        let taken = out.checks.iter().any(|c| c.name == file.name)
            || out.invalid.iter().any(|(n, _)| *n == file.name);
        if taken {
            out.problems.push(format!(
                "{}: Name {} ist schon vergeben",
                path.display(),
                file.name
            ));
            continue;
        }
        if out.checks.len() + out.invalid.len() >= MAX_CHECKS {
            out.problems.push(format!(
                "mehr als {MAX_CHECKS} Checks, {} wird ignoriert",
                path.display()
            ));
            continue;
        }
        let name = file.name.clone();
        match check_from(file, trust) {
            Ok(c) => out.checks.push(c),
            Err(e) => out.invalid.push((name, e)),
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Eigenes Testverzeichnis (0755) unter dem temporären Verzeichnis; der eigene Benutzer gilt als vertraut.
    pub fn sandbox(name: &str) -> (PathBuf, Trust) {
        let d = std::env::temp_dir().join(format!("pw-checks-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let me = std::fs::metadata(&d).unwrap().uid();
        (
            d,
            Trust {
                owners: vec![0, me],
            },
        )
    }

    pub fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn def(dir: &Path, file: &str, body: &str) {
        let p = dir.join(file);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[test]
    fn valid_definitions_are_loaded_in_order() {
        let (d, trust) = sandbox("ok");
        let plugin = script(&d, "plug", "echo OK");
        let checks = d.join("checks.d");
        std::fs::create_dir(&checks).unwrap();
        std::fs::set_permissions(&checks, std::fs::Permissions::from_mode(0o755)).unwrap();
        def(
            &checks,
            "b.toml",
            &format!(
                "name = \"disk\"\ncommand = [\"{}\", \"-w\", \"20%\"]\ninterval_secs = 60\ncategory = \"system\"",
                plugin.display()
            ),
        );
        def(
            &checks,
            "a.toml",
            &format!(
                "name = \"backup\"\ncommand = [\"{}\"]\ncategory = \"backup\"\nmax_check_attempts = 1",
                plugin.display()
            ),
        );
        def(&checks, "notes.txt", "kein toml");
        def(&checks, "c.toml.example", "name = \"x\"");
        let l = load_dir(&checks, &trust);
        assert!(l.problems.is_empty(), "{:?}", l.problems);
        let names: Vec<&str> = l.checks.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["backup", "disk"]);
        assert_eq!(l.checks[1].args, ["-w", "20%"]);
        assert_eq!(l.checks[1].interval_secs, 60);
        assert_eq!(l.checks[0].category, Category::Backup);
        assert_eq!(l.checks[0].timeout_secs, 30);
        assert_eq!(l.checks[0].program, std::fs::canonicalize(&plugin).unwrap());
    }

    #[test]
    fn missing_directory_means_no_checks() {
        let (d, trust) = sandbox("missing");
        let l = load_dir(&d.join("nope"), &trust);
        assert!(l.checks.is_empty() && l.problems.is_empty());
    }

    #[test]
    fn untrusted_files_and_plugins_are_never_accepted() {
        let (d, trust) = sandbox("untrusted");
        let plugin = script(&d, "plug", "echo OK");
        let checks = d.join("checks.d");
        std::fs::create_dir(&checks).unwrap();
        std::fs::set_permissions(&checks, std::fs::Permissions::from_mode(0o755)).unwrap();
        let body = |n: &str, p: &str| format!("name = \"{n}\"\ncommand = [\"{p}\"]");
        // Für andere beschreibbare Definition.
        def(&checks, "a.toml", &body("a", &plugin.display().to_string()));
        std::fs::set_permissions(
            checks.join("a.toml"),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        // Symlink auf eine gültige Definition.
        def(&d, "real.toml", &body("b", &plugin.display().to_string()));
        std::os::unix::fs::symlink(d.join("real.toml"), checks.join("b.toml")).unwrap();
        // Relativer Pfad, .., Shell-Zeile als Programm, unbekannter Schlüssel.
        def(&checks, "c.toml", &body("c", "plug"));
        def(
            &checks,
            "d.toml",
            &body("d", &format!("{}/../plug", d.display())),
        );
        def(&checks, "e.toml", &body("e", "/bin/sh -c 'rm -rf /'"));
        def(
            &checks,
            "f.toml",
            &format!("{}\nshell = true", body("f", &plugin.display().to_string())),
        );
        // Plugin für andere beschreibbar.
        let weak = script(&d, "weak", "echo OK");
        std::fs::set_permissions(&weak, std::fs::Permissions::from_mode(0o777)).unwrap();
        def(&checks, "g.toml", &body("g", &weak.display().to_string()));
        // Nicht ausführbar.
        let noexec = d.join("noexec");
        std::fs::write(&noexec, "x").unwrap();
        std::fs::set_permissions(&noexec, std::fs::Permissions::from_mode(0o644)).unwrap();
        def(&checks, "h.toml", &body("h", &noexec.display().to_string()));
        // Ungültiger Name.
        def(
            &checks,
            "i.toml",
            &body("../etc", &plugin.display().to_string()),
        );

        let l = load_dir(&checks, &trust);
        assert!(l.checks.is_empty(), "{:?}", l.checks);
        let invalid: Vec<&str> = l.invalid.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(invalid, ["c", "d", "e", "g", "h"]);
        assert_eq!(l.problems.len(), 4, "{:?}", l.problems);

        // Nur root vertraut: das eigene Plugin gilt nicht.
        def(&checks, "z.toml", &body("z", &plugin.display().to_string()));
        let strict = load_dir(&checks, &Trust::system());
        assert!(strict.checks.is_empty());
    }

    #[test]
    fn writable_checks_directory_is_refused_entirely() {
        let (d, trust) = sandbox("wdir");
        let plugin = script(&d, "plug", "echo OK");
        let checks = d.join("checks.d");
        std::fs::create_dir(&checks).unwrap();
        def(
            &checks,
            "a.toml",
            &format!("name = \"a\"\ncommand = [\"{}\"]", plugin.display()),
        );
        std::fs::set_permissions(&checks, std::fs::Permissions::from_mode(0o777)).unwrap();
        let l = load_dir(&checks, &trust);
        assert!(l.checks.is_empty());
        assert!(l.problems[0].contains("beschreibbar"), "{:?}", l.problems);
    }

    #[test]
    fn bounds_are_enforced() {
        let (d, trust) = sandbox("bounds");
        let plugin = script(&d, "plug", "echo OK");
        let checks = d.join("checks.d");
        std::fs::create_dir(&checks).unwrap();
        std::fs::set_permissions(&checks, std::fs::Permissions::from_mode(0o755)).unwrap();
        let p = plugin.display();
        def(
            &checks,
            "a.toml",
            &format!("name = \"a\"\ncommand = [\"{p}\"]\ninterval_secs = 5"),
        );
        def(
            &checks,
            "b.toml",
            &format!("name = \"b\"\ncommand = [\"{p}\"]\ntimeout_secs = 600"),
        );
        def(&checks, "c.toml", "name = \"c\"\ncommand = []");
        def(
            &checks,
            "d.toml",
            &format!("name = \"d\"\ncommand = [\"{p}\"]\nmax_check_attempts = 0"),
        );
        def(
            &checks,
            "e.toml",
            &format!("name = \"a\"\ncommand = [\"{p}\"]"),
        );
        let l = load_dir(&checks, &trust);
        let invalid: Vec<&str> = l.invalid.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(invalid, ["a", "b", "c", "d"]);
        assert!(l.problems[0].contains("schon vergeben"), "{:?}", l.problems);
    }
}
