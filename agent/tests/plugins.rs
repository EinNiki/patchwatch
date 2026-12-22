//! Die mitgelieferten Beispiel-Plugins laufen mit /bin/sh, liefern einen gültigen Exit-Code und Performance-Daten,
//! die der gemeinsame Parser versteht; die Beispiel-Definitionen sind gültiges TOML mit absolutem Plugin-Pfad.
#![cfg(unix)]
use std::process::Command;

fn run(plugin: &str, args: &[&str]) -> (i32, nagios_plugin::Output) {
    let path = format!("{}/dist/plugins/{plugin}", env!("CARGO_MANIFEST_DIR"));
    let out = Command::new("sh")
        .arg(&path)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        nagios_plugin::parse_output(&out.stdout),
    )
}

#[test]
fn load_mem_and_disk_report_state_and_perfdata() {
    for (plugin, args, labels) in [
        ("check_pw_load", vec![], vec!["load1", "load5", "load15"]),
        (
            "check_pw_mem",
            vec![],
            vec!["used", "used_pct", "swap_used"],
        ),
        ("check_pw_disk", vec!["-p", "/"], vec!["/", "/ used"]),
    ] {
        let (code, o) = run(plugin, &args);
        assert!((0..=2).contains(&code), "{plugin}: {code} {}", o.text);
        assert_eq!(o.perf_rejected, 0, "{plugin}: {o:?}");
        let got: Vec<&str> = o.perf.iter().map(|p| p.label.as_str()).collect();
        assert_eq!(got, labels, "{plugin}");
        assert!(o.perf.iter().all(|p| p.value.is_some()), "{plugin}");
    }
    let (_, o) = run("check_pw_mem", &[]);
    assert_eq!(o.perf[0].unit, nagios_plugin::Unit::Bytes);
    assert_eq!(o.perf[1].unit, nagios_plugin::Unit::Percent);
}

#[test]
fn thresholds_and_bad_arguments() {
    // 0 % als kritische Schwelle: jede Belegung ist kritisch.
    let (code, o) = run("check_pw_disk", &["-p", "/", "-w", "0", "-c", "0"]);
    assert_eq!(code, 2, "{}", o.text);
    assert!(o.text.starts_with("DISK CRITICAL"));
    for (plugin, args) in [
        ("check_pw_load", vec!["-w", "x"]),
        ("check_pw_mem", vec!["--foo"]),
        ("check_pw_disk", vec!["-p", "relativ"]),
        ("check_pw_disk", vec!["-p", "/'x"]),
        ("check_pw_file_age", vec!["-f", "relativ"]),
    ] {
        let (code, o) = run(plugin, &args);
        assert_eq!(code, 3, "{plugin} {args:?}: {}", o.text);
        assert!(o.text.starts_with("UNKNOWN"), "{}", o.text);
    }
    let (code, o) = run("check_pw_file_age", &["-f", "/nonexistent/last-success"]);
    assert_eq!(code, 2);
    assert!(o.text.contains("fehlt"));
    let (code, o) = run(
        "check_pw_file_age",
        &["-f", "/", "-w", "1000000", "-c", "2000000"],
    );
    assert_eq!(code, 0, "{}", o.text);
    assert_eq!(o.perf[0].unit, nagios_plugin::Unit::Seconds);
}

#[test]
fn example_definitions_are_valid() {
    let dir = format!("{}/dist/checks.d", env!("CARGO_MANIFEST_DIR"));
    let mut n = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let text = std::fs::read_to_string(&p).unwrap();
        let v: toml::Table = toml::from_str(&text).unwrap();
        let cmd = v["command"].as_array().unwrap();
        assert!(cmd[0].as_str().unwrap().starts_with('/'), "{}", p.display());
        assert!(v["name"].as_str().is_some());
        n += 1;
    }
    assert_eq!(n, 4);
}
