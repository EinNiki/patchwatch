//! Software findings describe installed packages, not the code running in a process.
//! No matching advisory is not evidence that a component is safe.
use crate::cve::eval::CveStatus;
use crate::cve::SourceStatus;
use debversion::Version;

/// Verdict for the installed version of a source package, given what a source says about it.
pub fn evaluate(
    installed: Option<&str>,
    status: SourceStatus,
    fix: Option<&str>,
) -> (CveStatus, String) {
    let version = |v: Option<&str>| v.and_then(|v| v.parse::<Version>().ok());
    match status {
        SourceStatus::NotAffected => (CveStatus::NotAffected, "Laut Quelle nicht betroffen.".into()),
        SourceStatus::Vulnerable => (CveStatus::Vulnerable, "Laut Quelle betroffen; kein Fix veröffentlicht.".into()),
        SourceStatus::FixPending => (CveStatus::Vulnerable, "Betroffen; der angekündigte Fix ist noch nicht veröffentlicht.".into()),
        SourceStatus::Unknown => (CveStatus::Unknown, "Die Quelle hat das Paket noch nicht abschließend bewertet.".into()),
        SourceStatus::Fixed => match (version(installed), version(fix)) {
            (Some(installed), Some(fix)) if installed >= fix => (CveStatus::Fixed,
                format!("Fix ab {fix}; Quellpaketversion {installed} ist installiert. Laufende Prozesse wurden nicht geprüft.")),
            (Some(installed), Some(fix)) => (CveStatus::Vulnerable,
                format!("Fix ab {fix}; installierte Quellpaketversion {installed} ist älter.")),
            _ => (CveStatus::Unknown, "Quellpaketversion oder Fix-Version fehlt oder ist ungültig.".into()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(installed: Option<&str>, status: SourceStatus, fix: Option<&str>) -> CveStatus {
        evaluate(installed, status, fix).0
    }

    #[test]
    fn respects_distribution_backports_and_epochs() {
        for (installed, expected) in [
            ("1:1.24.0-2+deb13u1", CveStatus::Vulnerable),
            ("1:1.24.0-2+deb13u2", CveStatus::Fixed),
            ("1.99.0-1", CveStatus::Vulnerable),
        ] {
            let fix = Some("1:1.24.0-2+deb13u2");
            assert_eq!(
                status(Some(installed), SourceStatus::Fixed, fix),
                expected,
                "{installed}"
            );
        }
    }

    #[test]
    fn missing_versions_never_prove_a_fix() {
        assert_eq!(
            status(None, SourceStatus::Fixed, Some("2")),
            CveStatus::Unknown
        );
        assert_eq!(
            status(Some("2"), SourceStatus::Fixed, None),
            CveStatus::Unknown
        );
        assert_eq!(
            status(Some("999"), SourceStatus::FixPending, Some("2")),
            CveStatus::Vulnerable
        );
    }
}
