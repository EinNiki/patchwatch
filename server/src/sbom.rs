//! Bounded extraction of inventory fields, not a full SBOM schema validator.
//! Missing identifiers remain visible and never become evidence of safety.
//!
//! The SBOM stays text, only the few fields that are needed are copied out of it: as a tree of values it would take up to
//! 80 times its size.
use crate::json::{fields, AtMost};
use packageurl::PackageUrl;
use serde_json::value::RawValue;

pub const MAX_COMPONENTS: usize = 5000;
pub const MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_DEPTH: usize = 32;
const TOO_MANY: &str = "SBOM enthält mehr als 5000 Komponenten.";
const UNUSABLE: &str = "Ein Textfeld ist leer, zu lang oder enthält Steuerzeichen.";

#[derive(Debug)]
pub struct Component {
    pub reference: String,
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub ecosystem: Option<String>,
    pub location: Option<String>,
}

pub struct Inventory {
    pub format: &'static str,
    pub spec_version: String,
    pub components: Vec<Component>,
}

pub fn text(value: &str, max: usize) -> Result<(), String> {
    if value.trim().is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(UNUSABLE.into());
    }
    Ok(())
}

fn string(v: &RawValue) -> Option<String> {
    serde_json::from_str(v.get()).ok()
}

fn field(v: Option<&RawValue>, key: &str, max: usize) -> Result<Option<String>, String> {
    let Some(v) = v else { return Ok(None) };
    let s = string(v).ok_or_else(|| format!("{key} muss Text sein."))?;
    text(&s, max)?;
    Ok(Some(s))
}

/// The entries of a list. One more than allowed means that there are too many.
fn list<'a>(v: &'a RawValue, key: &str) -> Result<AtMost<&'a RawValue, MAX_COMPONENTS>, String> {
    serde_json::from_str(v.get()).map_err(|_| format!("{key} muss eine Liste sein."))
}

/// Only these registry ecosystems can be queried without distribution context.
pub fn osv_ecosystem(ty: &str) -> Option<&'static str> {
    match ty {
        "npm" => Some("npm"),
        "cargo" => Some("crates.io"),
        "pypi" => Some("PyPI"),
        "maven" => Some("Maven"),
        "golang" => Some("Go"),
        "gem" => Some("RubyGems"),
        "nuget" => Some("NuGet"),
        "composer" => Some("Packagist"),
        _ => None,
    }
}

/// „go1.22.1“ bzw. „v1.2.3“ im Versionsfeld gegenüber „1.22.1“ bzw. „1.2.3“ in der PURL: gleiche Version.
fn same_version_prefixed(field: &str, purl: &str) -> bool {
    ["go", "v"]
        .iter()
        .any(|p| field.strip_prefix(p) == Some(purl))
}

/// Reference, PURL and location have already been checked by `field`.
fn component(
    reference: String,
    name: Option<&RawValue>,
    version: Option<&RawValue>,
    purl: Option<String>,
    location: Option<String>,
) -> Result<Component, String> {
    let name = field(name, "name", 512)?.ok_or("Komponente ohne Namen.")?;
    let mut version = field(version, "version", 256)?;
    let mut ecosystem = None;
    let purl = match purl {
        Some(raw) => {
            let mut p: PackageUrl<'static> =
                raw.parse().map_err(|_| "Ungültige Package URL (PURL).")?;
            // Widersprüchliche Versionen werden abgelehnt (nicht raten). Nur die harmlose Schreibweise mit Präfix gilt als
            // gleich: syft schreibt für die Go-Standardbibliothek „go1.22.1“ ins Versionsfeld, aber „1.22.1“ in die PURL
            // (sonst scheiterten z. B. Grafana-Images mit mehreren Go-Programmen). Dann gilt die PURL-Version.
            if let (Some(a), Some(b)) = (version.as_deref(), p.version()) {
                if a != b {
                    if !same_version_prefixed(a, b) {
                        return Err(format!("Widersprüchliche Versionen bei {name}."));
                    }
                    version = Some(b.to_owned());
                }
            }
            if version.is_none() {
                version = p.version().map(str::to_owned);
            }
            if p.version().is_none() {
                if let Some(ver) = version.as_deref() {
                    p.with_version(ver.to_owned())
                        .map_err(|_| "Ungültige PURL-Version.")?;
                }
            }
            ecosystem = Some(p.ty().to_owned());
            Some(p.to_string())
        }
        None => None,
    };
    Ok(Component {
        reference,
        name,
        version,
        purl,
        ecosystem,
        location,
    })
}

/// Collects the components of a CycloneDX SBOM from all levels.
#[derive(Default)]
struct CycloneDx {
    components: Vec<Component>,
    /// Bytes of all lists read so far. A list is read again with every level it is nested in, so a large one deep down
    /// would cost far more time than its size suggests.
    read: usize,
}

impl CycloneDx {
    fn add_all(&mut self, v: Option<&RawValue>, path: &str, depth: usize) -> Result<(), String> {
        let Some(v) = v else { return Ok(()) };
        self.read += v.get().len();
        if depth > MAX_DEPTH || self.read > 4 * MAX_BODY {
            return Err("SBOM ist zu tief verschachtelt.".into());
        }
        for (i, v) in list(v, "components")?.iter().enumerate() {
            self.add(v, &format!("{path}/{i}"), depth)?;
        }
        Ok(())
    }

    /// A component and everything nested in it. Without a reference of its own its place in the SBOM takes that role.
    fn add(&mut self, v: &RawValue, path: &str, depth: usize) -> Result<(), String> {
        if self.components.len() == MAX_COMPONENTS {
            return Err(TOO_MANY.into());
        }
        let [reference, name, version, purl, evidence, nested] = fields(
            Some(v),
            [
                "bom-ref",
                "name",
                "version",
                "purl",
                "evidence",
                "components",
            ],
        );
        let reference =
            field(reference, "bom-ref", 2048)?.unwrap_or_else(|| format!("patchwatch:{path}"));
        self.components.push(component(
            reference,
            name,
            version,
            field(purl, "purl", 2048)?,
            location(evidence)?,
        )?);
        self.add_all(nested, path, depth + 1)
    }
}

/// Where a component was found first.
fn location(evidence: Option<&RawValue>) -> Result<Option<String>, String> {
    let [occurrences] = fields(evidence, ["occurrences"]);
    let first = occurrences
        .and_then(|v| serde_json::from_str::<AtMost<&RawValue, 0>>(v.get()).ok())
        .and_then(|all| all.first().copied());
    let [location] = fields(first, ["location"]);
    field(location, "location", 2048)
}

fn spdx_package(v: &RawValue) -> Result<Component, String> {
    let [id, name, version, refs] =
        fields(Some(v), ["SPDXID", "name", "versionInfo", "externalRefs"]);
    let reference = field(id, "SPDXID", 2048)?.ok_or("SPDX-Paket ohne SPDXID.")?;
    let refs = refs.map_or_else(|| Ok(AtMost::default()), |v| list(v, "externalRefs"))?;
    if refs.len() > MAX_COMPONENTS {
        return Err("SPDX-Paket mit zu vielen externalRefs.".into());
    }
    let mut purl: Option<String> = None;
    for v in refs.iter() {
        let [kind, locator] = fields(Some(v), ["referenceType", "referenceLocator"]);
        if kind.and_then(string).as_deref() != Some("purl") {
            continue;
        }
        let found = field(locator, "referenceLocator", 2048)?
            .ok_or("PURL-Verweis ohne referenceLocator.")?;
        if purl.as_ref().is_some_and(|p| *p != found) {
            return Err(
                "SPDX-Paket mit mehreren unterschiedlichen PURLs ist nicht eindeutig.".into(),
            );
        }
        purl = Some(found);
    }
    component(reference, name, version, purl, None)
}

fn spdx(packages: Option<&RawValue>) -> Result<Vec<Component>, String> {
    let packages = packages
        .and_then(|v| list(v, "packages").ok())
        .ok_or("SPDX packages fehlt oder ist keine Liste.")?;
    if packages.len() > MAX_COMPONENTS {
        return Err(TOO_MANY.into());
    }
    packages.iter().map(|v| spdx_package(v)).collect()
}

pub fn parse(bom: &RawValue) -> Result<Inventory, String> {
    let [format, spec, metadata, components, spdx_version, packages] = fields(
        Some(bom),
        [
            "bomFormat",
            "specVersion",
            "metadata",
            "components",
            "spdxVersion",
            "packages",
        ],
    );
    let (format, spec_version, mut components) =
        if format.and_then(string).as_deref() == Some("CycloneDX") {
            let spec = field(spec, "specVersion", 16)?.ok_or("CycloneDX specVersion fehlt.")?;
            if !["1.4", "1.5", "1.6", "1.7"].contains(&spec.as_str()) {
                return Err("Unterstützt werden CycloneDX JSON 1.4 bis 1.7.".into());
            }
            let mut found = CycloneDx::default();
            if let [Some(root)] = fields(metadata, ["component"]) {
                found.add(root, "root", 0)?;
            }
            found.add_all(components, "components", 0)?;
            ("CycloneDX", spec, found.components)
        } else if let Some(spec) = spdx_version.and_then(string) {
            if !["SPDX-2.2", "SPDX-2.3"].contains(&spec.as_str()) {
                return Err("Unterstützt werden SPDX JSON 2.2 und 2.3.".into());
            }
            ("SPDX", spec, spdx(packages)?)
        } else {
            return Err("Keine unterstützte CycloneDX- oder SPDX-JSON-Datei.".into());
        };
    components.sort_by(|a, b| a.reference.cmp(&b.reference));
    if components
        .windows(2)
        .any(|c| c[0].reference == c[1].reference)
    {
        return Err("Komponentenreferenzen müssen innerhalb einer SBOM eindeutig sein.".into());
    }
    Ok(Inventory {
        format,
        spec_version,
        components,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::value::to_raw_value;
    use serde_json::{json, Value};

    fn read(bom: Value) -> Result<Inventory, String> {
        parse(&to_raw_value(&bom).unwrap())
    }

    fn cyclonedx(components: Value) -> Result<Vec<Component>, String> {
        read(json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components}))
            .map(|i| i.components)
    }

    fn spdx(packages: Value) -> Result<Vec<Component>, String> {
        read(json!({"spdxVersion": "SPDX-2.3", "packages": packages})).map(|i| i.components)
    }

    fn references(components: &[Component]) -> Vec<&str> {
        components.iter().map(|c| c.reference.as_str()).collect()
    }

    #[test]
    fn purl_version_wins_over_differing_version_field() {
        // syft: Go-Standardbibliothek mit „go“-Präfix im Versionsfeld, ohne in der PURL.
        let c = &cyclonedx(
            json!([{"name": "stdlib", "version": "go1.22.1", "purl": "pkg:golang/stdlib@1.22.1"}]),
        )
        .expect("kein Abbruch")[0];
        assert_eq!(c.version.as_deref(), Some("1.22.1"));
        assert_eq!(c.purl.as_deref(), Some("pkg:golang/stdlib@1.22.1"));
        assert_eq!(c.ecosystem.as_deref(), Some("golang"));
    }

    #[test]
    fn nested_components_and_multiple_versions_survive() {
        let c = cyclonedx(json!([
            {"bom-ref": "app", "name": "app", "components": [
                {"bom-ref": "one", "name": "foo", "version": "1", "purl": "pkg:npm/foo@1"},
                {"bom-ref": "two", "name": "foo", "purl": "pkg:npm/foo@2"}]}]))
        .unwrap();
        assert_eq!(references(&c), ["app", "one", "two"]);
        assert_eq!(c[2].version.as_deref(), Some("2"));
    }

    #[test]
    fn components_without_a_reference_are_named_by_their_place() {
        let bom = json!({"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"name": "app", "components": [{"name": "part"}]}},
            "components": [{"name": "a"}, {"name": "b", "components": [{"name": "c"}, {"name": "d", "bom-ref": "d"}]}]});
        assert_eq!(
            references(&read(bom).unwrap().components),
            [
                "d",
                "patchwatch:components/0",
                "patchwatch:components/1",
                "patchwatch:components/1/0",
                "patchwatch:root",
                "patchwatch:root/0",
            ]
        );
    }

    #[test]
    fn the_first_occurrence_is_the_location() {
        let location = |evidence: Value| {
            cyclonedx(json!([{"name": "a", "evidence": evidence}])).unwrap()[0]
                .location
                .clone()
        };
        let two = json!({"occurrences": [{"location": "/usr/lib/a.jar"}, {"location": "/b"}]});
        assert_eq!(location(two).as_deref(), Some("/usr/lib/a.jar"));
        for none in [
            json!(null),
            json!("x"),
            json!({"occurrences": {}}),
            json!({"occurrences": []}),
            json!({"occurrences": [{}]}),
            json!({"occurrences": [["x"]]}),
        ] {
            assert_eq!(location(none.clone()), None, "{none}");
        }
    }

    /// Tools that write an empty list as `null` mean "none".
    #[test]
    fn null_is_an_empty_list() {
        let bom = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": null}, "components": null});
        assert!(read(bom).unwrap().components.is_empty());
        let c = cyclonedx(json!([{"name": "a", "components": null}])).unwrap();
        assert_eq!(c.len(), 1);
        let c = spdx(json!([{"SPDXID": "a", "name": "a", "externalRefs": null}])).unwrap();
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn spdx_and_missing_identity_are_supported() {
        let purl = json!({"referenceType": "purl", "referenceLocator": "pkg:cargo/serde"});
        let cpe = json!({"referenceType": "cpe23Type", "referenceLocator": 1});
        let c = spdx(json!([
            {"SPDXID": "SPDXRef-B", "name": "serde", "versionInfo": "1.0.0", "externalRefs": [cpe, purl, purl]},
            {"SPDXID": "SPDXRef-A", "name": "private-app"}]))
        .unwrap();
        assert_eq!(references(&c), ["SPDXRef-A", "SPDXRef-B"]);
        assert!(c[0].purl.is_none());
        assert_eq!(c[1].purl.as_deref(), Some("pkg:cargo/serde@1.0.0"));
        assert_eq!(c[1].version.as_deref(), Some("1.0.0"));
    }

    #[test]
    fn unusable_components_are_rejected() {
        let long = "x".repeat(513);
        for (component, why) in [
            (json!({}), "Komponente ohne Namen."),
            (json!("x"), "Komponente ohne Namen."),
            (json!(["x", "y", "z"]), "Komponente ohne Namen."),
            (json!({"name": 1}), "name muss Text sein."),
            (json!({"name": long}), UNUSABLE),
            (json!({"name": "x\u{0000}"}), UNUSABLE),
            (json!({"name": "x", "version": " "}), UNUSABLE),
            (
                json!({"name": "x", "bom-ref": []}),
                "bom-ref muss Text sein.",
            ),
            (json!({"name": "x", "purl": {}}), "purl muss Text sein."),
            (
                json!({"name": "x", "purl": "https://example.org"}),
                "Ungültige Package URL (PURL).",
            ),
            (
                json!({"name": "x", "version": "1", "purl": "pkg:npm/x@2"}),
                "Widersprüchliche Versionen bei x.",
            ),
            (
                json!({"name": "x", "evidence": {"occurrences": [{"location": 1}]}}),
                "location muss Text sein.",
            ),
            (
                json!({"name": "x", "components": {}}),
                "components muss eine Liste sein.",
            ),
        ] {
            let text = component.to_string();
            assert_eq!(cyclonedx(json!([component])).unwrap_err(), why, "{text}");
        }
        let same = json!([{"name": "a", "bom-ref": "same"}, {"name": "b", "bom-ref": "same"}]);
        assert_eq!(
            cyclonedx(same).unwrap_err(),
            "Komponentenreferenzen müssen innerhalb einer SBOM eindeutig sein."
        );
    }

    #[test]
    fn unusable_spdx_packages_are_rejected() {
        let purl = |p: &str| json!({"referenceType": "purl", "referenceLocator": p});
        for (package, why) in [
            (json!({"name": "x"}), "SPDX-Paket ohne SPDXID."),
            (json!({"SPDXID": "a"}), "Komponente ohne Namen."),
            (
                json!({"SPDXID": "a", "name": "x", "versionInfo": 1}),
                "version muss Text sein.",
            ),
            (
                json!({"SPDXID": "a", "name": "x", "externalRefs": "x"}),
                "externalRefs muss eine Liste sein.",
            ),
            (
                json!({"SPDXID": "a", "name": "x", "externalRefs": [{"referenceType": "purl"}]}),
                "PURL-Verweis ohne referenceLocator.",
            ),
            (
                json!({"SPDXID": "a", "name": "x", "externalRefs": [purl("pkg:npm/a@1"), purl("pkg:npm/a@2")]}),
                "SPDX-Paket mit mehreren unterschiedlichen PURLs ist nicht eindeutig.",
            ),
        ] {
            let text = package.to_string();
            assert_eq!(spdx(json!([package])).unwrap_err(), why, "{text}");
        }
        for packages in [json!(null), json!({})] {
            assert_eq!(
                spdx(packages).unwrap_err(),
                "SPDX packages fehlt oder ist keine Liste."
            );
        }
    }

    #[test]
    fn other_documents_are_rejected() {
        let unknown = "Keine unterstützte CycloneDX- oder SPDX-JSON-Datei.";
        for (bom, why) in [
            (json!({}), unknown),
            (json!(null), unknown),
            (json!(["CycloneDX", "1.6"]), unknown),
            (json!({"bomFormat": 1}), unknown),
            (
                json!({"bomFormat": "CycloneDX"}),
                "CycloneDX specVersion fehlt.",
            ),
            (
                json!({"bomFormat": "CycloneDX", "specVersion": "1.3"}),
                "Unterstützt werden CycloneDX JSON 1.4 bis 1.7.",
            ),
            (
                json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": {}}),
                "components muss eine Liste sein.",
            ),
            (
                json!({"spdxVersion": "SPDX-3.0"}),
                "Unterstützt werden SPDX JSON 2.2 und 2.3.",
            ),
        ] {
            let text = bom.to_string();
            assert_eq!(read(bom).err().as_deref(), Some(why), "{text}");
        }
    }

    #[test]
    fn the_number_of_components_is_limited() {
        let many = |n: usize| {
            (0..n)
                .map(|i| json!({"name": "x", "bom-ref": i.to_string()}))
                .collect::<Value>()
        };
        assert_eq!(cyclonedx(many(5000)).unwrap().len(), 5000);
        let inside = json!([{"name": "a", "components": many(2500)}, {"name": "b", "components": many(2500)}]);
        let packages = (0..5001)
            .map(|i| json!({"name": "x", "SPDXID": i.to_string()}))
            .collect::<Value>();
        for result in [cyclonedx(many(5001)), cyclonedx(inside), spdx(packages)] {
            assert_eq!(
                result.unwrap_err(),
                "SBOM enthält mehr als 5000 Komponenten."
            );
        }
    }

    #[test]
    fn the_number_of_references_of_a_package_is_limited() {
        let with = |n: usize| {
            let cpe = json!({"referenceType": "cpe23Type", "referenceLocator": "x"});
            spdx(json!([{"SPDXID": "a", "name": "a", "externalRefs": vec![cpe; n]}]))
        };
        assert_eq!(with(5000).unwrap().len(), 1);
        assert_eq!(
            with(5001).unwrap_err(),
            "SPDX-Paket mit zu vielen externalRefs."
        );
    }

    /// Every level is read again with everything in it, so it is the depth of the text that costs time.
    #[test]
    fn the_depth_is_limited() {
        let nested = |depth: usize, inner: Value| {
            (0..depth).fold(inner, |c, _| json!({"name": "x", "components": [c]}))
        };
        let small = json!({"name": "x"});
        assert_eq!(
            cyclonedx(json!([nested(32, small.clone())])).unwrap().len(),
            33
        );
        let large = json!({"name": "x", "description": "x".repeat(4 * 1024 * 1024)});
        assert_eq!(
            cyclonedx(json!([nested(3, large.clone())])).unwrap().len(),
            4
        );
        for deep in [nested(33, small), nested(20, large)] {
            assert_eq!(
                cyclonedx(json!([deep])).unwrap_err(),
                "SBOM ist zu tief verschachtelt."
            );
        }
    }
}
