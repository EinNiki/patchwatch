//! Read-only view of HKEY_LOCAL_MACHINE.

pub trait Registry {
    fn text(&self, key: &str, name: &str) -> Option<String>;
    fn number(&self, key: &str, name: &str) -> Option<u32>;
    fn subkeys(&self, key: &str) -> Vec<String>;
    fn exists(&self, key: &str) -> bool;
}

/// The real registry. `open` asks for read access only.
#[cfg(windows)]
pub struct LocalMachine;

#[cfg(windows)]
impl Registry for LocalMachine {
    fn text(&self, key: &str, name: &str) -> Option<String> {
        let key = windows_registry::LOCAL_MACHINE.open(key).ok()?;
        key.get_string(name).ok()
    }

    fn number(&self, key: &str, name: &str) -> Option<u32> {
        let key = windows_registry::LOCAL_MACHINE.open(key).ok()?;
        key.get_u32(name).ok()
    }

    fn subkeys(&self, key: &str) -> Vec<String> {
        let Ok(key) = windows_registry::LOCAL_MACHINE.open(key) else {
            return Vec::new();
        };
        key.keys().map_or_else(|_| Vec::new(), Iterator::collect)
    }

    fn exists(&self, key: &str) -> bool {
        windows_registry::LOCAL_MACHINE.open(key).is_ok()
    }
}

/// Registry for tests: lines `key|name|value`; a line with only a key creates an empty key.
#[cfg(test)]
pub struct Fake(Vec<(String, String, String)>);

#[cfg(test)]
impl Fake {
    pub fn new(lines: &str) -> Self {
        Self(
            lines
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(|l| {
                    let mut f = l.splitn(3, '|').map(str::to_owned);
                    let mut next = || f.next().unwrap_or_default();
                    (next(), next(), next())
                })
                .collect(),
        )
    }
}

#[cfg(test)]
impl Registry for Fake {
    fn text(&self, key: &str, name: &str) -> Option<String> {
        self.0
            .iter()
            .find(|(k, n, _)| k == key && n == name && !name.is_empty())
            .map(|(_, _, v)| v.clone())
    }

    fn number(&self, key: &str, name: &str) -> Option<u32> {
        self.text(key, name)?.parse().ok()
    }

    fn subkeys(&self, key: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .0
            .iter()
            .filter_map(|(k, _, _)| k.strip_prefix(key)?.strip_prefix('\\'))
            .filter_map(|rest| Some(rest.split('\\').next()?.to_owned()))
            .collect();
        out.dedup();
        out
    }

    fn exists(&self, key: &str) -> bool {
        self.0.iter().any(|(k, _, _)| k == key)
    }
}
