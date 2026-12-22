use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

fn random_b64(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Agent-Token: Präfix erleichtert Secret-Scanning, 256 Bit Zufall.
pub fn new_agent_token() -> String {
    format!("pw_{}", random_b64(32))
}

/// Token eines passiven Checks: darf nur Ergebnisse für genau diesen einen Service melden.
pub fn new_passive_token() -> String {
    format!("pwp_{}", random_b64(32))
}

pub fn new_session_id() -> String {
    random_b64(32)
}

pub fn new_csrf_token() -> String {
    random_b64(24)
}

pub fn sha256(s: &str) -> Vec<u8> {
    Sha256::digest(s.as_bytes()).to_vec()
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Argon2 takes 19 MiB per password on purpose, and the pool for blocking work has up to 512 threads. With this many
/// places, any number of logins at the same time stays below 40 MiB; the others wait their turn.
static ARGON2_PLACES: Semaphore = Semaphore::const_new(2);

async fn with_argon2<T: Send + 'static>(
    work: impl FnOnce(Argon2) -> T + Send + 'static,
) -> anyhow::Result<T> {
    let place = ARGON2_PLACES.acquire().await?;
    let run = tokio::task::spawn_blocking(move || {
        // Belongs to the thread, not to the request: the work goes on when the client hangs up.
        let _place = place;
        work(Argon2::default())
    });
    Ok(run.await?)
}

pub async fn hash_password(pw: &str) -> anyhow::Result<String> {
    let pw = pw.to_owned();
    with_argon2(move |argon2| hash(&argon2, &pw)).await?
}

/// Without a stored hash (unknown account) this takes just as long, so the time does not reveal which accounts exist.
pub async fn verify_password(stored: Option<&str>, pw: &str) -> anyhow::Result<bool> {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let (stored, pw) = (stored.map(str::to_owned), pw.to_owned());
    with_argon2(move |argon2| {
        let known = stored.is_some();
        let stored = stored.unwrap_or_else(|| {
            let dummy = || hash(&argon2, "dummy-password-for-timing").expect("argon2");
            DUMMY.get_or_init(dummy).clone()
        });
        let matches = PasswordHash::new(&stored)
            .is_ok_and(|h| argon2.verify_password(pw.as_bytes(), &h).is_ok());
        known && matches
    })
    .await
}

fn hash(argon2: &Argon2, pw: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    argon2
        .hash_password(pw.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("argon2: {e}"))
}

pub const SESSION_COOKIE: &str = "pw_session";

pub fn session_cookie(value: &str, max_age_secs: i64, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_secs}{secure}")
}

pub fn cookie_value<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header.split(';').find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        (k == name).then_some(v)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_unique_and_prefixed() {
        let (a, b) = (new_agent_token(), new_agent_token());
        assert!(a.starts_with("pw_") && a.len() > 40);
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn password_roundtrip() {
        let h = hash_password("correct horse battery").await.unwrap();
        assert!(h.starts_with("$argon2id$"));
        for (stored, pw, expected) in [
            (Some(h.as_str()), "correct horse battery", true),
            (Some(h.as_str()), "wrong", false),
            (Some("kein-hash"), "x", false),
            // Unknown account, even with the password behind the dummy hash.
            (None, "dummy-password-for-timing", false),
        ] {
            assert_eq!(verify_password(stored, pw).await.unwrap(), expected, "{pw}");
        }
    }

    #[test]
    fn cookie_parsing() {
        assert_eq!(
            cookie_value("a=1; pw_session=xyz; b=2", SESSION_COOKIE),
            Some("xyz")
        );
        assert_eq!(cookie_value("a=1", SESSION_COOKIE), None);
        let c = session_cookie("v", 60, true);
        assert!(c.contains("HttpOnly") && c.contains("SameSite=Strict") && c.contains("Secure"));
        assert!(!session_cookie("v", 60, false).contains("Secure"));
    }

    #[test]
    fn constant_time_compare() {
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "ab"));
    }
}
