//! `userPassword` hashing and verification.
//!
//! New passwords are stored as `{ARGON2}` (argon2id, PHC string — the same
//! form OpenLDAP's argon2 module uses). Salted SHA variants are verified so
//! existing directories can be imported; cleartext is never stored or
//! accepted.

use argon2::Argon2;
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::sync::OnceLock;

fn split_scheme(stored: &[u8]) -> Option<(String, &str)> {
    let s = std::str::from_utf8(stored).ok()?;
    let rest = s.strip_prefix('{')?;
    let end = rest.find('}')?;
    Some((rest[..end].to_ascii_uppercase(), &rest[end + 1..]))
}

/// True if `value` already carries a hash scheme this server can verify.
pub fn is_hashed(value: &[u8]) -> bool {
    matches!(
        split_scheme(value),
        Some((s, _)) if matches!(s.as_str(), "ARGON2" | "ARGON2ID" | "SSHA" | "SSHA256" | "SSHA512")
    )
}

pub fn hash(password: &[u8]) -> Result<Vec<u8>, String> {
    let salt = SaltString::generate(&mut OsRng);
    let phc = Argon2::default()
        .hash_password(password, &salt)
        .map_err(|e| e.to_string())?;
    Ok(format!("{{ARGON2}}{phc}").into_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn salted<D: Digest>(encoded: &str, password: &[u8]) -> bool {
    let Ok(raw) = STANDARD.decode(encoded.trim()) else {
        return false;
    };
    let n = <D as Digest>::output_size();
    if raw.len() < n {
        return false;
    }
    let (digest, salt) = raw.split_at(n);
    let mut h = D::new();
    h.update(password);
    h.update(salt);
    constant_time_eq(&h.finalize(), digest)
}

pub fn verify(stored: &[u8], password: &[u8]) -> bool {
    let Some((scheme, rest)) = split_scheme(stored) else {
        return false;
    };
    match scheme.as_str() {
        "ARGON2" | "ARGON2ID" => PasswordHash::new(rest)
            .map(|h| Argon2::default().verify_password(password, &h).is_ok())
            .unwrap_or(false),
        "SSHA" => salted::<Sha1>(rest, password),
        "SSHA256" => salted::<Sha256>(rest, password),
        "SSHA512" => salted::<Sha512>(rest, password),
        _ => false,
    }
}

/// Spends the time a real verification would, so a bind against a missing
/// entry is not distinguishable by timing from one with a wrong password.
pub fn verify_dummy(password: &[u8]) {
    static DUMMY: OnceLock<Vec<u8>> = OnceLock::new();
    let stored = DUMMY.get_or_init(|| hash(b"dummy").unwrap_or_default());
    let _ = verify(stored, password);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_round_trip() {
        let h = hash(b"correct horse").unwrap();
        assert!(h.starts_with(b"{ARGON2}$argon2id$"));
        assert!(is_hashed(&h));
        assert!(verify(&h, b"correct horse"));
        assert!(!verify(&h, b"wrong"));
    }

    #[test]
    fn verifies_ssha_and_rejects_cleartext() {
        // slappasswd -s secret -h {SSHA} equivalent: SHA1("secret" + "salt")
        let mut h = Sha1::new();
        h.update(b"secret");
        h.update(b"salt");
        let mut raw = h.finalize().to_vec();
        raw.extend_from_slice(b"salt");
        let stored = format!("{{SSHA}}{}", STANDARD.encode(raw));
        assert!(verify(stored.as_bytes(), b"secret"));
        assert!(!verify(stored.as_bytes(), b"Secret"));
        assert!(!verify(b"secret", b"secret"));
        assert!(!is_hashed(b"secret"));
        assert!(!is_hashed(b"{CLEARTEXT}secret"));
    }
}
