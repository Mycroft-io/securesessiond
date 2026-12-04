// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mycroft Technologies Inc.

// token format: <user>.<expiry unix secs>.<nonce>.<sig>
// sig = base64url(hmac-sha256(key, "<user>.<expiry>.<nonce>"))
// the backend mints one per connection attempt and hands it to guacamole as both
// `load-balance-info` (the routing token) and the rdp password.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

// tokens shouldn't live longer than this no matter what the backend says
const MAX_TTL: u64 = 300;

pub struct Claims {
    pub user: String,
    pub expiry: u64,
    pub nonce: String,
}

fn mac(key: &[u8], payload: &str) -> Hmac<Sha256> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("hmac takes any key length");
    m.update(payload.as_bytes());
    m
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

pub fn valid_username(u: &str) -> bool {
    let mut chars = u.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c == '_')
        && u.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

pub fn mint(key: &[u8], user: &str, ttl: u64, nonce: &str) -> String {
    let payload = format!("{user}.{}.{nonce}", now() + ttl);
    let sig = URL_SAFE_NO_PAD.encode(mac(key, &payload).finalize().into_bytes());
    format!("{payload}.{sig}")
}

// a 128-bit key derived from the main key for another service in the server, as hex.
// the backend derives the same value: hex(hmac-sha256(key, label))[..32]
pub fn subkey(key: &[u8], label: &str) -> String {
    mac(key, label).finalize().into_bytes()[..16].iter().map(|b| format!("{b:02x}")).collect()
}

pub fn verify(key: &[u8], token: &str) -> Result<Claims> {
    let Some((payload, sig)) = token.rsplit_once('.') else { bail!("malformed token") };
    let sig = URL_SAFE_NO_PAD.decode(sig)?;
    if mac(key, payload).verify_slice(&sig).is_err() {
        bail!("bad signature");
    }

    let mut parts = payload.split('.');
    let (Some(user), Some(expiry), Some(nonce), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        bail!("malformed token");
    };
    let expiry: u64 = expiry.parse()?;
    let now = now();
    if expiry <= now {
        bail!("token expired");
    }
    if expiry > now + MAX_TTL {
        bail!("token expiry too far in the future");
    }
    if !valid_username(user) || nonce.is_empty() {
        bail!("malformed token");
    }
    Ok(Claims { user: user.to_string(), expiry, nonce: nonce.to_string() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let t = mint(b"secret", "alice", 60, "abc");
        let c = verify(b"secret", &t).unwrap();
        assert_eq!(c.user, "alice");
        assert_eq!(c.nonce, "abc");
    }

    #[test]
    fn subkey_is_truncated_hmac() {
        assert_eq!(subkey(b"secret", "guacamole-json"), "6c43ca0b1edf45fa8559d89f28440521");
        assert_ne!(subkey(b"secret", "guacamole-json"), subkey(b"secret", "other"));
    }

    #[test]
    fn rejects_wrong_key() {
        let t = mint(b"secret", "alice", 60, "abc");
        assert!(verify(b"other", &t).is_err());
    }

    #[test]
    fn rejects_tampered_user() {
        let t = mint(b"secret", "alice", 60, "abc");
        assert!(verify(b"secret", &t.replacen("alice", "bob", 1)).is_err());
    }

    #[test]
    fn rejects_expired_and_long_lived() {
        let t = mint(b"secret", "alice", 0, "abc");
        assert!(verify(b"secret", &t).is_err());
        let t = mint(b"secret", "alice", MAX_TTL + 60, "abc");
        assert!(verify(b"secret", &t).is_err());
    }

    #[test]
    fn usernames() {
        assert!(valid_username("alice"));
        assert!(valid_username("u_3f9a-x"));
        assert!(!valid_username("Alice"));
        assert!(!valid_username("../etc"));
        assert!(!valid_username(""));
        assert!(!valid_username("a.b"));
    }
}
