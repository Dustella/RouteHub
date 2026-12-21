use std::sync::Arc;

use anyhow::ensure;
use argon2::password_hash::{PasswordHashString, PasswordVerifier};
use argon2::{Argon2, Params};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tokio::sync::Semaphore;

// Argon2 verification consumes tens of MiB per call. Share the bound across all policies and reloads.
static VERIFY_SLOTS: Semaphore = Semaphore::const_new(2);

#[derive(Clone)]
pub(crate) enum Auth {
    Basic(Arc<Basic>),
    Token(Arc<str>),
}

pub(crate) struct Basic {
    pub challenge: HeaderValue,
    username: String,
    hash: PasswordHashString,
}

impl Auth {
    pub fn token(value: String) -> anyhow::Result<Self> {
        ensure!(!value.is_empty(), "token must not be empty");
        Ok(Self::Token(value.into()))
    }

    pub fn basic(realm: &str, username: String, hash: &str) -> anyhow::Result<Self> {
        ensure!(
            !username.is_empty() && !username.contains(':') && !username.contains(char::is_control),
            "invalid Basic username"
        );
        ensure!(!realm.is_empty() && !realm.contains(char::is_control), "invalid Basic realm");
        let realm = realm.replace('\\', "\\\\").replace('"', "\\\"");
        let challenge = HeaderValue::try_from(format!("Basic realm=\"{realm}\", charset=\"UTF-8\""))?;
        let hash = PasswordHashString::new(hash).map_err(|_| anyhow::anyhow!("invalid password_hash"))?;
        let parsed = hash.password_hash();
        ensure!(
            parsed.algorithm.as_str() == "argon2id"
                && parsed.version == Some(19)
                && parsed.salt.is_some()
                && parsed.hash.is_some()
                && Params::try_from(&parsed).is_ok(),
            "password_hash must be an Argon2id v19 PHC string"
        );
        Ok(Self::Basic(Arc::new(Basic { challenge, username, hash })))
    }
}

impl Basic {
    pub async fn accepts(self: &Arc<Self>, headers: &HeaderMap) -> Result<bool, StatusCode> {
        let Some((scheme, value)) =
            headers.get(AUTHORIZATION).and_then(|h| h.to_str().ok()).and_then(|s| s.split_once(' '))
        else {
            return Ok(false);
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            return Ok(false);
        }
        let Ok(decoded) = STANDARD.decode(value.trim_start()) else {
            return Ok(false);
        };
        let Some(colon) = decoded.iter().position(|&b| b == b':') else {
            return Ok(false);
        };
        let permit = VERIFY_SLOTS.try_acquire().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let policy = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let valid = Argon2::default().verify_password(&decoded[colon + 1..], &policy.hash.password_hash()).is_ok();
            valid && &decoded[..colon] == policy.username.as_bytes()
        })
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    }
}
