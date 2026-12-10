//! One separately admitted, immutable public-key publication for a bounded
//! isolated process. Issuer identity is unchanged even without HTTP fetch.
use crate::{AuthConfig, AuthError};
use jsonwebtoken::jwk::JwkSet;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const MAX_BYTES: usize = 32 * 1024;
const MAX_AGE: Duration = Duration::from_secs(60);

/// Trusted application startup input only. Not deserializable from MCP, flags,
/// configuration, or token headers. An independent custodian must authenticate
/// the issuer, TLS transport, bytes, observation time, and resource binding
/// before constructing it. SHA-256 identifies those bytes, not their authority.
/// This is a bounded initial lease: expiration/retirement never falls back to
/// network or cached old keys. No key publication or agent-grant capability.
pub struct PreheldJwks {
    issuer: String,
    audience: String,
    jwks_url: String,
    scope: String,
    keys: JwkSet,
    until: Instant,
    retired: AtomicBool,
}

impl std::fmt::Debug for PreheldJwks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreheldJwks").finish_non_exhaustive()
    }
}

fn parse_endpoint(raw: &str) -> Option<reqwest::Url> {
    let url = reqwest::Url::parse(raw).ok()?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.as_str() != raw
    {
        return None;
    }
    Some(url)
}

fn unavailable() -> AuthError {
    AuthError::new("Preheld JWKS unavailable.")
        .with_status(503)
        .with_reason("preheld_jwks_unavailable")
}

impl PreheldJwks {
    /// Construct from one independently held publication matching the exact
    /// externally authenticated issuer and already enrolled resource and scope.
    /// No fetch occurs. The caller supplies the original monotonic observation
    /// instant, not a re-timestamped cached/file-read time.
    pub fn from_verified_publication(
        issuer: &str,
        audience: &str,
        jwks_url: &str,
        scope: &str,
        bytes: &[u8],
        expected_sha256: [u8; 32],
        observed_at: Instant,
    ) -> Result<Self, AuthError> {
        let i = parse_endpoint(issuer).ok_or_else(unavailable)?;
        let audience_url = parse_endpoint(audience).ok_or_else(unavailable)?;
        let realm = i.path().rsplit_once("/realms/").map(|(_, realm)| realm);
        let actual_sha: [u8; 32] = Sha256::digest(bytes).into();
        if !realm.is_some_and(|realm| !realm.is_empty() && !realm.contains('/'))
            || audience_url.path() != "/mcp"
            || jwks_url != format!("{issuer}/protocol/openid-connect/certs")
            || scope.is_empty()
            || scope.len() > 64
            || scope.chars().any(char::is_whitespace)
            || bytes.is_empty()
            || bytes.len() > MAX_BYTES
            || actual_sha != expected_sha256
        {
            return Err(unavailable());
        }
        let now = Instant::now();
        let until = observed_at.checked_add(MAX_AGE).ok_or_else(unavailable)?;
        if observed_at > now || until <= now {
            return Err(unavailable());
        }
        let data: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| unavailable())?;
        let list = data
            .get("keys")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(unavailable)?;
        let mut kids = BTreeSet::new();
        if list.is_empty()
            || list.len() > 32
            || !list.iter().all(|key| {
                key.as_object().is_some_and(|map| {
                    map.get("kid")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|kid| !kid.is_empty() && kid.len() <= 128 && kids.insert(kid))
                        && !["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
                            .iter()
                            .any(|p| map.contains_key(*p))
                })
            })
        {
            return Err(unavailable());
        }
        let keys = serde_json::from_slice(bytes).map_err(|_| unavailable())?;
        Ok(Self {
            issuer: issuer.into(),
            audience: audience.into(),
            jwks_url: jwks_url.into(),
            scope: scope.into(),
            keys,
            until,
            retired: AtomicBool::new(false),
        })
    }

    /// Permanently withdraw this instance; no late cached read remains valid.
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }

    pub(crate) fn ensure_current(&self) -> Result<(), AuthError> {
        if self.retired.load(Ordering::Acquire) || Instant::now() >= self.until {
            return Err(unavailable());
        }
        Ok(())
    }

    pub(crate) fn current_keys(&self) -> Result<JwkSet, AuthError> {
        self.ensure_current()?;
        Ok(self.keys.clone())
    }

    pub(crate) fn matches(&self, config: &AuthConfig) -> bool {
        config.issuer.as_deref() == Some(self.issuer.as_str())
            && config.audience.as_deref() == Some(self.audience.as_str())
            && config.jwks_url.as_deref() == Some(self.jwks_url.as_str())
            && config.required_scopes.len() == 1
            && config.required_scopes[0] == self.scope
    }
}
