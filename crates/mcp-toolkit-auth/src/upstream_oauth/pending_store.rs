//! # Hosted upstream OAuth transactions
//!
//! Bounded, process-local custody for prepared PKCE authorizations. The store
//! keeps initiating identity and provider-route binding alongside each single-use
//! authorization. It does not authenticate requests, issue MCP access tokens,
//! or provide a distributed credential store.

use std::collections::{hash_map::Entry as MapEntry, HashMap};
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http::{header::COOKIE, HeaderMap, HeaderValue};

use super::{oauth_callback_correlation_key, PendingOAuthAuthorization, SecretString};

const MAX_SCOPE_BYTES: usize = 4096;
const MAX_STATE_BYTES: usize = 4096;
const MAX_COOKIE_HEADER_BYTES: usize = 16_384;
const BROWSER_COOKIE_PREFIX: &str = "__Host-mcp-oauth-";

/// Exact, application-owned identity and configured provider-flow namespace.
///
/// # Security
/// Construct from verified initiating identity and trusted deployment
/// configuration, never model arguments or unverified callback parameters.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingOAuthScope {
    principal: String,
    flow: String,
}

impl PendingOAuthScope {
    /// Construct an exact scope without normalizing identity-bearing strings.
    ///
    /// # Errors
    /// Rejects blank, excessive, or control-containing components.
    /// # Security
    /// Representation validation is not identity verification.
    pub fn new(
        principal: impl Into<String>,
        flow: impl Into<String>,
    ) -> Result<Self, PendingOAuthStoreError> {
        let scope = Self {
            principal: principal.into(),
            flow: flow.into(),
        };
        if !valid_component(&scope.principal) || !valid_component(&scope.flow) {
            return Err(PendingOAuthStoreError::InvalidScope);
        }
        Ok(scope)
    }

    /// Borrow the trusted initiating principal for credential custody.
    /// # Security
    /// Do not expose this identity to a callback client or log it.
    pub fn principal(&self) -> &str {
        &self.principal
    }

    /// Borrow the configured flow identifier.
    pub fn flow(&self) -> &str {
        &self.flow
    }
}

impl fmt::Debug for PendingOAuthScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingOAuthScope(<redacted>)")
    }
}

fn valid_component(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_SCOPE_BYTES
        && !value.chars().any(char::is_control)
}

/// Operator-selected, fixed transaction-store limits.
#[derive(Clone, Copy, Debug)]
pub struct PendingOAuthLimits {
    pub max_pending: usize,
    pub max_pending_per_principal: usize,
    pub max_lifetime: Duration,
    pub max_authorization_url_bytes: usize,
}

/// Caller-safe error categories; no callback state, URL, principal or token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PendingOAuthStoreError {
    #[error("invalid pending OAuth store limits")]
    InvalidConfiguration,
    #[error("invalid pending OAuth scope")]
    InvalidScope,
    #[error("authorization is invalid or no longer available")]
    InvalidTransaction,
    #[error("authorization URL exceeds the configured size limit")]
    AuthorizationTooLarge,
    #[error("pending OAuth transaction capacity reached")]
    CapacityReached,
    #[error("pending OAuth transaction correlation collision")]
    Collision,
    #[error("pending OAuth store unavailable")]
    Unavailable,
}

/// One claimed transaction and its original initiating identity.
///
/// # Security
/// Only trusted callback handlers should receive this value. Persist exchanged
/// credentials under its original scope, not the callback's cookies, query
/// parameters or a model-supplied identity.
pub struct BoundPendingOAuthAuthorization {
    scope: PendingOAuthScope,
    authorization: PendingOAuthAuthorization,
    browser_digest: Option<String>,
}

impl BoundPendingOAuthAuthorization {
    /// Consume the claimed transaction and recover its exact original scope.
    pub fn into_parts(self) -> (PendingOAuthScope, PendingOAuthAuthorization) {
        (self.scope, self.authorization)
    }
}

impl fmt::Debug for BoundPendingOAuthAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BoundPendingOAuthAuthorization(<redacted>)")
    }
}

struct Entry {
    bound: BoundPendingOAuthAuthorization,
    expires_at: Instant,
}

impl Entry {
    fn live_at(&self, now: Instant) -> bool {
        now < self.expires_at && !self.bound.authorization.is_expired()
    }
}

/// Store prepared provider authorizations for one service instance.
///
/// # Security
/// The store never authenticates an initiating caller. Bind insertions to
/// verified identity, and derive callback flow and URI from trusted route
/// configuration. Callback state is secret; do not log it. A callback must
/// exchange the claimed transaction only once, store tokens for the bound
/// scope, and return a generic result page. Restart invalidates all entries.
/// A multi-instance deployment requires sticky routing or a separate secure
/// distributed transaction protocol.
///
/// ```no_run
/// use std::time::Duration;
/// use mcp_toolkit_auth::upstream_oauth::{
///     prepare_authorization, OAuthAuthorizationOptions, OAuthClientConfig,
///     pending_store::{PendingOAuthLimits, PendingOAuthScope, PendingOAuthStore},
/// };
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let store = PendingOAuthStore::new(PendingOAuthLimits {
///     max_pending: 64,
///     max_pending_per_principal: 2,
///     max_lifetime: Duration::from_secs(300),
///     max_authorization_url_bytes: 16_384,
/// })?;
/// let client = OAuthClientConfig::new("client", None,
///     "https://provider.example/authorize", "https://provider.example/token")?;
/// let prepared = prepare_authorization(client, vec!["resource.read".into()],
///     OAuthAuthorizationOptions::new("https://mcp.example/oauth/callback"))?;
/// // In production these values are derived from verified identity and configuration.
/// let scope = PendingOAuthScope::new("verified-issuer/subject", "provider-flow")?;
/// let browser_url = store.insert(scope, prepared)?;
/// // Deliver browser_url.expose_secret() only to the intended user.
/// # let _ = browser_url;
/// # Ok(())
/// # }
/// ```
pub struct PendingOAuthStore {
    limits: PendingOAuthLimits,
    entries: Mutex<HashMap<String, Entry>>,
}

impl PendingOAuthStore {
    /// Create a store with positive, finite transaction limits.
    ///
    /// # Errors
    /// Rejects zero limits, per-principal capacity above global capacity, and
    /// a lifetime not representable by the monotonic clock.
    pub fn new(limits: PendingOAuthLimits) -> Result<Self, PendingOAuthStoreError> {
        if limits.max_pending == 0
            || limits.max_pending_per_principal == 0
            || limits.max_pending_per_principal > limits.max_pending
            || limits.max_authorization_url_bytes == 0
            || limits.max_lifetime.is_zero()
            || Instant::now().checked_add(limits.max_lifetime).is_none()
        {
            return Err(PendingOAuthStoreError::InvalidConfiguration);
        }
        Ok(Self {
            limits,
            entries: Mutex::new(HashMap::new()),
        })
    }

    /// Register a prepared authorization and return its secret browser URL.
    ///
    /// # Errors
    /// Rejects expired transactions, excess URL size, collisions, exhausted
    /// capacity, and unavailable state. Live transactions are never evicted.
    /// # Security
    /// The supplied scope must come from verified initiating identity.
    /// Return the URL only to that caller; never log it.
    pub fn insert(
        &self,
        scope: PendingOAuthScope,
        authorization: PendingOAuthAuthorization,
    ) -> Result<SecretString, PendingOAuthStoreError> {
        self.insert_at(scope, authorization, Instant::now(), None)
    }

    /// Prepare a single-use transaction bound to a separately delivered browser secret.
    /// Returns the provider URL and the browser secret, respectively.
    /// # Errors
    /// Rejects expired transactions, exhausted capacity, or unavailable state.
    /// # Security
    /// Deliver the second value only in a Secure, HttpOnly, SameSite=Lax
    /// browser cookie. Never include it in the provider URL, callback query,
    /// logs or model output. Use a distinct cookie per transaction, clear it
    /// on callback, and set its lifetime no longer than the store lifetime.
    /// Only consume_browser_callback can claim a browser-bound transaction.
    pub fn insert_browser_bound(
        &self,
        scope: PendingOAuthScope,
        authorization: PendingOAuthAuthorization,
    ) -> Result<(SecretString, SecretString), PendingOAuthStoreError> {
        let browser = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
        let url = self.insert_at(
            scope,
            authorization,
            Instant::now(),
            Some(oauth_callback_correlation_key(&browser)),
        )?;
        Ok((url, SecretString::new(browser)))
    }

    /// Register a browser-bound authorization and return its provider URL and
    /// sensitive Set-Cookie header value.
    /// # Errors
    /// Rejects non-HTTPS callbacks, lifetimes below one second, and store errors.
    /// # Security
    /// Append the header only to the initiating HTTPS response, on the same
    /// origin as the configured callback. The transaction-specific __Host-
    /// cookie is host-only, Secure, HttpOnly, SameSite=Lax and has a bounded
    /// Max-Age. Server-side expiry remains authoritative. Do not expose either return value to logs or tools.
    pub fn insert_browser_cookie(
        &self,
        scope: PendingOAuthScope,
        authorization: PendingOAuthAuthorization,
    ) -> Result<(SecretString, HeaderValue), PendingOAuthStoreError> {
        let redirect = reqwest::Url::parse(authorization.redirect_uri())
            .map_err(|_| PendingOAuthStoreError::InvalidConfiguration)?;
        if redirect.scheme() != "https" {
            return Err(PendingOAuthStoreError::InvalidConfiguration);
        }
        let name = format!("{BROWSER_COOKIE_PREFIX}{}", authorization.correlation_key());
        let max_age = authorization
            .expires_at
            .saturating_duration_since(Instant::now())
            .min(self.limits.max_lifetime)
            .as_secs();
        if max_age == 0 {
            return Err(PendingOAuthStoreError::InvalidTransaction);
        }
        let (url, browser) = self.insert_browser_bound(scope, authorization)?;
        let cookie = browser_cookie_header(&name, browser.expose_secret(), max_age)?;
        Ok((url, cookie))
    }

    /// Claim a browser-bound callback from its exact transaction cookie and
    /// return the claimed authorization and a sensitive clearing Set-Cookie.
    /// # Errors
    /// Rejects missing, malformed, oversized or duplicate transaction cookies,
    /// wrong routes, invalid state and replay. Failed admission does not
    /// consume a valid transaction.
    /// # Security
    /// Supply the actual HTTP request headers and trusted configured route.
    /// Append the clearing header to the same HTTPS origin's response even if
    /// subsequent provider exchange or consent verification fails. Never accept
    /// a substitute browser secret from the query or body. This is admission,
    /// not provider identity or consent verification.
    pub fn consume_browser_cookie(
        &self,
        state: &str,
        headers: &HeaderMap,
        expected_flow: &str,
        expected_redirect_uri: &str,
    ) -> Result<(BoundPendingOAuthAuthorization, HeaderValue), PendingOAuthStoreError> {
        if state.is_empty() || state.len() > MAX_STATE_BYTES || state.chars().any(char::is_control)
        {
            return Err(PendingOAuthStoreError::InvalidTransaction);
        }
        let redirect = reqwest::Url::parse(expected_redirect_uri)
            .map_err(|_| PendingOAuthStoreError::InvalidTransaction)?;
        if redirect.scheme() != "https" {
            return Err(PendingOAuthStoreError::InvalidTransaction);
        }
        let name = format!(
            "{BROWSER_COOKIE_PREFIX}{}",
            oauth_callback_correlation_key(state)
        );
        let browser = extract_browser_cookie(headers, &name)?;
        let clear = browser_cookie_header(&name, "", 0)?;
        let bound =
            self.consume_browser_callback(state, browser, expected_flow, expected_redirect_uri)?;
        Ok((bound, clear))
    }

    fn insert_at(
        &self,
        scope: PendingOAuthScope,
        mut authorization: PendingOAuthAuthorization,
        now: Instant,
        browser_digest: Option<String>,
    ) -> Result<SecretString, PendingOAuthStoreError> {
        let deadline = now
            .checked_add(self.limits.max_lifetime)
            .ok_or(PendingOAuthStoreError::InvalidConfiguration)?;
        let expires_at = deadline.min(authorization.expires_at);
        if expires_at <= now || authorization.is_expired() {
            return Err(PendingOAuthStoreError::InvalidTransaction);
        }
        if authorization.authorization_url().len() > self.limits.max_authorization_url_bytes {
            return Err(PendingOAuthStoreError::AuthorizationTooLarge);
        }
        let correlation = authorization.correlation_key();
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| PendingOAuthStoreError::Unavailable)?;
        let now = now.max(Instant::now());
        if expires_at <= now {
            return Err(PendingOAuthStoreError::InvalidTransaction);
        }
        entries.retain(|_, entry| entry.live_at(now));
        let at_capacity = entries.len() >= self.limits.max_pending
            || entries
                .values()
                .filter(|entry| entry.bound.scope.principal == scope.principal)
                .count()
                >= self.limits.max_pending_per_principal;
        match entries.entry(correlation) {
            MapEntry::Occupied(_) => Err(PendingOAuthStoreError::Collision),
            MapEntry::Vacant(_) if at_capacity => Err(PendingOAuthStoreError::CapacityReached),
            MapEntry::Vacant(vacant) => {
                // Keep the store's deadline authoritative even after claiming.
                authorization.expires_at = expires_at;
                let url = SecretString::new(authorization.authorization_url());
                vacant.insert(Entry {
                    bound: BoundPendingOAuthAuthorization {
                        scope,
                        authorization,
                        browser_digest,
                    },
                    expires_at,
                });
                Ok(url)
            }
        }
    }

    /// Atomically consume a transaction for a browser callback.
    ///
    /// # Errors
    /// Unknown, expired, malformed and wrong-route states produce the same
    /// invalid-transaction result. A wrong-route request does not consume a
    /// valid transaction. A poisoned store returns unavailable.
    /// # Security
    /// Derive expected flow and redirect URI from the actual server route's
    /// trusted configuration, never the callback body. The original scope
    /// remains attached to the transaction; it is not inferred from the
    /// callback. Do not return credentials from a browser callback.
    pub fn consume_callback(
        &self,
        state: &str,
        expected_flow: &str,
        expected_redirect_uri: &str,
    ) -> Result<BoundPendingOAuthAuthorization, PendingOAuthStoreError> {
        self.consume_at(state, Instant::now(), |bound| {
            bound.browser_digest.is_none()
                && bound.scope.flow == expected_flow
                && bound.authorization.redirect_uri() == expected_redirect_uri
        })
    }

    /// Atomically consume a transaction for an already-authenticated caller.
    ///
    /// # Errors
    /// Unknown, expired and wrong-scope states are indistinguishable.
    /// # Security
    /// Derive expected scope and redirect URI from verified request context
    /// and trusted configuration; never from a tool argument. The caller
    /// must still pass the original callback state to authorization finish.
    pub fn consume_for_scope(
        &self,
        state: &str,
        expected_scope: &PendingOAuthScope,
        expected_redirect_uri: &str,
    ) -> Result<BoundPendingOAuthAuthorization, PendingOAuthStoreError> {
        self.consume_at(state, Instant::now(), |bound| {
            bound.browser_digest.is_none()
                && &bound.scope == expected_scope
                && bound.authorization.redirect_uri() == expected_redirect_uri
        })
    }

    /// Atomically claim a provider transaction only from its initiating browser.
    /// # Errors
    /// Missing, incorrect or replayed state or browser secrets, expired entries,
    /// and wrong routes are indistinguishable; mismatches do not consume state.
    /// # Security
    /// Read the browser secret from the exact transaction's secure cookie,
    /// never from callback query parameters. Reject duplicate cookies before
    /// invoking this method. The caller must still verify upstream identity,
    /// actual consent, and the provider callback with the returned authorization.
    pub fn consume_browser_callback(
        &self,
        state: &str,
        browser_secret: &str,
        expected_flow: &str,
        expected_redirect_uri: &str,
    ) -> Result<BoundPendingOAuthAuthorization, PendingOAuthStoreError> {
        if browser_secret.len() != 43
            || !URL_SAFE_NO_PAD
                .decode(browser_secret)
                .is_ok_and(|bytes| bytes.len() == 32)
        {
            return Err(PendingOAuthStoreError::InvalidTransaction);
        }
        let browser_digest = oauth_callback_correlation_key(browser_secret);
        self.consume_at(state, Instant::now(), |bound| {
            bound.browser_digest.as_deref() == Some(browser_digest.as_str())
                && bound.scope.flow == expected_flow
                && bound.authorization.redirect_uri() == expected_redirect_uri
        })
    }

    fn consume_at(
        &self,
        state: &str,
        now: Instant,
        matches: impl FnOnce(&BoundPendingOAuthAuthorization) -> bool,
    ) -> Result<BoundPendingOAuthAuthorization, PendingOAuthStoreError> {
        if state.is_empty() || state.len() > MAX_STATE_BYTES || state.chars().any(char::is_control)
        {
            return Err(PendingOAuthStoreError::InvalidTransaction);
        }
        let correlation = oauth_callback_correlation_key(state);
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| PendingOAuthStoreError::Unavailable)?;
        let now = now.max(Instant::now());
        entries.retain(|_, entry| entry.live_at(now));
        if let MapEntry::Occupied(occupied) = entries.entry(correlation) {
            if matches(&occupied.get().bound) {
                return Ok(occupied.remove().bound);
            }
        }
        Err(PendingOAuthStoreError::InvalidTransaction)
    }

    /// Remove pending transactions for one exact verified scope.
    ///
    /// # Errors
    /// Returns unavailable if the store lock is poisoned.
    /// # Security
    /// Derive the scope from verified state. This cancels only pending local
    /// transactions; it does not revoke already-exchanged upstream credentials.
    pub fn cancel_scope(&self, scope: &PendingOAuthScope) -> Result<usize, PendingOAuthStoreError> {
        let now = Instant::now();
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| PendingOAuthStoreError::Unavailable)?;
        let now = now.max(Instant::now());
        let mut cancelled = 0;
        entries.retain(|_, entry| {
            let live = entry.live_at(now);
            if live && &entry.bound.scope == scope {
                cancelled += 1;
                false
            } else {
                live
            }
        });
        Ok(cancelled)
    }

    /// Remove expired transactions and reclaim their capacity.
    ///
    /// # Errors
    /// Returns unavailable if the store lock is poisoned.
    pub fn prune_expired(&self) -> Result<usize, PendingOAuthStoreError> {
        let now = Instant::now();
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| PendingOAuthStoreError::Unavailable)?;
        let now = now.max(Instant::now());
        let before = entries.len();
        entries.retain(|_, entry| entry.live_at(now));
        Ok(before - entries.len())
    }
}

pub(crate) fn browser_cookie_header(
    name: &str,
    value: &str,
    max_age: u64,
) -> Result<HeaderValue, PendingOAuthStoreError> {
    let mut header = HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}"
    ))
    .map_err(|_| PendingOAuthStoreError::InvalidTransaction)?;
    header.set_sensitive(true);
    Ok(header)
}

pub(crate) fn extract_browser_cookie<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> Result<&'a str, PendingOAuthStoreError> {
    let mut total = 0usize;
    let mut browser = None;
    for header in headers.get_all(COOKIE) {
        total = total
            .saturating_add(header.as_bytes().len())
            .saturating_add(1);
        if total > MAX_COOKIE_HEADER_BYTES {
            return Err(PendingOAuthStoreError::InvalidTransaction);
        }
        let value = header
            .to_str()
            .map_err(|_| PendingOAuthStoreError::InvalidTransaction)?;
        for pair in value.split(';') {
            let pair = pair.trim_matches([' ', '\t']);
            let Some((key, value)) = pair.split_once('=') else {
                if pair == name {
                    return Err(PendingOAuthStoreError::InvalidTransaction);
                }
                continue;
            };
            if key.trim_matches([' ', '\t']) == name
                && (key != name || browser.replace(value).is_some())
            {
                return Err(PendingOAuthStoreError::InvalidTransaction);
            }
        }
    }
    browser.ok_or(PendingOAuthStoreError::InvalidTransaction)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_oauth::{
        prepare_authorization, OAuthAuthorizationOptions, OAuthClientConfig,
    };

    const CALLBACK: &str = "https://mcp.example/oauth/callback";

    fn store() -> PendingOAuthStore {
        PendingOAuthStore::new(PendingOAuthLimits {
            max_pending: 3,
            max_pending_per_principal: 1,
            max_lifetime: Duration::from_secs(60),
            max_authorization_url_bytes: 8192,
        })
        .expect("store")
    }

    fn scope(principal: &str, flow: &str) -> PendingOAuthScope {
        PendingOAuthScope::new(principal, flow).expect("scope")
    }

    fn prepare() -> PendingOAuthAuthorization {
        let client = OAuthClientConfig::new(
            "fixture-client",
            None,
            "https://provider.example/authorize",
            "https://provider.example/token",
        )
        .expect("client");
        prepare_authorization(
            client,
            vec!["resource.read".to_string()],
            OAuthAuthorizationOptions::new(CALLBACK).with_timeout(Duration::from_secs(120)),
        )
        .expect("prepare")
    }

    fn state(url: &SecretString) -> String {
        reqwest::Url::parse(url.expose_secret())
            .expect("authorization URL")
            .query_pairs()
            .find(|(key, _)| key == "state")
            .expect("state")
            .1
            .into_owned()
    }

    #[test]
    fn consumes_once_and_preserves_original_identity() {
        let store = store();
        let a = scope("issuer/a", "flow-a");
        let url = store.insert(a.clone(), prepare()).expect("insert");
        let state = state(&url);
        assert!(store.consume_callback(&state, "flow-b", CALLBACK).is_err());
        assert!(store
            .consume_callback(&state, "flow-a", "https://mcp.example/other")
            .is_err());
        assert!(store
            .consume_for_scope(&state, &scope("issuer/b", "flow-a"), CALLBACK)
            .is_err());
        let bound = store
            .consume_callback(&state, "flow-a", CALLBACK)
            .expect("valid callback");
        let (original, prepared) = bound.into_parts();
        assert_eq!(original, a);
        assert_eq!(original.principal(), "issuer/a");
        assert_eq!(
            prepared.correlation_key(),
            oauth_callback_correlation_key(&state)
        );
        assert!(store.consume_callback(&state, "flow-a", CALLBACK).is_err());
        assert!(!format!("{url:?}").contains(&state));
        assert!(!format!("{original:?}").contains("issuer/a"));
    }

    #[test]
    fn enforces_capacity_across_flows_without_evicting_live_entries() {
        let store = store();
        let a = scope("a", "one");
        let a_url = store.insert(a.clone(), prepare()).expect("first");
        assert!(matches!(
            store.insert(scope("a", "two"), prepare()),
            Err(PendingOAuthStoreError::CapacityReached)
        ));
        store.insert(scope("b", "one"), prepare()).expect("second");
        store.insert(scope("c", "one"), prepare()).expect("third");
        assert!(matches!(
            store.insert(scope("d", "one"), prepare()),
            Err(PendingOAuthStoreError::CapacityReached)
        ));
        assert!(store
            .consume_for_scope(&state(&a_url), &a, CALLBACK)
            .is_ok());
        assert!(store.insert(scope("a", "two"), prepare()).is_ok());
    }

    #[test]
    fn expiry_is_bounded_by_store_and_cancel_is_exact() {
        let store = store();
        let a = scope("a", "one");
        let now = Instant::now();
        let url = store
            .insert_at(a.clone(), prepare(), now, None)
            .expect("insert");
        assert!(store
            .consume_at(&state(&url), now + Duration::from_secs(60), |_| true)
            .is_err());
        let url = store.insert(a.clone(), prepare()).expect("reinsert");
        assert_eq!(store.cancel_scope(&scope("a", "two")).expect("cancel"), 0);
        assert_eq!(store.cancel_scope(&a).expect("cancel"), 1);
        assert!(store.consume_for_scope(&state(&url), &a, CALLBACK).is_err());
        assert!(store
            .consume_callback(&"x".repeat(4097), "one", CALLBACK)
            .is_err());
        assert!(PendingOAuthScope::new(" ", "flow").is_err());
    }

    #[test]
    fn consumed_authorization_keeps_the_store_deadline() {
        let store = store();
        let now = Instant::now();
        let url = store
            .insert_at(scope("a", "one"), prepare(), now, None)
            .expect("insert");
        let (_, authorization) = store
            .consume_callback(&state(&url), "one", CALLBACK)
            .expect("claim")
            .into_parts();
        assert!(authorization.expires_at <= now + Duration::from_secs(60));
    }

    #[test]
    fn browser_bound_callbacks_reject_cross_browser_and_legacy_consumption() {
        let store = store();
        let a = scope("a", "one");
        let (url_a, browser_a) = store.insert_browser_bound(a.clone(), prepare()).expect("a");
        let (url_b, browser_b) = store
            .insert_browser_bound(scope("b", "one"), prepare())
            .expect("b");
        let state_a = state(&url_a);
        let state_b = state(&url_b);
        let secret_a = browser_a.expose_secret();
        let secret_b = browser_b.expose_secret();
        assert_ne!(secret_a, secret_b);
        assert!(!url_a.expose_secret().contains(secret_a));
        assert!(!format!("{browser_a:?}").contains(secret_a));
        assert!(store.consume_callback(&state_a, "one", CALLBACK).is_err());
        assert!(store.consume_for_scope(&state_a, &a, CALLBACK).is_err());
        for invalid in ["", secret_b, &"x".repeat(44)] {
            assert!(store
                .consume_browser_callback(&state_a, invalid, "one", CALLBACK)
                .is_err());
        }
        assert!(store
            .consume_browser_callback(&state_a, secret_a, "other", CALLBACK)
            .is_err());
        let (original, _) = store
            .consume_browser_callback(&state_a, secret_a, "one", CALLBACK)
            .expect("matching browser")
            .into_parts();
        assert_eq!(original, a);
        assert!(store
            .consume_browser_callback(&state_a, secret_a, "one", CALLBACK)
            .is_err());
        assert!(store
            .consume_browser_callback(&state_b, secret_b, "one", CALLBACK)
            .is_ok());
        let legacy = store.insert(a, prepare()).expect("legacy");
        assert!(store
            .consume_browser_callback(&state(&legacy), secret_a, "one", CALLBACK)
            .is_err());
        assert!(store
            .consume_callback(&state(&legacy), "one", CALLBACK)
            .is_ok());
    }

    #[test]
    fn browser_cookie_admission_is_transaction_specific_and_single_use() {
        let store = store();
        let (url_a, cookie_a) = store
            .insert_browser_cookie(scope("a", "one"), prepare())
            .expect("a");
        let (url_b, cookie_b) = store
            .insert_browser_cookie(scope("b", "one"), prepare())
            .expect("b");
        let state_a = state(&url_a);
        let state_b = state(&url_b);
        assert!(cookie_a.is_sensitive());
        let raw = cookie_a.to_str().expect("cookie");
        let pair_a = raw.split(';').next().expect("pair");
        let pair_b = cookie_b
            .to_str()
            .expect("cookie")
            .split(';')
            .next()
            .expect("pair");
        let (name_a, secret_a) = pair_a.split_once('=').expect("name and value");
        assert!(name_a.starts_with("__Host-mcp-oauth-"));
        assert!(!name_a.contains(&state_a));
        assert!(!url_a.expose_secret().contains(secret_a));
        assert!(raw.contains("; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age="));
        let age = raw
            .rsplit('=')
            .next()
            .expect("age")
            .parse::<u64>()
            .expect("seconds");
        assert!((1..=60).contains(&age));
        assert!(!format!("{cookie_a:?}").contains(secret_a));
        let mut headers = HeaderMap::new();
        assert!(store
            .consume_browser_cookie(&state_a, &headers, "one", CALLBACK)
            .is_err());
        headers.insert(COOKIE, HeaderValue::from_str(pair_b).expect("pair"));
        assert!(store
            .consume_browser_cookie(&state_a, &headers, "one", CALLBACK)
            .is_err());
        headers.append(COOKIE, HeaderValue::from_str(pair_a).expect("pair"));
        headers.append(COOKIE, HeaderValue::from_str(pair_a).expect("duplicate"));
        assert!(store
            .consume_browser_cookie(&state_a, &headers, "one", CALLBACK)
            .is_err());
        headers.insert(
            COOKIE,
            HeaderValue::from_str(&format!("{pair_a}; {pair_a}")).expect("duplicate"),
        );
        assert!(store
            .consume_browser_cookie(&state_a, &headers, "one", CALLBACK)
            .is_err());
        headers.insert(
            COOKIE,
            HeaderValue::from_str(&format!(
                "{pair_a}; other={}",
                "x".repeat(MAX_COOKIE_HEADER_BYTES)
            ))
            .expect("oversized"),
        );
        assert!(store
            .consume_browser_cookie(&state_a, &headers, "one", CALLBACK)
            .is_err());
        headers.insert(
            COOKIE,
            HeaderValue::from_str(&format!("unrelated=1; {pair_a}; {pair_b}")).expect("pairs"),
        );
        assert!(store
            .consume_browser_cookie(&state_a, &headers, "other", CALLBACK)
            .is_err());
        let (bound, clear) = store
            .consume_browser_cookie(&state_a, &headers, "one", CALLBACK)
            .expect("matching browser");
        assert_eq!(bound.into_parts().0, scope("a", "one"));
        assert!(clear.is_sensitive());
        assert_eq!(
            clear.to_str().expect("clear"),
            format!("{name_a}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0")
        );
        assert!(store
            .consume_browser_cookie(&state_a, &headers, "one", CALLBACK)
            .is_err());
        assert!(store
            .consume_browser_cookie(&state_b, &headers, "one", CALLBACK)
            .is_ok());
    }

    #[test]
    fn concurrent_callbacks_have_exactly_one_winner() {
        let store = std::sync::Arc::new(store());
        let url = store.insert(scope("a", "one"), prepare()).expect("insert");
        let state = state(&url);
        let workers = (0..8)
            .map(|_| {
                let store = store.clone();
                let state = state.clone();
                std::thread::spawn(move || store.consume_callback(&state, "one", CALLBACK).is_ok())
            })
            .collect::<Vec<_>>();
        let count = workers
            .into_iter()
            .map(|worker| usize::from(worker.join().expect("worker")))
            .sum::<usize>();
        assert_eq!(count, 1);
    }
}
