//! Bounded process-local browser consent custody after verified OIDC.
//! Route wiring must enforce same-origin POST, display the exact authority,
//! and never accept identity, scopes, or credentials from the browser.

use std::{
    collections::{BTreeSet, HashMap},
    sync::Mutex,
    time::{Duration, Instant},
};

use http::{HeaderMap, HeaderValue};

use super::{
    digest, fresh_secret, valid_scope, valid_secret, valid_text, valid_url, NativeOAuthError,
};
use crate::upstream_oauth::{
    pending_store::{browser_cookie_header, extract_browser_cookie},
    SecretString,
};

const COOKIE_PREFIX: &str = "__Host-mcp-consent-";

/// Exact trusted authorization binding and opaque provider payload.
/// Never deserialize this from browser input.
pub struct PendingBrowserConsent<T> {
    pub transaction: SecretString,
    pub client_id: String,
    pub issuer: String,
    pub subject: String,
    pub scopes: BTreeSet<String>,
    pub payload: T,
}

/// Deliver the handle only in a consent form, and the independent cookie
/// only in the initiating HTTPS response. Neither belongs in URLs or logs.
pub struct BrowserConsentChallenge {
    pub handle: SecretString,
    pub cookie: HeaderValue,
}

/// An atomic one-use decision. Denial drops the provider payload and
/// returns only the native transaction needed for cancellation.
pub enum BrowserConsentDecision<T> {
    Approved(PendingBrowserConsent<T>),
    Denied { transaction: SecretString },
}

struct Entry<T> {
    request: PendingBrowserConsent<T>,
    browser_digest: String,
    expires: Instant,
}

/// Restart invalidates all decisions. Capacity never evicts live entries.
/// Replicas require separate atomic custody or qualified affinity.
pub struct BrowserConsentStore<T> {
    entries: Mutex<HashMap<String, Entry<T>>>,
    max_pending: usize,
    ttl: Duration,
}

impl<T> BrowserConsentStore<T> {
    /// Construct bounded custody with a lifetime of 1–300 seconds.
    ///
    /// # Errors
    /// Rejects invalid capacity or lifetime.
    pub fn new(max_pending: usize, ttl: Duration) -> Result<Self, NativeOAuthError> {
        if !(1..=4096).contains(&max_pending)
            || ttl < Duration::from_secs(1)
            || ttl > Duration::from_secs(300)
        {
            return Err(NativeOAuthError::InvalidConfiguration);
        }
        Ok(Self {
            entries: Mutex::new(HashMap::new()),
            max_pending,
            ttl,
        })
    }

    /// Stage a verified login for explicit downstream consent.
    ///
    /// # Errors
    /// Rejects invalid authority, duplicate transactions and exhausted capacity.
    /// # Security
    /// Supply only verified identity and exact native transaction authority.
    /// The native transaction deadline remains authoritative at completion.
    pub fn stage(
        &self,
        request: PendingBrowserConsent<T>,
    ) -> Result<BrowserConsentChallenge, NativeOAuthError> {
        if !valid_secret(request.transaction.expose_secret())
            || !valid_text(&request.client_id, 256)
            || !valid_url(&request.issuer, false)
            || !valid_text(&request.subject, 512)
            || request.scopes.is_empty()
            || request.scopes.len() > 32
            || !request.scopes.iter().all(|scope| valid_scope(scope))
        {
            return Err(NativeOAuthError::InvalidRequest);
        }
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| NativeOAuthError::Unavailable)?;
        let now = Instant::now();
        entries.retain(|_, entry| now < entry.expires);
        if entries.len() >= self.max_pending {
            return Err(NativeOAuthError::Capacity);
        }
        if entries.values().any(|entry| {
            entry.request.transaction.expose_secret() == request.transaction.expose_secret()
        }) {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let handle = fresh_secret();
        let key = digest(&handle);
        if entries.contains_key(&key) {
            return Err(NativeOAuthError::Capacity);
        }
        let browser = fresh_secret();
        let name = format!("{COOKIE_PREFIX}{key}");
        let cookie = browser_cookie_header(&name, &browser, self.ttl.as_secs())
            .map_err(|_| NativeOAuthError::Unavailable)?;
        entries.insert(
            key,
            Entry {
                request,
                browser_digest: digest(&browser),
                expires: now + self.ttl,
            },
        );
        Ok(BrowserConsentChallenge {
            handle: SecretString::new(handle),
            cookie,
        })
    }

    /// Consume the exact form handle and independent transaction cookie.
    ///
    /// # Errors
    /// Rejects missing, duplicate, invalid or expired proof and replay.
    /// Failed proof does not consume valid pending decisions.
    /// # Security
    /// Call only after strict same-origin POST and form admission. Append
    /// the returned clearing cookie even if subsequent issuance fails.
    pub fn decide(
        &self,
        handle: &str,
        headers: &HeaderMap,
        approve: bool,
    ) -> Result<(BrowserConsentDecision<T>, HeaderValue), NativeOAuthError> {
        if !valid_secret(handle) {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let key = digest(handle);
        let name = format!("{COOKIE_PREFIX}{key}");
        let browser =
            extract_browser_cookie(headers, &name).map_err(|_| NativeOAuthError::InvalidGrant)?;
        if !valid_secret(browser) {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let browser_digest = digest(browser);
        let clear =
            browser_cookie_header(&name, "", 0).map_err(|_| NativeOAuthError::Unavailable)?;
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| NativeOAuthError::Unavailable)?;
        let now = Instant::now();
        entries.retain(|_, entry| now < entry.expires);
        if !entries
            .get(&key)
            .is_some_and(|entry| entry.browser_digest == browser_digest)
        {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let entry = entries.remove(&key).ok_or(NativeOAuthError::InvalidGrant)?;
        let decision = if approve {
            BrowserConsentDecision::Approved(entry.request)
        } else {
            BrowserConsentDecision::Denied {
                transaction: entry.request.transaction,
            }
        };
        Ok((decision, clear))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::COOKIE;

    fn request(subject: &str) -> PendingBrowserConsent<String> {
        PendingBrowserConsent {
            transaction: SecretString::new(fresh_secret()),
            client_id: "fixture-client".to_owned(),
            issuer: "https://provider.example".to_owned(),
            subject: subject.to_owned(),
            scopes: BTreeSet::from(["read".to_owned()]),
            payload: format!("fixture-{subject}"),
        }
    }

    fn headers(challenge: &BrowserConsentChallenge) -> HeaderMap {
        let pair = challenge
            .cookie
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, HeaderValue::from_str(pair).unwrap());
        headers
    }

    #[test]
    fn browser_proof_and_authority_are_single_use() {
        let store = BrowserConsentStore::new(2, Duration::from_secs(60)).unwrap();
        let a = store.stage(request("a")).unwrap();
        let b = store.stage(request("b")).unwrap();
        assert!(a.cookie.is_sensitive());
        assert!(a
            .cookie
            .to_str()
            .unwrap()
            .contains("Secure; HttpOnly; SameSite=Lax"));
        let handle = a.handle.expose_secret();
        assert!(store.decide(handle, &HeaderMap::new(), true).is_err());
        assert!(store.decide(handle, &headers(&b), true).is_err());
        let mut duplicate = headers(&a);
        duplicate.append(COOKIE, headers(&a)[COOKIE].clone());
        assert!(store.decide(handle, &duplicate, true).is_err());
        let (decision, clear) = store.decide(handle, &headers(&a), true).unwrap();
        let BrowserConsentDecision::Approved(approved) = decision else {
            panic!("expected approval");
        };
        assert_eq!(approved.subject, "a");
        assert_eq!(approved.client_id, "fixture-client");
        assert_eq!(approved.issuer, "https://provider.example");
        assert_eq!(approved.scopes, BTreeSet::from(["read".to_owned()]));
        assert_eq!(approved.payload, "fixture-a");
        assert!(clear.is_sensitive());
        assert!(clear.to_str().unwrap().contains("Max-Age=0"));
        assert!(store.decide(handle, &headers(&a), true).is_err());
        let (decision, _) = store
            .decide(b.handle.expose_secret(), &headers(&b), false)
            .unwrap();
        assert!(matches!(decision, BrowserConsentDecision::Denied { .. }));
        assert!(store
            .decide(b.handle.expose_secret(), &headers(&b), true)
            .is_err());
    }

    #[test]
    fn capacity_expiry_and_restart_fail_closed() {
        assert!(BrowserConsentStore::<String>::new(0, Duration::from_secs(60)).is_err());
        let store = BrowserConsentStore::new(1, Duration::from_secs(60)).unwrap();
        let challenge = store.stage(request("a")).unwrap();
        assert!(matches!(
            store.stage(request("b")),
            Err(NativeOAuthError::Capacity)
        ));
        let restart = BrowserConsentStore::<String>::new(1, Duration::from_secs(60)).unwrap();
        assert!(restart
            .decide(challenge.handle.expose_secret(), &headers(&challenge), true)
            .is_err());
        for entry in store.entries.lock().unwrap().values_mut() {
            entry.expires = Instant::now();
        }
        assert!(store
            .decide(challenge.handle.expose_secret(), &headers(&challenge), true)
            .is_err());
        assert!(store.stage(request("b")).is_ok());
    }
}
