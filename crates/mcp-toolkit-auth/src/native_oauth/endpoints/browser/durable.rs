//! Encrypted, revision-fenced browser custody. This module never performs
//! provider I/O inside a CAS retry. A consumed callback/decision is never
//! retried after an ambiguous commit. Expiry uses shared database time.
use super::{DurableBrowserStorage, FLOW};
use crate::native_oauth::{
    consent::{BrowserConsentChallenge, BrowserConsentDecision, PendingBrowserConsent},
    digest,
    durable::{NativeStateRepository, NativeStateRevision},
    fresh_secret, valid_scope, valid_secret, valid_text, valid_url, NativeOAuthConfig,
    NativeOAuthError,
};
use crate::upstream_oauth::{
    oauth_callback_correlation_key,
    pending_store::{browser_cookie_header, extract_browser_cookie, PendingOAuthScope},
    OAuthClientConfig, OAuthTokenSet, PendingBrowserRecord, PendingOAuthAuthorization,
    SecretString, UnverifiedOidcExchange,
};
use crate::{OidcIdentityVerifier, VerifiedOidcExchange};
use http::{HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant},
};

const MAX_SNAPSHOT: usize = 64 * 1024 * 1024;
const MAX_RECORD: usize = 128 * 1024;
const MAX_ATTEMPTS: usize = 8;
const PENDING_PREFIX: &str = "__Host-mcp-oauth-";
const CONSENT_PREFIX: &str = "__Host-mcp-consent-";

fn unavailable<T>(_: T) -> NativeOAuthError {
    NativeOAuthError::Unavailable
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeRecord {
    client_id: String,
    issuer: String,
    subject: String,
    scopes: BTreeSet<String>,
    access: Option<String>,
    refresh: Option<String>,
    expires_in: Option<u64>,
    scope: Option<String>,
    token_type: Option<String>,
    refresh_expires_in: Option<u64>,
    id_token: String,
    nonce: String,
    exchange_started_ms: u64,
}

impl ExchangeRecord {
    fn restore(self) -> UnverifiedOidcExchange {
        UnverifiedOidcExchange {
            tokens: OAuthTokenSet {
                access_token: self.access.map(SecretString::new),
                refresh_token: self.refresh.map(SecretString::new),
                expires_in: self.expires_in,
                scope: self.scope,
                token_type: self.token_type,
                refresh_token_expires_in: self.refresh_expires_in,
            },
            id_token: SecretString::new(self.id_token),
            expected_nonce: SecretString::new(self.nonce),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Payload {
    Pending(PendingBrowserRecord),
    Consent(ExchangeRecord),
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    transaction: String,
    browser_digest: String,
    expires_ms: u64,
    payload: Payload,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    policy: String,
    clock: u64,
    records: BTreeMap<String, Record>,
}

struct Loaded {
    row: NativeStateRevision,
    snapshot: Snapshot,
    started: Instant,
}

pub(super) struct DurableBrowserCustody {
    repository: Arc<dyn NativeStateRepository>,
    client: OAuthClientConfig,
    policy: String,
    max_pending: usize,
    ttl: Duration,
}

impl DurableBrowserCustody {
    pub(super) fn new(
        config: &NativeOAuthConfig,
        storage: DurableBrowserStorage,
        issuer: &str,
        jwks: &str,
    ) -> Result<Self, NativeOAuthError> {
        let ttl = config.limits.pending_ttl.min(Duration::from_secs(300));
        if !(1..=4096).contains(&config.limits.max_pending) || ttl < Duration::from_secs(1) {
            return Err(NativeOAuthError::InvalidConfiguration);
        }
        let binding = storage
            .provider_client
            .browser_custody_binding()
            .ok_or(NativeOAuthError::InvalidConfiguration)?;
        let policy = digest(
            &serde_json::to_string(&("native-browser-v1", config, binding, issuer, jwks))
                .map_err(unavailable)?,
        );
        Ok(Self {
            repository: storage.repository,
            client: storage.provider_client,
            policy,
            max_pending: config.limits.max_pending,
            ttl,
        })
    }

    async fn load(&self) -> Result<Loaded, NativeOAuthError> {
        let started = Instant::now();
        let row = self.repository.load().await?;
        if row.database_unix_ms == 0 {
            return Err(NativeOAuthError::Unavailable);
        }
        let mut snapshot = match row.payload.as_ref() {
            Some(payload) if row.revision != 0 && payload.len() <= MAX_SNAPSHOT => {
                serde_json::from_slice::<Snapshot>(payload).map_err(unavailable)?
            }
            None if row.revision == 0 => Snapshot {
                policy: self.policy.clone(),
                clock: 0,
                records: BTreeMap::new(),
            },
            _ => return Err(NativeOAuthError::Unavailable),
        };
        if snapshot.policy != self.policy
            || snapshot.clock > row.database_unix_ms
            || snapshot.records.len() > self.max_pending
        {
            return Err(NativeOAuthError::Unavailable);
        }
        snapshot.clock = row.database_unix_ms;
        snapshot
            .records
            .retain(|_, record| record.expires_ms > row.database_unix_ms);
        Ok(Loaded {
            row,
            snapshot,
            started,
        })
    }

    async fn commit(&self, loaded: &Loaded) -> Result<bool, NativeOAuthError> {
        let payload = serde_json::to_vec(&loaded.snapshot).map_err(unavailable)?;
        if payload.len() > MAX_SNAPSHOT {
            return Err(NativeOAuthError::Capacity);
        }
        self.repository
            .commit(loaded.row.revision, payload, Vec::new())
            .await
    }

    async fn stage(
        &self,
        key: &str,
        record: Record,
        deadline: Instant,
        exchange_start: Option<Instant>,
    ) -> Result<(), NativeOAuthError> {
        if serde_json::to_vec(&record).map_err(unavailable)?.len() > MAX_RECORD {
            return Err(NativeOAuthError::Capacity);
        }
        for _ in 0..MAX_ATTEMPTS {
            let mut loaded = self.load().await?;
            if loaded.snapshot.records.contains_key(key)
                || loaded
                    .snapshot
                    .records
                    .values()
                    .any(|row| row.transaction == record.transaction)
            {
                return Err(NativeOAuthError::InvalidGrant);
            }
            if loaded.snapshot.records.len() >= self.max_pending {
                return Err(NativeOAuthError::Capacity);
            }
            let now = Instant::now();
            let remaining = u64::try_from(deadline.saturating_duration_since(now).as_millis())
                .map_err(unavailable)?;
            if remaining == 0 {
                return Err(NativeOAuthError::InvalidGrant);
            }
            let mut row = record.clone();
            row.expires_ms = loaded
                .row
                .database_unix_ms
                .checked_add(remaining)
                .ok_or(NativeOAuthError::Unavailable)?;
            if let Payload::Consent(exchange) = &mut row.payload {
                let start = exchange_start
                    .filter(|start| *start <= now)
                    .ok_or(NativeOAuthError::InvalidGrant)?;
                // Round age upwards, not down. Anchor to the earlier DB
                // sample, so network/encoding time can only shorten authority.
                let age = u64::try_from(now.duration_since(start).as_millis())
                    .map_err(unavailable)?
                    .checked_add(1)
                    .ok_or(NativeOAuthError::Unavailable)?;
                exchange.exchange_started_ms = loaded
                    .row
                    .database_unix_ms
                    .checked_sub(age)
                    .ok_or(NativeOAuthError::Unavailable)?;
            }
            loaded.snapshot.records.insert(key.to_owned(), row);
            if self.commit(&loaded).await? {
                if deadline <= Instant::now() {
                    return Err(NativeOAuthError::InvalidGrant);
                }
                return Ok(());
            }
        }
        Err(NativeOAuthError::Unavailable)
    }

    async fn take(
        &self,
        key: &str,
        browser: &str,
    ) -> Result<(Record, u64, Instant, Instant), NativeOAuthError> {
        for _ in 0..MAX_ATTEMPTS {
            let mut loaded = self.load().await?;
            let record = loaded
                .snapshot
                .records
                .get(key)
                .ok_or(NativeOAuthError::InvalidGrant)?;
            if record.browser_digest != digest(browser) {
                return Err(NativeOAuthError::InvalidGrant);
            }
            let expires = loaded
                .started
                .checked_add(Duration::from_millis(
                    record
                        .expires_ms
                        .saturating_sub(loaded.row.database_unix_ms),
                ))
                .ok_or(NativeOAuthError::Unavailable)?;
            if expires <= Instant::now() {
                return Err(NativeOAuthError::InvalidGrant);
            }
            let record = loaded
                .snapshot
                .records
                .remove(key)
                .ok_or(NativeOAuthError::InvalidGrant)?;
            if self.commit(&loaded).await? {
                if expires <= Instant::now() {
                    return Err(NativeOAuthError::InvalidGrant);
                }
                return Ok((record, loaded.row.database_unix_ms, loaded.started, expires));
            }
        }
        Err(NativeOAuthError::Unavailable)
    }

    pub(super) async fn stage_pending(
        &self,
        scope: PendingOAuthScope,
        prepared: PendingOAuthAuthorization,
    ) -> Result<HeaderValue, NativeOAuthError> {
        if scope.flow() != FLOW
            || !valid_secret(scope.principal())
            || prepared.authorization_url().len() > 16_384
        {
            return Err(NativeOAuthError::InvalidRequest);
        }
        let key = prepared.correlation_key();
        let (payload, expires) = prepared
            .browser_custody_record(&self.client)
            .ok_or(NativeOAuthError::InvalidGrant)?;
        let deadline = expires.min(Instant::now() + self.ttl);
        let age = deadline.saturating_duration_since(Instant::now()).as_secs();
        if age == 0 {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let browser = fresh_secret();
        let name = format!("{PENDING_PREFIX}{key}");
        let cookie = browser_cookie_header(&name, &browser, age).map_err(unavailable)?;
        self.stage(
            &format!("p:{key}"),
            Record {
                transaction: scope.principal().to_owned(),
                browser_digest: digest(&browser),
                expires_ms: 0,
                payload: Payload::Pending(payload),
            },
            deadline,
            None,
        )
        .await?;
        Ok(cookie)
    }

    pub(super) async fn take_pending(
        &self,
        state: &str,
        headers: &HeaderMap,
        callback: &str,
    ) -> Result<(PendingOAuthScope, PendingOAuthAuthorization, HeaderValue), NativeOAuthError> {
        if !valid_text(state, 4096) {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let key = oauth_callback_correlation_key(state);
        let name = format!("{PENDING_PREFIX}{key}");
        let browser =
            extract_browser_cookie(headers, &name).map_err(|_| NativeOAuthError::InvalidGrant)?;
        if !valid_secret(browser) {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let clear = browser_cookie_header(&name, "", 0).map_err(unavailable)?;
        let (record, _, _, expires) = self.take(&format!("p:{key}"), browser).await?;
        let Payload::Pending(payload) = record.payload else {
            return Err(NativeOAuthError::InvalidGrant);
        };
        let prepared = payload
            .restore(&self.client, state, callback, expires)
            .ok_or(NativeOAuthError::InvalidGrant)?;
        let scope = PendingOAuthScope::new(record.transaction, FLOW)
            .map_err(|_| NativeOAuthError::InvalidGrant)?;
        Ok((scope, prepared, clear))
    }

    pub(super) async fn stage_consent(
        &self,
        request: PendingBrowserConsent<UnverifiedOidcExchange>,
        start: Instant,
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
        let handle = fresh_secret();
        let key = digest(&handle);
        let browser = fresh_secret();
        let name = format!("{CONSENT_PREFIX}{key}");
        let cookie =
            browser_cookie_header(&name, &browser, self.ttl.as_secs()).map_err(unavailable)?;
        let payload = request.payload;
        let tokens = payload.tokens;
        let exchange = ExchangeRecord {
            client_id: request.client_id,
            issuer: request.issuer,
            subject: request.subject,
            scopes: request.scopes,
            access: tokens
                .access_token
                .map(|token| token.expose_secret().to_owned()),
            refresh: tokens
                .refresh_token
                .map(|token| token.expose_secret().to_owned()),
            expires_in: tokens.expires_in,
            scope: tokens.scope,
            token_type: tokens.token_type,
            refresh_expires_in: tokens.refresh_token_expires_in,
            id_token: payload.id_token.expose_secret().to_owned(),
            nonce: payload.expected_nonce.expose_secret().to_owned(),
            exchange_started_ms: 0,
        };
        self.stage(
            &format!("c:{key}"),
            Record {
                transaction: request.transaction.expose_secret().to_owned(),
                browser_digest: digest(&browser),
                expires_ms: 0,
                payload: Payload::Consent(exchange),
            },
            Instant::now() + self.ttl,
            Some(start),
        )
        .await?;
        Ok(BrowserConsentChallenge {
            handle: SecretString::new(handle),
            cookie,
        })
    }

    pub(super) async fn decide(
        &self,
        handle: &str,
        headers: &HeaderMap,
        approve: bool,
        verifier: &OidcIdentityVerifier,
    ) -> Result<(BrowserConsentDecision<VerifiedOidcExchange>, HeaderValue), NativeOAuthError> {
        if !valid_secret(handle) {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let key = digest(handle);
        let name = format!("{CONSENT_PREFIX}{key}");
        let browser =
            extract_browser_cookie(headers, &name).map_err(|_| NativeOAuthError::InvalidGrant)?;
        if !valid_secret(browser) {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let clear = browser_cookie_header(&name, "", 0).map_err(unavailable)?;
        let (record, sample, started, expires) = self.take(&format!("c:{key}"), browser).await?;
        let Payload::Consent(exchange) = record.payload else {
            return Err(NativeOAuthError::InvalidGrant);
        };
        let transaction = SecretString::new(record.transaction);
        if !approve {
            return Ok((BrowserConsentDecision::Denied { transaction }, clear));
        }
        let age = sample
            .checked_sub(exchange.exchange_started_ms)
            .ok_or(NativeOAuthError::Unavailable)?;
        let start = started
            .checked_sub(Duration::from_millis(age))
            .ok_or(NativeOAuthError::Unavailable)?;
        let (client_id, issuer, subject, scopes) = (
            exchange.client_id.clone(),
            exchange.issuer.clone(),
            exchange.subject.clone(),
            exchange.scopes.clone(),
        );
        let verified = verifier
            .verify_with_exchange_start(exchange.restore(), start)
            .await
            .map_err(|_| NativeOAuthError::InvalidGrant)?;
        if verified.identity() != (issuer.as_str(), subject.as_str()) || expires <= Instant::now() {
            return Err(NativeOAuthError::InvalidGrant);
        }
        Ok((
            BrowserConsentDecision::Approved(PendingBrowserConsent {
                transaction,
                client_id,
                issuer,
                subject,
                scopes,
                payload: verified,
            }),
            clear,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_oauth::{NativeOAuthLimits, NativePublicClient};
    use crate::upstream_oauth::{prepare_oidc_authorization, OAuthAuthorizationOptions};
    use http::header::COOKIE;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Memory(Mutex<(u64, Option<Vec<u8>>)>);

    #[async_trait::async_trait]
    impl NativeStateRepository for Memory {
        async fn load(&self) -> Result<NativeStateRevision, NativeOAuthError> {
            let row = self.0.lock().unwrap();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            Ok(NativeStateRevision {
                revision: row.0,
                database_unix_ms: u64::try_from(now.as_millis()).unwrap(),
                payload: row.1.clone(),
            })
        }
        async fn commit(
            &self,
            revision: u64,
            payload: Vec<u8>,
            retired: Vec<Vec<u8>>,
        ) -> Result<bool, NativeOAuthError> {
            assert!(retired.is_empty());
            let mut row = self.0.lock().unwrap();
            if row.0 != revision {
                return Ok(false);
            }
            *row = (revision + 1, Some(payload));
            Ok(true)
        }
    }

    fn fixture(repository: Arc<Memory>, client: OAuthClientConfig) -> DurableBrowserCustody {
        DurableBrowserCustody::new(
            &NativeOAuthConfig {
                issuer: "https://mcp.example".into(),
                resource: "https://mcp.example/mcp".into(),
                clients: vec![NativePublicClient {
                    client_id: "fixture".into(),
                    redirect_uris: vec!["http://127.0.0.1:5555/callback".into()],
                    scopes: BTreeSet::from(["read".into()]),
                }],
                limits: NativeOAuthLimits {
                    max_pending: 2,
                    max_grants: 2,
                    pending_ttl: Duration::from_secs(60),
                    code_ttl: Duration::from_secs(30),
                    access_ttl: Duration::from_secs(30),
                    grant_ttl: Duration::from_secs(120),
                },
            },
            DurableBrowserStorage {
                repository,
                provider_client: client,
            },
            "https://provider.example",
            "https://provider.example/jwks",
        )
        .unwrap()
    }

    fn cookie(header: &HeaderValue) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            COOKIE,
            HeaderValue::from_str(header.to_str().unwrap().split(';').next().unwrap()).unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn independent_browser_custody_consumes_once_and_reverifies_signed_consent() {
        let repository = Arc::new(Memory::default());
        let client = OAuthClientConfig::new(
            "upstream-fixture",
            None,
            "https://provider.example/auth",
            "https://provider.example/token",
        )
        .unwrap();
        let first = fixture(repository.clone(), client.clone());
        let second = fixture(repository.clone(), client.clone());
        let transaction = fresh_secret();
        let callback = "https://mcp.example/oauth/provider/callback";
        let pending = prepare_oidc_authorization(
            client.clone(),
            vec!["openid".into()],
            OAuthAuthorizationOptions::new(callback).with_timeout(Duration::from_secs(60)),
        )
        .unwrap();
        let url = reqwest::Url::parse(pending.authorization_url()).unwrap();
        let args: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
        let proof = first
            .stage_pending(PendingOAuthScope::new(&transaction, FLOW).unwrap(), pending)
            .await
            .unwrap();
        drop(first);
        let headers = cookie(&proof);
        assert!(second
            .take_pending(&args["state"], &HeaderMap::new(), callback)
            .await
            .is_err());
        let replacement = fixture(repository.clone(), client.clone());
        let (a, b) = tokio::join!(
            second.take_pending(&args["state"], &headers, callback),
            replacement.take_pending(&args["state"], &headers, callback)
        );
        assert_ne!(a.is_ok(), b.is_ok());
        let (scope, recovered, _) = a.or(b).unwrap();
        assert_eq!(scope.principal(), transaction);
        assert_eq!(recovered.authorization_url(), url.as_str());
        let issuer = "https://provider.example";
        let token =
            OidcIdentityVerifier::sign_browser_fixture(issuer, "upstream-fixture", &args["nonce"]);
        let start = Instant::now() - Duration::from_secs(2);
        let challenge = second
            .stage_consent(
                PendingBrowserConsent {
                    transaction: SecretString::new(transaction),
                    client_id: "fixture".into(),
                    issuer: issuer.into(),
                    subject: "signed-fixture-subject".into(),
                    scopes: BTreeSet::from(["read".into()]),
                    payload: UnverifiedOidcExchange {
                        tokens: OAuthTokenSet {
                            access_token: Some(SecretString::new("offline-fixture-token")),
                            refresh_token: None,
                            expires_in: Some(60),
                            scope: Some("openid".into()),
                            token_type: Some("Bearer".into()),
                            refresh_token_expires_in: None,
                        },
                        id_token: SecretString::new(token),
                        expected_nonce: SecretString::new(&args["nonce"]),
                    },
                },
                start,
            )
            .await
            .unwrap();
        drop(second);
        let headers = cookie(&challenge.cookie);
        let verifier = OidcIdentityVerifier::signed_browser_fixture(issuer, "upstream-fixture");
        let handle = challenge.handle.expose_secret();
        assert!(replacement
            .decide(handle, &HeaderMap::new(), true, &verifier)
            .await
            .is_err());
        let (decision, _) = replacement
            .decide(handle, &headers, true, &verifier)
            .await
            .unwrap();
        let BrowserConsentDecision::Approved(request) = decision else {
            panic!("not approved");
        };
        assert_eq!(
            request.payload.identity(),
            (issuer, "signed-fixture-subject")
        );
        assert!(request.payload.exchange_started_at().unwrap() <= start);
        assert!(replacement
            .decide(handle, &headers, true, &verifier)
            .await
            .is_err());
    }
}
