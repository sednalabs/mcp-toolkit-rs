//! Durable native OAuth transitions over an authoritative revisioned repository.
//!
//! Reuse the existing local validation and replay state machine. Every mutation,
//! including a failed code exchange or detected replay, commits before returning
//! its result. Provider network operations are forbidden in the retry loop.
//! This is a bounded coarse snapshot backend; browser PKCE and consent custody
//! are separate. Actual deployment requires a qualified encrypted repository.

use super::*;
use serde::{Deserialize, Serialize};

const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
const MAX_REFERENCE_BYTES: usize = 1024;
const MAX_ATTEMPTS: usize = 8;

/// Authoritative state and database time sampled during the read.
/// No Debug implementation: payload is private authorization state.
pub struct NativeStateRevision {
    pub revision: u64,
    pub database_unix_ms: u64,
    /// None is valid only for a provisioned, never-used revision zero.
    pub payload: Option<Vec<u8>>,
}

/// Trusted storage contract.
/// # Security
/// Encrypt/authenticate payloads at rest, binding namespace and revision.
/// Never recreate missing state or serve stale reads. Unknown commit outcomes
/// must fail closed. A database restore requires a new authority epoch.
#[async_trait::async_trait]
pub trait NativeStateRepository: Send + Sync {
    /// Read the latest committed state and authoritative clock.
    /// # Errors
    /// Reject missing, unavailable or unauthentic state.
    async fn load(&self) -> Result<NativeStateRevision, NativeOAuthError>;

    /// Commit against the exact revision and atomically retire removed custody
    /// references. Return false only for a known version conflict.
    /// # Errors
    /// Return unavailable for any uncertain or unsafe outcome.
    /// # Security
    /// Never log payloads or reference values.
    async fn commit(
        &self,
        revision: u64,
        payload: Vec<u8>,
        retired: Vec<Vec<u8>>,
    ) -> Result<bool, NativeOAuthError>;
}

/// Pure reversible encoding of immutable provider custody references.
/// # Security
/// Do not serialize raw credentials. Encode must be stable across replicas;
/// decode must bind the reference to the verified subject. No network I/O.
pub trait NativeCredentialCodec<C>: Send + Sync {
    /// Encode a durable handle.
    /// # Errors
    /// Reject non-durable or mismatched credentials.
    /// # Security
    /// Return only a stable opaque custody reference.
    fn encode(&self, subject: &str, credential: &C) -> Result<Vec<u8>, NativeOAuthError>;

    /// Reconstruct a durable handle.
    /// # Errors
    /// Reject invalid or mismatched references.
    /// # Security
    /// Never substitute credentials for a different principal.
    fn decode(&self, subject: &str, reference: &[u8]) -> Result<Arc<C>, NativeOAuthError>;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingRecord {
    request: NativeAuthorizationRequest,
    expires: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeRecord {
    request: NativeAuthorizationRequest,
    subject: String,
    reference: Vec<u8>,
    expires: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantRecord {
    subject: String,
    client_id: String,
    scopes: BTreeSet<String>,
    reference: Vec<u8>,
    authorization_code_digest: String,
    access_digest: String,
    refresh_digest: String,
    spent_refresh_digests: BTreeSet<String>,
    access_expires: u64,
    expires: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    policy: String,
    clock: u64,
    pending: HashMap<String, PendingRecord>,
    codes: HashMap<String, CodeRecord>,
    grants: HashMap<String, GrantRecord>,
}

impl Snapshot {
    fn references(&self) -> BTreeSet<Vec<u8>> {
        self.codes
            .values()
            .map(|r| r.reference.clone())
            .chain(self.grants.values().map(|r| r.reference.clone()))
            .collect()
    }
}

struct Loaded<C> {
    store: NativeOAuthStore<C>,
    revision: u64,
    sample: u64,
    started: Instant,
    references: BTreeSet<Vec<u8>>,
}

/// Native OAuth state machine backed by the shared repository, not local state.
pub struct DurableNativeOAuthBackend<C> {
    config: NativeOAuthConfig,
    policy: String,
    repository: Arc<dyn NativeStateRepository>,
    codec: Arc<dyn NativeCredentialCodec<C>>,
}

impl<C> fmt::Debug for DurableNativeOAuthBackend<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DurableNativeOAuthBackend(<redacted>)")
    }
}

fn unavailable<T>(_: T) -> NativeOAuthError {
    NativeOAuthError::Unavailable
}

fn valid_reference(reference: &[u8]) -> bool {
    !reference.is_empty() && reference.len() <= MAX_REFERENCE_BYTES
}

fn deadline(sample: u64, started: Instant, expires: u64) -> Result<Instant, NativeOAuthError> {
    started
        .checked_add(Duration::from_millis(expires.saturating_sub(sample)))
        .ok_or(NativeOAuthError::Unavailable)
}

fn epoch_deadline(sample: u64, now: Instant, expires: Instant) -> Result<u64, NativeOAuthError> {
    let remaining =
        u64::try_from(expires.saturating_duration_since(now).as_millis()).map_err(unavailable)?;
    sample
        .checked_add(remaining)
        .ok_or(NativeOAuthError::Unavailable)
}

impl<C: Send + Sync + 'static> DurableNativeOAuthBackend<C> {
    /// Validate immutable policy before attaching to an existing repository.
    /// # Errors
    /// Reject unsafe policy or invalid configuration.
    /// # Security
    /// The repository must enforce one authority namespace and revision.
    pub fn new(
        config: NativeOAuthConfig,
        repository: Arc<dyn NativeStateRepository>,
        codec: Arc<dyn NativeCredentialCodec<C>>,
    ) -> Result<Self, NativeOAuthError> {
        NativeOAuthStore::<C>::new(config.clone())?;
        let policy = digest(&serde_json::to_string(&config).map_err(unavailable)?);
        Ok(Self {
            config,
            policy,
            repository,
            codec,
        })
    }

    async fn load(&self) -> Result<Loaded<C>, NativeOAuthError> {
        // Anchor before the read; transport and decoding time can only shorten
        // existing authority. Reject observed backwards database clocks.
        let started = Instant::now();
        let row = self.repository.load().await?;
        let sample = row.database_unix_ms;
        if sample == 0 {
            return Err(NativeOAuthError::Unavailable);
        }
        let mut state = State::default();
        let mut references = BTreeSet::new();
        if let Some(payload) = row.payload {
            if row.revision == 0 || payload.len() > MAX_SNAPSHOT_BYTES {
                return Err(NativeOAuthError::Unavailable);
            }
            let snapshot: Snapshot = serde_json::from_slice(&payload).map_err(unavailable)?;
            if snapshot.policy != self.policy
                || snapshot.clock > sample
                || snapshot.pending.len().saturating_add(snapshot.codes.len())
                    > self.config.limits.max_pending
                || snapshot.grants.len() > self.config.limits.max_grants
            {
                return Err(NativeOAuthError::Unavailable);
            }
            references = snapshot.references();
            if references.iter().any(|r| !valid_reference(r)) {
                return Err(NativeOAuthError::Unavailable);
            }
            let now = Instant::now();
            for (key, item) in snapshot.pending {
                let expires = deadline(sample, started, item.expires)?;
                if expires > now {
                    state.pending.insert(
                        key,
                        Pending {
                            request: item.request,
                            expires,
                        },
                    );
                }
            }
            for (key, item) in snapshot.codes {
                let expires = deadline(sample, started, item.expires)?;
                if expires > now {
                    let credentials = self.codec.decode(&item.subject, &item.reference)?;
                    state.codes.insert(
                        key,
                        Code {
                            request: item.request,
                            subject: item.subject,
                            credentials,
                            expires,
                        },
                    );
                }
            }
            for (key, item) in snapshot.grants {
                if item.spent_refresh_digests.len() > MAX_REFRESH_ROTATIONS
                    || item.access_expires > item.expires
                {
                    return Err(NativeOAuthError::Unavailable);
                }
                let expires = deadline(sample, started, item.expires)?;
                if expires > now {
                    let credentials = self.codec.decode(&item.subject, &item.reference)?;
                    state.grants.insert(
                        key,
                        Grant {
                            subject: item.subject,
                            client_id: item.client_id,
                            scopes: item.scopes,
                            credentials,
                            authorization_code_digest: item.authorization_code_digest,
                            access_digest: item.access_digest,
                            refresh_digest: item.refresh_digest,
                            spent_refresh_digests: item.spent_refresh_digests,
                            access_expires: deadline(sample, started, item.access_expires)?,
                            access_exp_unix: item.access_expires / 1000,
                            expires,
                        },
                    );
                }
            }
        } else if row.revision != 0 {
            return Err(NativeOAuthError::Unavailable);
        }
        Ok(Loaded {
            store: NativeOAuthStore {
                config: self.config.clone(),
                state: Mutex::new(state),
            },
            revision: row.revision,
            sample,
            started,
            references,
        })
    }

    fn reference(&self, subject: &str, credentials: &C) -> Result<Vec<u8>, NativeOAuthError> {
        let reference = self.codec.encode(subject, credentials)?;
        if !valid_reference(&reference) {
            return Err(NativeOAuthError::Unavailable);
        }
        Ok(reference)
    }

    fn snapshot(&self, loaded: &Loaded<C>) -> Result<Snapshot, NativeOAuthError> {
        let mut state = loaded.store.state.lock().map_err(unavailable)?;
        let now = Instant::now();
        state.prune(now);
        // Processing time can only shorten TTL. Coarse snapshots deliberately
        // trade some lifetime under contention for conservative expiration.
        let expiry = |instant| epoch_deadline(loaded.sample, now, instant);
        let mut snapshot = Snapshot {
            policy: self.policy.clone(),
            clock: loaded.sample,
            pending: HashMap::new(),
            codes: HashMap::new(),
            grants: HashMap::new(),
        };
        for (key, item) in &state.pending {
            snapshot.pending.insert(
                key.clone(),
                PendingRecord {
                    request: item.request.clone(),
                    expires: expiry(item.expires)?,
                },
            );
        }
        for (key, item) in &state.codes {
            snapshot.codes.insert(
                key.clone(),
                CodeRecord {
                    request: item.request.clone(),
                    subject: item.subject.clone(),
                    reference: self.reference(&item.subject, &item.credentials)?,
                    expires: expiry(item.expires)?,
                },
            );
        }
        for (key, item) in &state.grants {
            let expires = expiry(item.expires)?;
            snapshot.grants.insert(
                key.clone(),
                GrantRecord {
                    subject: item.subject.clone(),
                    client_id: item.client_id.clone(),
                    scopes: item.scopes.clone(),
                    reference: self.reference(&item.subject, &item.credentials)?,
                    authorization_code_digest: item.authorization_code_digest.clone(),
                    access_digest: item.access_digest.clone(),
                    refresh_digest: item.refresh_digest.clone(),
                    spent_refresh_digests: item.spent_refresh_digests.clone(),
                    access_expires: expiry(item.access_expires)?.min(expires),
                    expires,
                },
            );
        }
        Ok(snapshot)
    }

    async fn mutate<T: Send>(
        &self,
        operation: impl Fn(&NativeOAuthStore<C>) -> Result<T, NativeOAuthError> + Send + Sync,
    ) -> Result<(T, Duration), NativeOAuthError> {
        for _ in 0..MAX_ATTEMPTS {
            let loaded = self.load().await?;
            // An error may consume a code or revoke a replayed family.
            // Commit resulting state even if the operation rejects the request.
            let result = operation(&loaded.store);
            let snapshot = self.snapshot(&loaded)?;
            let retired = loaded
                .references
                .difference(&snapshot.references())
                .cloned()
                .collect();
            let payload = serde_json::to_vec(&snapshot).map_err(unavailable)?;
            if payload.len() > MAX_SNAPSHOT_BYTES {
                return Err(NativeOAuthError::Capacity);
            }
            if self
                .repository
                .commit(loaded.revision, payload, retired)
                .await?
            {
                return result.map(|value| (value, loaded.started.elapsed()));
            }
        }
        Err(NativeOAuthError::Unavailable)
    }

    fn pending(
        store: &NativeOAuthStore<C>,
        transaction: &str,
        consume: bool,
    ) -> Result<NativeAuthorizationRequest, NativeOAuthError> {
        if !valid_secret(transaction) {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let mut state = store.state.lock().map_err(unavailable)?;
        state.prune(Instant::now());
        let key = digest(transaction);
        if consume {
            state.pending.remove(&key).map(|item| item.request)
        } else {
            state.pending.get(&key).map(|item| item.request.clone())
        }
        .ok_or(NativeOAuthError::InvalidGrant)
    }

    fn conservative_response(
        (mut response, elapsed): (NativeTokenResponse, Duration),
    ) -> Result<NativeTokenResponse, NativeOAuthError> {
        response.expires_in = response
            .expires_in
            .saturating_sub(elapsed.as_secs().saturating_add(1));
        if response.expires_in == 0 {
            return Err(NativeOAuthError::InvalidGrant);
        }
        Ok(response)
    }
}

#[async_trait::async_trait]
impl<C: Send + Sync + 'static> LocalTokenVerifier for DurableNativeOAuthBackend<C> {
    fn claims_for_access_token(&self, _token: &str) -> Result<Value, AuthError> {
        Err(AuthError::InvalidToken)
    }

    async fn claims_for_access_token_async(&self, token: &str) -> Result<Value, AuthError> {
        let loaded = self.load().await.map_err(|_| AuthError::InvalidToken)?;
        loaded.store.claims_for_access_token(token)
    }
}

#[async_trait::async_trait]
impl<C: Send + Sync + 'static> NativeOAuthBackend<C> for DurableNativeOAuthBackend<C> {
    fn config(&self) -> &NativeOAuthConfig {
        &self.config
    }

    async fn begin(
        &self,
        request: NativeAuthorizationRequest,
    ) -> Result<SecretString, NativeOAuthError> {
        self.mutate(|store| store.begin(request.clone()))
            .await
            .map(|(value, _)| value)
    }

    async fn pending_request(
        &self,
        transaction: &str,
        consume: bool,
    ) -> Result<NativeAuthorizationRequest, NativeOAuthError> {
        if consume {
            self.mutate(|store| Self::pending(store, transaction, true))
                .await
                .map(|(value, _)| value)
        } else {
            let loaded = self.load().await?;
            Self::pending(&loaded.store, transaction, false)
        }
    }

    async fn complete(
        &self,
        transaction: &str,
        verified_subject: String,
        approved_scopes: &BTreeSet<String>,
        credentials: Arc<C>,
    ) -> Result<SecretString, NativeOAuthError> {
        self.reference(&verified_subject, &credentials)?;
        self.mutate(|store| {
            store.complete(
                transaction,
                verified_subject.clone(),
                approved_scopes,
                credentials.clone(),
            )
        })
        .await
        .map(|(value, _)| value)
    }

    async fn exchange_code(
        &self,
        client_id: &str,
        redirect_uri: &str,
        resource: &str,
        code: &str,
        verifier: &str,
    ) -> Result<NativeTokenResponse, NativeOAuthError> {
        Self::conservative_response(
            self.mutate(|store| {
                store.exchange_code(client_id, redirect_uri, resource, code, verifier)
            })
            .await?,
        )
    }

    async fn refresh(
        &self,
        client_id: &str,
        resource: &str,
        refresh_token: &str,
        scopes: Option<&BTreeSet<String>>,
    ) -> Result<NativeTokenResponse, NativeOAuthError> {
        Self::conservative_response(
            self.mutate(|store| store.refresh(client_id, resource, refresh_token, scopes))
                .await?,
        )
    }

    async fn revoke(&self, client_id: &str, token: &str) -> Result<(), NativeOAuthError> {
        self.mutate(|store| store.revoke(client_id, token))
            .await
            .map(|(value, _)| value)
    }

    async fn verified_grant(
        &self,
        token: &str,
    ) -> Result<NativeVerifiedGrant<C>, NativeOAuthError> {
        let loaded = self.load().await?;
        loaded.store.verified_grant(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    const RESOURCE: &str = "https://mcp.example/mcp";
    const CALLBACK: &str = "http://127.0.0.1:5555/callback";
    const VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    #[derive(Default)]
    struct RepoState {
        revision: u64,
        payload: Option<Vec<u8>>,
        retired: BTreeSet<Vec<u8>>,
    }

    // In-memory repository contract fixture, not actual durable storage.
    #[derive(Default)]
    struct Repo {
        state: Mutex<RepoState>,
        fail: AtomicBool,
        conflict: AtomicBool,
    }

    #[async_trait::async_trait]
    impl NativeStateRepository for Repo {
        async fn load(&self) -> Result<NativeStateRevision, NativeOAuthError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(NativeOAuthError::Unavailable);
            }
            let state = self.state.lock().unwrap();
            Ok(NativeStateRevision {
                revision: state.revision,
                database_unix_ms: u64::try_from(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_millis(),
                )
                .unwrap(),
                payload: state.payload.clone(),
            })
        }

        async fn commit(
            &self,
            revision: u64,
            payload: Vec<u8>,
            retired: Vec<Vec<u8>>,
        ) -> Result<bool, NativeOAuthError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(NativeOAuthError::Unavailable);
            }
            if self.conflict.swap(false, Ordering::SeqCst) {
                return Ok(false);
            }
            let mut state = self.state.lock().unwrap();
            if state.revision != revision {
                return Ok(false);
            }
            state.revision += 1;
            state.payload = Some(payload);
            state.retired.extend(retired);
            Ok(true)
        }
    }

    struct Codec;
    impl NativeCredentialCodec<String> for Codec {
        fn encode(&self, subject: &str, credential: &String) -> Result<Vec<u8>, NativeOAuthError> {
            if subject != credential {
                return Err(NativeOAuthError::InvalidGrant);
            }
            Ok(credential.as_bytes().to_vec())
        }
        fn decode(&self, subject: &str, reference: &[u8]) -> Result<Arc<String>, NativeOAuthError> {
            if subject.as_bytes() != reference {
                return Err(NativeOAuthError::InvalidGrant);
            }
            Ok(Arc::new(subject.to_owned()))
        }
    }

    fn scopes() -> BTreeSet<String> {
        BTreeSet::from(["ga4:read".to_owned()])
    }

    fn config() -> NativeOAuthConfig {
        NativeOAuthConfig {
            issuer: "https://mcp.example".into(),
            resource: RESOURCE.into(),
            clients: vec![NativePublicClient {
                client_id: "fixture".into(),
                redirect_uris: vec![CALLBACK.into()],
                scopes: scopes(),
            }],
            limits: NativeOAuthLimits {
                max_pending: 4,
                max_grants: 4,
                pending_ttl: Duration::from_secs(60),
                code_ttl: Duration::from_secs(30),
                access_ttl: Duration::from_secs(60),
                grant_ttl: Duration::from_secs(120),
            },
        }
    }

    fn backend(repo: Arc<Repo>) -> DurableNativeOAuthBackend<String> {
        DurableNativeOAuthBackend::new(config(), repo, Arc::new(Codec)).unwrap()
    }

    fn request() -> NativeAuthorizationRequest {
        NativeAuthorizationRequest {
            client_id: "fixture".into(),
            redirect_uri: CALLBACK.into(),
            resource: RESOURCE.into(),
            state: "fixture-state".into(),
            scopes: scopes(),
            s256_challenge: digest(VERIFIER),
        }
    }

    async fn code(
        first: &DurableNativeOAuthBackend<String>,
        second: &DurableNativeOAuthBackend<String>,
        subject: &str,
    ) -> String {
        let transaction = first.begin(request()).await.unwrap();
        let redirect = second
            .complete(
                transaction.expose_secret(),
                subject.into(),
                &scopes(),
                Arc::new(subject.to_owned()),
            )
            .await
            .unwrap();
        let url = Url::parse(redirect.expose_secret()).unwrap();
        url.query_pairs()
            .find(|(key, _)| key == "code")
            .unwrap()
            .1
            .into_owned()
    }

    #[tokio::test]
    async fn independent_backends_commit_rejected_attempts_and_retire_replayed_families() {
        let repo = Arc::new(Repo::default());
        let first = backend(repo.clone());
        let second = backend(repo.clone());
        repo.conflict.store(true, Ordering::SeqCst);
        let rejected = code(&first, &second, "first").await;
        assert!(first
            .exchange_code("fixture", CALLBACK, RESOURCE, &rejected, "bad")
            .await
            .is_err());
        assert!(second
            .exchange_code("fixture", CALLBACK, RESOURCE, &rejected, VERIFIER)
            .await
            .is_err());
        assert!(repo
            .state
            .lock()
            .unwrap()
            .retired
            .contains(b"first".as_slice()));

        let code = code(&first, &second, "second").await;
        let issued = second
            .exchange_code("fixture", CALLBACK, RESOURCE, &code, VERIFIER)
            .await
            .unwrap();
        drop(second);
        let replacement = backend(repo.clone());
        assert!(replacement
            .claims_for_access_token_async(issued.access_token.expose_secret())
            .await
            .is_ok());
        assert!(replacement
            .claims_for_access_token(issued.access_token.expose_secret())
            .is_err());
        let rotated = first
            .refresh(
                "fixture",
                RESOURCE,
                issued.refresh_token.expose_secret(),
                None,
            )
            .await
            .unwrap();
        assert!(replacement
            .verified_grant(issued.access_token.expose_secret())
            .await
            .is_err());
        assert!(replacement
            .refresh(
                "fixture",
                RESOURCE,
                issued.refresh_token.expose_secret(),
                None
            )
            .await
            .is_err());
        assert!(first
            .verified_grant(rotated.access_token.expose_secret())
            .await
            .is_err());
        assert!(repo
            .state
            .lock()
            .unwrap()
            .retired
            .contains(b"second".as_slice()));
    }

    #[tokio::test]
    async fn client_admission_is_shared_by_independent_backends() {
        let repo = Arc::new(Repo::default());
        let mut policy = config();
        policy.limits.max_pending = 5;
        let mut other = policy.clients[0].clone();
        other.client_id = "second".into();
        policy.clients.push(other);
        let first =
            DurableNativeOAuthBackend::new(policy.clone(), repo.clone(), Arc::new(Codec)).unwrap();
        let second =
            DurableNativeOAuthBackend::new(policy.clone(), repo.clone(), Arc::new(Codec)).unwrap();
        first.begin(request()).await.unwrap();
        second.begin(request()).await.unwrap();
        repo.conflict.store(true, Ordering::SeqCst);
        let (left, right) = tokio::join!(first.begin(request()), second.begin(request()));
        assert!(matches!(
            (left, right),
            (Ok(_), Err(NativeOAuthError::Capacity))
                | (Err(NativeOAuthError::Capacity), Ok(_))
        ));
        let mut legit = request();
        legit.client_id = "second".into();
        let pending = second.begin(legit.clone()).await.unwrap();
        drop(first);
        let replacement =
            DurableNativeOAuthBackend::new(policy, repo, Arc::new(Codec)).unwrap();
        assert!(matches!(
            replacement.begin(request()).await,
            Err(NativeOAuthError::Capacity)
        ));
        replacement.begin(legit.clone()).await.unwrap();
        assert!(matches!(
            replacement.begin(legit).await,
            Err(NativeOAuthError::Capacity)
        ));
        second
            .complete(
                pending.expose_secret(),
                "legit".into(),
                &scopes(),
                Arc::new("legit".into()),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn storage_loss_and_policy_mismatch_deny_without_local_fallback() {
        let repo = Arc::new(Repo::default());
        let first = backend(repo.clone());
        let code = code(&first, &first, "subject").await;
        let tokens = first
            .exchange_code("fixture", CALLBACK, RESOURCE, &code, VERIFIER)
            .await
            .unwrap();
        repo.fail.store(true, Ordering::SeqCst);
        assert!(first
            .claims_for_access_token_async(tokens.access_token.expose_secret())
            .await
            .is_err());
        assert!(first
            .revoke("fixture", tokens.access_token.expose_secret())
            .await
            .is_err());
        repo.fail.store(false, Ordering::SeqCst);
        let mut changed = config();
        changed.limits.max_pending = 2;
        let different =
            DurableNativeOAuthBackend::new(changed, repo.clone(), Arc::new(Codec)).unwrap();
        assert!(different
            .verified_grant(tokens.access_token.expose_secret())
            .await
            .is_err());
        first
            .revoke("fixture", tokens.access_token.expose_secret())
            .await
            .unwrap();
        assert!(backend(repo.clone())
            .verified_grant(tokens.access_token.expose_secret())
            .await
            .is_err());
        assert!(repo
            .state
            .lock()
            .unwrap()
            .retired
            .contains(b"subject".as_slice()));
    }
}
