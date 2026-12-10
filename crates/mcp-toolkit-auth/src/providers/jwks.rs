//! JWKS Key Management and Caching
//!
//! Handles fetching, caching, and rotation of JSON Web Key Sets (JWKS) for OIDC
//! token validation.
//!
//! ## Rationale
//! Centralizes key management to reduce external network traffic while maintaining
//! security through periodic key rotation and cache invalidation.
//!
//! ## Security Boundaries
//! * **Size Limiting**: Enforces strict payload size limits on JWKS fetches.
//! * **Algorithm Restriction**: Restricts allowed signing algorithms to secure primitives.
//! * **Jitter**: Introduces jitter to cache expiration to prevent synchronized re-fetches.
//! * **Fail-Closed**: Re-fetches keys on unknown `kid` after a short miss cooldown.
//!
//! ## References
//! * [RFC 7517] JSON Web Key (JWK).
//! * [OpenID Connect Discovery 1.0] JWKS endpoint specification.

use std::sync::RwLock;
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{JwkSet, PublicKeyUse};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use reqwest::Client;
use serde_json::Value;

use crate::claims::{auth_error_from_jwt, required_claims};
use crate::providers::read_body_limited;
use crate::{AuthError, Authenticator};

const JWKS_MAX_BYTES: usize = 1024 * 1024;
const JWKS_KID_MISS_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

/// Cache for JWKS provider keys, facilitating efficient validation.
#[derive(Debug)]
pub(crate) struct JwksCache {
    pub(crate) url: String,
    ttl: Duration,
    state: RwLock<JwksState>,
    // Use tokio::sync::Mutex because we hold this guard across an .await point.
    refresh_lock: tokio::sync::Mutex<()>,
    client: Client,
}

#[derive(Debug, Clone)]
struct JwksState {
    fetched_at: Option<Instant>,
    set: Option<JwkSet>,
    next_refresh_at: Option<Instant>,
}

impl JwksCache {
    /// Initializes a new `JwksCache`.
    pub(crate) fn new(url: String, ttl: Duration) -> Self {
        Self {
            url,
            ttl,
            state: RwLock::new(JwksState {
                fetched_at: None,
                set: None,
                next_refresh_at: None,
            }),
            refresh_lock: tokio::sync::Mutex::new(()),
            client: Client::new(),
        }
    }

    /// Retrieves the JWKS, using cached keys if valid.
    ///
    /// # Errors
    /// * Returns `AuthError::Generic` if fetching or parsing keys fails.
    pub(crate) async fn get(&self) -> Result<JwkSet, AuthError> {
        let now = Instant::now();
        {
            let state = self.state.read().map_err(|_| AuthError::Generic {
                message: "JWKS lock poisoned".to_string(),
                status_code: 500,
                code: None,
                reason: None,
            })?;

            if let Some(set) = &state.set {
                if let Some(refresh_at) = state.next_refresh_at {
                    if now < refresh_at {
                        return Ok(set.clone());
                    }
                }
            }
        }

        let _guard = self.refresh_lock.lock().await;

        {
            let state = self.state.read().map_err(|_| AuthError::Generic {
                message: "JWKS lock poisoned".to_string(),
                status_code: 500,
                code: None,
                reason: None,
            })?;

            if let Some(set) = &state.set {
                if let Some(refresh_at) = state.next_refresh_at {
                    if now < refresh_at {
                        return Ok(set.clone());
                    }
                }
            }
        }

        let result = self.fetch_and_store().await;
        result
    }

    async fn refresh_on_kid_miss(&self) -> Result<JwkSet, AuthError> {
        if let Some(set) = self.cached_set_within_kid_miss_cooldown(Instant::now())? {
            return Ok(set);
        }

        let _guard = self.refresh_lock.lock().await;
        if let Some(set) = self.cached_set_within_kid_miss_cooldown(Instant::now())? {
            return Ok(set);
        }
        let result = self.fetch_and_store().await;
        result
    }

    fn cached_set_within_kid_miss_cooldown(
        &self,
        now: Instant,
    ) -> Result<Option<JwkSet>, AuthError> {
        let cooldown = self.ttl.min(JWKS_KID_MISS_REFRESH_COOLDOWN);
        if cooldown.is_zero() {
            return Ok(None);
        }
        let state = self.state.read().map_err(|_| AuthError::Generic {
            message: "JWKS lock poisoned".to_string(),
            status_code: 500,
            code: None,
            reason: None,
        })?;
        match (&state.set, state.fetched_at) {
            (Some(set), Some(fetched_at)) => {
                let age = now.checked_duration_since(fetched_at).unwrap_or_default();
                if age < cooldown {
                    Ok(Some(set.clone()))
                } else {
                    Ok(None)
                }
            }
            _ => Ok(None),
        }
    }

    async fn fetch_and_store(&self) -> Result<JwkSet, AuthError> {
        let now = Instant::now();
        let set = self.fetch_jwks().await?;

        let jitter_range = self.ttl.as_secs_f64() * 0.1;
        let jitter = (rand::random::<f64>() - 0.5) * jitter_range;
        let jittered_ttl = Duration::from_secs_f64(self.ttl.as_secs_f64() + jitter);

        {
            let mut state = self.state.write().map_err(|_| AuthError::Generic {
                message: "JWKS lock poisoned".to_string(),
                status_code: 500,
                code: None,
                reason: None,
            })?;
            state.set = Some(set.clone());
            state.fetched_at = Some(now);
            state.next_refresh_at = Some(now + jittered_ttl);
        }

        Ok(set)
    }

    async fn fetch_jwks(&self) -> Result<JwkSet, AuthError> {
        let response = self
            .client
            .get(&self.url)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|_| AuthError::Generic {
                message: "JWKS provider unavailable".to_string(),
                status_code: 503,
                code: None,
                reason: Some("jwks_fetch_failed"),
            })?;

        if !response.status().is_success() {
            if response.status().is_server_error() {
                return Err(AuthError::Generic {
                    message: "JWKS provider unavailable".to_string(),
                    status_code: 503,
                    code: None,
                    reason: Some("jwks_fetch_failed"),
                });
            }
            return Err(AuthError::Generic {
                message: format!("JWKS fetch failed with status {}", response.status()),
                status_code: 500,
                code: None,
                reason: None,
            });
        }

        let is_json = response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(is_json_content_type)
            .unwrap_or(false);

        if !is_json {
            return Err(AuthError::Generic {
                message: "JWKS response was not JSON".to_string(),
                status_code: 502,
                code: None,
                reason: None,
            });
        }

        if response.content_length().unwrap_or(0) > JWKS_MAX_BYTES as u64 {
            return Err(AuthError::Generic {
                message: "JWKS response too large".to_string(),
                status_code: 502,
                code: None,
                reason: None,
            });
        }

        let body = read_body_limited(response, JWKS_MAX_BYTES, "JWKS").await?;
        let set: JwkSet = serde_json::from_slice(&body).map_err(|e| AuthError::Generic {
            message: format!("Failed to parse JWKS: {e}"),
            status_code: 500,
            code: None,
            reason: None,
        })?;

        Ok(set)
    }
}

fn is_json_content_type(value: &str) -> bool {
    let media_type = value
        .split(';')
        .next()
        .map(str::trim)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if media_type == "application/json" {
        return true;
    }
    let Some((_, subtype)) = media_type.rsplit_once('/') else {
        return false;
    };
    subtype.ends_with("+json")
}

impl Authenticator {
    /// Validates a JWT bearer token against current JWKS.
    ///
    /// # Errors
    /// * Returns `AuthError` if the token is invalid, uses an unsupported algorithm,
    ///   fails signature verification, or if the `kid` is missing or unknown.
    ///
    /// # Security
    /// * **Algorithm Enforcement**: Restricts signing algorithms to secure variants.
    /// * **Kid Re-fetch**: Refreshes JWKS for unknown `kid` values after a short cooldown,
    ///   preserving key-rotation resilience without unbounded provider traffic.
    pub(crate) async fn decode_with_jwks(&self, token: &str) -> Result<Value, AuthError> {
        let mut jwks = match (&self.preheld_jwks, &self.jwks_cache) {
            (Some(source), None) => source.current_keys()?,
            (None, Some(cache)) => cache.get().await?,
            _ => {
                return Err(AuthError::ConfigError(
                    "JWKS source not configured uniquely.".into(),
                ));
            }
        };

        let header = decode_header(token).map_err(auth_error_from_jwt)?;
        let kid = header
            .kid
            .ok_or_else(|| AuthError::new("Invalid bearer token.").with_reason("missing_kid"))?;

        if !jwks
            .keys
            .iter()
            .any(|key| key.common.key_id.as_deref() == Some(kid.as_str()))
        {
            if let (None, Some(cache)) = (&self.preheld_jwks, &self.jwks_cache) {
                jwks = cache.refresh_on_kid_miss().await?;
            }
        }

        let jwk = jwks
            .keys
            .iter()
            .find(|key| key.common.key_id.as_deref() == Some(kid.as_str()))
            .ok_or_else(|| AuthError::new("Invalid bearer token.").with_reason("kid_not_found"))?;

        if let Some(key_use) = &jwk.common.public_key_use {
            if !matches!(key_use, PublicKeyUse::Signature) {
                return Err(AuthError::new("Invalid bearer token.").with_reason("invalid_key_use"));
            }
        }

        let decoding_key = DecodingKey::from_jwk(jwk)
            .map_err(|_| AuthError::new("Invalid bearer token.").with_reason("invalid_key"))?;
        let allowed_alg = match header.alg {
            Algorithm::RS256 | Algorithm::RS512 | Algorithm::ES256 | Algorithm::ES384 => header.alg,
            _ => {
                return Err(
                    AuthError::new("Invalid bearer token.").with_reason("invalid_algorithm")
                );
            }
        };
        let mut validation = Validation::new(allowed_alg);
        validation.algorithms = vec![allowed_alg];
        if let Some(issuer) = &self.config.issuer {
            validation.set_issuer(std::slice::from_ref(issuer));
        }
        if let Some(audience) = &self.config.audience {
            validation.set_audience(std::slice::from_ref(audience));
        }
        validation.required_spec_claims = required_claims();
        validation.leeway = self.config.clock_skew_s as u64;
        validation.validate_nbf = true;

        let claims = decode::<Value>(token, &decoding_key, &validation)
            .map(|data| data.claims)
            .map_err(auth_error_from_jwt)?;
        if let Some(source) = &self.preheld_jwks {
            source.ensure_current()?;
        }
        Ok(claims)
    }
}

/// Verify upstream OIDC code exchanges using operator-pinned issuer, client ID,
/// JWKS endpoint and RS256. This is separate from inbound MCP bearer validation.
///
/// JWKS must be obtained from trusted provider configuration, never from the
/// token or a callback parameter. Only a single intended audience is accepted.
pub struct OidcIdentityVerifier {
    issuer: String,
    client_id: String,
    keys: JwksCache,
}

/// An upstream exchange whose ID token has passed cryptographic and
/// transaction-binding checks. This does not confer downstream MCP consent.
pub struct VerifiedOidcExchange {
    issuer: String,
    subject: String,
    tokens: crate::upstream_oauth::OAuthTokenSet,
    exchange_started_at: Option<Instant>,
}

impl std::fmt::Debug for VerifiedOidcExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedOidcExchange")
            .finish_non_exhaustive()
    }
}

impl VerifiedOidcExchange {
    /// Return the stable provider identity (issuer, subject), not email.
    pub fn identity(&self) -> (&str, &str) {
        (&self.issuer, &self.subject)
    }

    /// Return the monotonic start of the toolkit-owned provider exchange.
    ///
    /// Browser routes preserve this timestamp through signature verification
    /// and explicit consent. Direct calls to `OidcIdentityVerifier::verify`
    /// have no observed exchange start and return `None`.
    ///
    /// # Security
    /// Bound provider token lifetimes from this instant, not the later time
    /// at which consent or identity verification completes. Do not persist
    /// this process-local clock value across restarts.
    pub fn exchange_started_at(&self) -> Option<Instant> {
        self.exchange_started_at
    }

    /// Consume the verified exchange and return identity and provider tokens.
    ///
    /// Keep the credentials separate from downstream MCP access tokens.
    pub fn into_parts(self) -> (String, String, crate::upstream_oauth::OAuthTokenSet) {
        (self.issuer, self.subject, self.tokens)
    }
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum OidcAudience {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(serde::Deserialize)]
struct OidcIdentityClaims {
    iss: String,
    sub: String,
    aud: OidcAudience,
    exp: u64,
    iat: u64,
    nonce: String,
    #[serde(default, deserialize_with = "present_string")]
    azp: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    at_hash: Option<String>,
}

fn present_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    <String as serde::Deserialize>::deserialize(deserializer).map(Some)
}

impl OidcIdentityVerifier {
    /// Construct an RS256 verifier with trusted HTTPS endpoints.
    ///
    /// # Errors
    /// Rejects invalid endpoint configuration or HTTP client construction.
    /// # Security
    /// Never follows JWKS redirects. The cache is dedicated to this issuer
    /// and client, with bounded responses and key-miss refresh cooldown.
    pub fn new(issuer: &str, client_id: &str, jwks_uri: &str) -> Result<Self, AuthError> {
        for endpoint in [issuer, jwks_uri] {
            let url = reqwest::Url::parse(endpoint)
                .map_err(|_| AuthError::ConfigError("Invalid OIDC endpoint".to_owned()))?;
            if url.scheme() != "https"
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || endpoint.trim() != endpoint
            {
                return Err(AuthError::ConfigError("Invalid OIDC endpoint".to_owned()));
            }
        }
        if client_id.trim().is_empty() || client_id.trim() != client_id {
            return Err(AuthError::ConfigError("Invalid OIDC client ID".to_owned()));
        }
        let mut keys = JwksCache::new(jwks_uri.to_owned(), Duration::from_secs(300));
        keys.client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| AuthError::ConfigError("OIDC JWKS client unavailable".to_owned()))?;
        Ok(Self {
            issuer: issuer.to_owned(),
            client_id: client_id.to_owned(),
            keys,
        })
    }

    // Seed only the test cache, never an alternate production verification path.
    #[cfg(test)]
    pub(crate) fn signed_browser_fixture(issuer: &str, client_id: &str) -> Self {
        let verifier = Self::new(issuer, client_id, "https://provider.example/jwks")
            .expect("fixture verifier");
        let set = serde_json::from_value(serde_json::json!({
            "keys": [{
                "kty": "RSA", "kid": "fixture", "alg": "RS256", "use": "sig",
                "key_ops": ["verify"], "e": "AQAB",
                "n": "24sqikj7SunYCb8QIDeo_a3WzLzUBzMpXQpgcIdB4S8MK77dfUnvVjysbbpwJ7-1rMf3tATt3OlUrEKrktPyNpV8zu7GpAl2SCLCZ8arucVt1nzBv7zbluz2xNOCN3flQyQno0ZnLiVYC_yNiqFL72tG0b3aK8HYmjYOak0-Uui_d5lRczyxN85qz0lpsJspdw6SiuymYoFnzJbg5pOJxv60oIRgaiXX2q4ASXG3MfOd-OUnvGum4NR45PuzaBtSUUo8KL8oe1fCH0qTumSvFE2tDmRK1M1GNQWJfVjvniMy2sAPkXaRN4EiRFpOG_AhiNB5johBm95ellvloCUSEw"
            }]
        }))
        .expect("fixture JWKS");
        let now = Instant::now();
        *verifier.keys.state.write().expect("fixture cache") = JwksState {
            fetched_at: Some(now),
            set: Some(set),
            next_refresh_at: Some(now + Duration::from_secs(300)),
        };
        verifier
    }

    #[cfg(test)]
    pub(crate) fn sign_browser_fixture(issuer: &str, client_id: &str, nonce: &str) -> String {
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        use base64::Engine;
        use jsonwebtoken::{encode, EncodingKey, Header};
        use sha2::{Digest, Sha256};
        use std::time::{SystemTime, UNIX_EPOCH};

        let pem = STANDARD
            .decode(tests::OIDC_RSA_FIXTURE)
            .expect("fixture PEM");
        let signing = EncodingKey::from_rsa_pem(&pem).expect("fixture signing key");
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("fixture".to_owned());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("fixture clock")
            .as_secs();
        let hash = Sha256::digest(b"offline-fixture-token");
        encode(
            &header,
            &serde_json::json!({
                "iss": issuer, "aud": client_id, "sub": "signed-fixture-subject",
                "nonce": nonce, "iat": now, "exp": now + 120,
                "at_hash": URL_SAFE_NO_PAD.encode(&hash[..16])
            }),
            &signing,
        )
        .expect("sign fixture")
    }

    /// Consume the exact code exchange and verify its signed identity token.
    ///
    /// # Errors
    /// Rejects invalid signatures, claims, nonce or access-token binding;
    /// unavailable keys also fail closed. No credentials are returned on error.
    /// # Security
    /// RS256 is pinned, issuer and audience must match exactly, and ID tokens
    /// must have been issued within ten minutes (30 seconds future tolerance).
    /// The optional OIDC at_hash is verified against this exchange's access
    /// token. No raw tokens, nonce or subject are emitted in errors.
    pub async fn verify(
        &self,
        exchange: crate::upstream_oauth::UnverifiedOidcExchange,
    ) -> Result<VerifiedOidcExchange, AuthError> {
        self.verify_inner(exchange, None).await
    }

    // Only the toolkit-owned exchange path can supply an observed start.
    pub(crate) async fn verify_with_exchange_start(
        &self,
        exchange: crate::upstream_oauth::UnverifiedOidcExchange,
        exchange_started_at: Instant,
    ) -> Result<VerifiedOidcExchange, AuthError> {
        if exchange_started_at > Instant::now() {
            return Err(AuthError::InvalidToken);
        }
        self.verify_inner(exchange, Some(exchange_started_at)).await
    }

    async fn verify_inner(
        &self,
        exchange: crate::upstream_oauth::UnverifiedOidcExchange,
        exchange_started_at: Option<Instant>,
    ) -> Result<VerifiedOidcExchange, AuthError> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use jsonwebtoken::jwk::{KeyAlgorithm, KeyOperations};
        use sha2::{Digest, Sha256};
        use std::time::{SystemTime, UNIX_EPOCH};

        let compact = exchange.id_token.expose_secret();
        if compact.is_empty() || compact.len() > 32 * 1024 || exchange.expected_nonce.is_empty() {
            return Err(AuthError::InvalidToken);
        }
        let header = decode_header(compact).map_err(|_| AuthError::InvalidToken)?;
        if header.alg != Algorithm::RS256
            || header
                .typ
                .as_deref()
                .is_some_and(|typ| !typ.eq_ignore_ascii_case("JWT"))
        {
            return Err(AuthError::InvalidToken);
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|kid| !kid.is_empty() && kid.len() <= 256)
            .ok_or(AuthError::InvalidToken)?;
        let mut keys = self.keys.get().await?;
        if !keys
            .keys
            .iter()
            .any(|key| key.common.key_id.as_deref() == Some(kid))
        {
            keys = self.keys.refresh_on_kid_miss().await?;
        }
        let mut matching = keys
            .keys
            .iter()
            .filter(|key| key.common.key_id.as_deref() == Some(kid));
        let jwk = matching.next().ok_or(AuthError::InvalidToken)?;
        if matching.next().is_some()
            || jwk
                .common
                .public_key_use
                .as_ref()
                .is_some_and(|usage| !matches!(usage, PublicKeyUse::Signature))
            || jwk
                .common
                .key_algorithm
                .as_ref()
                .is_some_and(|alg| *alg != KeyAlgorithm::RS256)
            || jwk
                .common
                .key_operations
                .as_ref()
                .is_some_and(|ops| !ops.contains(&KeyOperations::Verify))
        {
            return Err(AuthError::InvalidToken);
        }
        let key = DecodingKey::from_jwk(jwk).map_err(|_| AuthError::InvalidToken)?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.client_id]);
        validation.required_spec_claims = required_claims();
        validation.validate_nbf = true;
        validation.leeway = 0;
        let claims = decode::<OidcIdentityClaims>(compact, &key, &validation)
            .map_err(|_| AuthError::InvalidToken)?
            .claims;
        let correct_audience = match &claims.aud {
            OidcAudience::Single(aud) => aud == &self.client_id,
            OidcAudience::Multiple(aud) => aud.as_slice() == [self.client_id.as_str()],
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthError::InvalidToken)?
            .as_secs();
        if claims.iss != self.issuer
            || !correct_audience
            || claims.sub.is_empty()
            || claims.sub.len() > 255
            || !claims.sub.is_ascii()
            || claims.sub.trim() != claims.sub
            || claims.sub.bytes().any(|byte| byte.is_ascii_control())
            || claims.nonce != exchange.expected_nonce.expose_secret()
            || claims.iat > now.saturating_add(30)
            || now.saturating_sub(claims.iat) > 600
            || claims.iat >= claims.exp
            || claims.exp <= now
            || claims
                .azp
                .as_ref()
                .is_some_and(|azp| azp != &self.client_id)
        {
            return Err(AuthError::InvalidToken);
        }
        let access = exchange
            .tokens
            .access_token
            .as_ref()
            .filter(|token| !token.is_empty())
            .ok_or(AuthError::InvalidToken)?;
        if let Some(at_hash) = claims.at_hash {
            let digest = Sha256::digest(access.expose_secret().as_bytes());
            if at_hash != URL_SAFE_NO_PAD.encode(&digest[..16]) {
                return Err(AuthError::InvalidToken);
            }
        }
        Ok(VerifiedOidcExchange {
            issuer: claims.iss,
            subject: claims.sub,
            tokens: exchange.tokens,
            exchange_started_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{is_json_content_type, JwksCache, JwksState, JWKS_KID_MISS_REFRESH_COOLDOWN};
    use crate::AuthError;
    use jsonwebtoken::jwk::{
        AlgorithmParameters, CommonParameters, Jwk, JwkSet, RSAKeyParameters, RSAKeyType,
    };
    use std::time::{Duration, Instant};
    use tokio::io::AsyncWriteExt;

    fn assert_jwks_provider_unavailable(error: AuthError) {
        match error {
            AuthError::Generic {
                message,
                status_code,
                code,
                reason,
            } => {
                assert_eq!(message, "JWKS provider unavailable");
                assert_eq!(status_code, 503);
                assert_eq!(code, None);
                assert_eq!(reason, Some("jwks_fetch_failed"));
            }
            other => panic!("expected a JWKS provider dependency error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn preheld_jwks_stock_authentication_has_no_network_fallback() {
        use crate::{AuthConfig, AuthMode, Authenticator, PreheldJwks};
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        use jsonwebtoken::{encode, EncodingKey, Header};
        use serde_json::json;
        use sha2::{Digest, Sha256};
        use std::{
            net::TcpListener,
            sync::Arc,
            time::{SystemTime, UNIX_EPOCH},
        };

        // A loopback trap detects any ordinary JWKS HTTP fallback. The key
        // material and signer already belong to this module's synthetic fixture.
        let trap = TcpListener::bind("127.0.0.1:0").unwrap();
        trap.set_nonblocking(true).unwrap();
        let issuer = format!("https://{}/realms/fixture", trap.local_addr().unwrap());
        let jwks_url = format!("{issuer}/protocol/openid-connect/certs");
        let audience = "https://fixture.example/mcp";
        let keyset = serde_json::to_vec(&json!({"keys":[{
            "kid":"fixture","kty":"RSA","use":"sig","alg":"RS256","e":"AQAB",
            "n":"24sqikj7SunYCb8QIDeo_a3WzLzUBzMpXQpgcIdB4S8MK77dfUnvVjysbbpwJ7-1rMf3tATt3OlUrEKrktPyNpV8zu7GpAl2SCLCZ8arucVt1nzBv7zbluz2xNOCN3flQyQno0ZnLiVYC_yNiqFL72tG0b3aK8HYmjYOak0-Uui_d5lRczyxN85qz0lpsJspdw6SiuymYoFnzJbg5pOJxv60oIRgaiXX2q4ASXG3MfOd-OUnvGum4NR45PuzaBtSUUo8KL8oe1fCH0qTumSvFE2tDmRK1M1GNQWJfVjvniMy2sAPkXaRN4EiRFpOG_AhiNB5johBm95ellvloCUSEw"
        }]})).unwrap();
        let sha: [u8; 32] = Sha256::digest(&keyset).into();
        let source = Arc::new(
            PreheldJwks::from_verified_publication(
                &issuer,
                audience,
                &jwks_url,
                "noosphere",
                &keyset,
                sha,
                Instant::now(),
            )
            .unwrap(),
        );
        let config = || AuthConfig {
            mode: AuthMode::Jwks,
            strict_oauth: true,
            issuer: Some(issuer.clone()),
            audience: Some(audience.into()),
            jwks_url: Some(jwks_url.clone()),
            required_scopes: vec!["noosphere".into()],
            actor_claim: "sub".into(),
            clock_skew_s: 0.0,
            ..AuthConfig::default()
        };
        let mut bad_config = config();
        bad_config.audience = Some("https://foreign.example/mcp".into());
        assert!(Authenticator::new_with_preheld_jwks(bad_config, source.clone()).is_err());
        let mut bad_config = config();
        bad_config.introspection_url = Some("https://foreign.example/token".into());
        assert!(Authenticator::new_with_preheld_jwks(bad_config, source.clone()).is_err());
        let mut bad_config = config();
        bad_config.strict_oauth = false;
        assert!(Authenticator::new_with_preheld_jwks(bad_config, source.clone()).is_err());
        assert!(PreheldJwks::from_verified_publication(
            &issuer,
            audience,
            &jwks_url,
            "noosphere",
            &keyset,
            sha,
            Instant::now() - Duration::from_secs(90)
        )
        .is_err());
        assert!(PreheldJwks::from_verified_publication(
            &issuer,
            audience,
            &jwks_url,
            "noosphere",
            &keyset,
            [0; 32],
            Instant::now()
        )
        .is_err());

        let auth = Authenticator::new_with_preheld_jwks(config(), source.clone()).unwrap();
        let pem = STANDARD.decode(OIDC_RSA_FIXTURE).unwrap();
        let sign = EncodingKey::from_rsa_pem(&pem).unwrap();
        let token = |claims: &serde_json::Value, kid: &str| {
            let mut header = Header::new(jsonwebtoken::Algorithm::RS256);
            header.kid = Some(kid.into());
            encode(&header, claims, &sign).unwrap()
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = json!({"iss":issuer,"aud":audience,"sub":"independent-fixture-reader",
            "iat":now,"nbf":now-1,"exp":now+120,"scope":"noosphere","jti":"fixture-unique"});
        let good = token(&claims, "fixture");
        assert!(auth
            .authenticate_token(&http::HeaderMap::new(), &good)
            .await
            .is_ok());
        for (field, wrong) in [
            ("iss", json!("https://foreign.example/realms/fixture")),
            ("aud", json!("https://foreign.example/mcp")),
            ("sub", json!("")),
            ("scope", json!("unrelated")),
            ("exp", json!(now - 1)),
            ("nbf", json!(now + 60)),
        ] {
            let mut invalid = claims.clone();
            invalid[field] = wrong;
            assert!(
                auth.authenticate_token(&http::HeaderMap::new(), &token(&invalid, "fixture"))
                    .await
                    .is_err(),
                "{field}"
            );
        }
        assert!(auth
            .authenticate_token(&http::HeaderMap::new(), &token(&claims, "unseen-kid"))
            .await
            .is_err());
        let (prefix, signature) = good.rsplit_once('.').unwrap();
        let first = if signature.starts_with('A') { 'B' } else { 'A' };
        let corrupt = format!("{prefix}.{first}{}", &signature[1..]);
        assert!(auth
            .authenticate_token(&http::HeaderMap::new(), &corrupt)
            .await
            .is_err());
        assert!(auth
            .test_preheld_retirement_at_issuance(&good)
            .await
            .is_err());
        assert!(auth
            .authenticate_token(&http::HeaderMap::new(), &good)
            .await
            .is_err());
        assert_eq!(
            trap.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    fn test_jwks(kid: &str) -> JwkSet {
        JwkSet {
            keys: vec![Jwk {
                common: CommonParameters {
                    key_id: Some(kid.to_string()),
                    ..Default::default()
                },
                algorithm: AlgorithmParameters::RSA(RSAKeyParameters {
                    key_type: RSAKeyType::RSA,
                    n: "sXch0gYf".to_string(),
                    e: "AQAB".to_string(),
                }),
            }],
        }
    }

    // Disposable, locally generated RSA signing fixture; never used outside tests.
    pub(super) const OIDC_RSA_FIXTURE: &str = "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JSUV2UUlCQURBTkJna3Foa2lHOXcwQkFRRUZBQVNDQktjd2dnU2pBZ0VBQW9JQkFRRGJpeXFLU1B0SzZkZ0oKdnhBZ042ajlyZGJNdk5RSE15bGRDbUJ3aDBIaEx3d3J2dDE5U2U5V1BLeHR1bkFudjdXc3gvZTBCTzNjNlZTcwpRcXVTMC9JMmxYek83c2FrQ1haSUlzSm54cXU1eFczV2ZNRy92TnVXN1BiRTA0STNkK1ZESkNlalJtY3VKVmdMCi9JMktvVXZ2YTBiUnZkb3J3ZGlhTmc1cVRUNVM2TDkzbVZGelBMRTN6bXJQU1dtd215bDNEcEtLN0taaWdXZk0KbHVEbWs0bkcvclNnaEdCcUpkZmFyZ0JKY2JjeDg1MzQ1U2U4YTZiZzFIamsrN05vRzFKUlNqd292eWg3VjhJZgpTcE82Wks4VVRhME9aRXJVelVZMUJZbDlXTytlSXpMYXdBK1JkcEUzZ1NKRVdrNGI4Q0dJMEhtT2lFR2IzbDZXClcrV2dKUklUQWdNQkFBRUNnZ0VBSWw3bnZUZzVkZkY2a1RxNGdoVmt0TGtiWGZpWlhlVXh3OFN2bmlrTUh5a2kKblNpbnByUHdCSTdCZjA1SEVtOVk0eUROVkFGMDRjeDZlcHVDSHAyNjdRdTdPMFJnNmVaOHFPOTBMYjRKNkM2KwpDRUhiZ3JLYVV2SEI4bStiUFNiZFNDL1NzQ1VDQmY5SHM3SUplM0RPekJWVFJERkJCTyszV0VhVlBDbUtxU2VkCkRXQ3VodHdTSDNLWWgvQUlFY29zZDQ4YjYvamROVFVvS3lORTdEVTZJS0V6YjlFQ2xrSW9YUDc3dTdVWjN2OHMKbzZUeE5SZDFjSkZDM2NNcUJzSnZnNndCZWNxRlBlc2UvUkIza0VFWnkzYjJBU2NmRkV0SlVpT01jampHcUhKaQowUDMzc0N4Tlg1M09SWGlQNlZYR3NqNy9UNkFCSkRKSVEwM3BkYStwNVFLQmdRRDhlYUJ1RnN5S3c0eEFPV2puCkJNZkpsYnJiNk5mQ1RSc041NlQxSlpwdDFqamhXc01zVEpSdHRUTWpjcEU1My9lRjNvYW5KWVZmTjBHQnlEbXMKc0Rrb1VYR3pqOWJxQTJzUU5SWnNnWEUzTlJ0akhSQWtLcGVKSkhrYjZRMlYxUUg4YXg2bnZuSVNqUmdQbFNKdAp3cStDLzlTQjNQUGVlL0RWT3pFa3YyRXkxd0tCZ1FEZW05YTdsN0NXRkdWZFBrR2VkMzFGWVhiajlGQUEzTlROCnF0TFNneTIwbkM5dnZCZ0RvaWk4QXJDVm51VTluMWJ2MVNwNGtqRXdvTURMR1RLUFZhQytqLzJaTzJ1cTdtNmYKNy9LYnQzZjI1QkoxNjM3UnpRREtPVk5mSW1FNk1UdGhLTHp1SUlwRmxxUUd2ek1FbmdaWWc1eGUvY2kvamVpMQpwbW9ZMmk3dkpRS0JnRUZMWHo4NWJEcXk2Zkd1SjBBZnoxK0Y5cVpxNkduYXNSVitnLzNXZE1MVk5TNnEzM0QwCmVTcUtReWgydDdKRkJ1bTdMQTNNT1Zydm1tUnJHT2RkUjlyeWZUcFlCOWZMZklQYmh1b1c2K1hBT1UzL3RTMzEKU2UxdzNsVm1oMW5wbGJMbkxTMXFwbXUveTZvMEFveHFYaU85OEFLSjF4UUI3NzNscWdiNzY3SlBBb0dCQUtibgpMd1B0d3A5ejRXQWMyblFtNE16Uk82UEVQT3U0cHZFaEgvcG9FaSsxWHJlbXpsYURFWW1OZHJwbnJUY2JyY0lhCkVFTGdVWE5GUStmREY2NXlKQmhjdTJaVkwrK3ozMHVaUzB4SExmSDFwSVczTUptNjI5bkRTMmdyemJ3a3g0R2MKV3JNcndLQldSdHNzSmVOVFhDeW5XT203Mi9VTFFDeFovbmh0dGZ6bEFvR0FOM3pSamMxakM1SDNDNWdzWEdpOQplOVdoM29yTjQrYjNkSXNibnRKTDhZUTloWFFSMms2SkxpQUdSQ055RWVDRFZER0xFL211V0RWd2p3blB4TDN1CkI5anllRnV4cEZUWDhVNk5TLy9TZUx0WGt0U3prOVIxOGZBSnVrVG8xbUJYNWdWb3ZOZXVPbHVsd0UxMmpoZlkKTWxVZzVYbzJEK1Y2eG44RjFpL0d1OTQ9Ci0tLS0tRU5EIFBSSVZBVEUgS0VZLS0tLS0K";

    #[tokio::test]
    async fn oidc_verification_binds_signed_identity_to_exchange() {
        use crate::upstream_oauth::{OAuthTokenSet, SecretString, UnverifiedOidcExchange};
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        use base64::Engine;
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        use serde_json::json;
        use sha2::{Digest, Sha256};
        use std::time::{SystemTime, UNIX_EPOCH};

        let verifier = super::OidcIdentityVerifier::new(
            "https://issuer.example",
            "fixture-client",
            "https://issuer.example/jwks",
        )
        .expect("trusted OIDC configuration");
        let jwks = serde_json::from_value(json!({
            "keys": [{
                "kty": "RSA", "kid": "fixture", "alg": "RS256", "use": "sig",
                "key_ops": ["verify"], "e": "AQAB",
                "n": "24sqikj7SunYCb8QIDeo_a3WzLzUBzMpXQpgcIdB4S8MK77dfUnvVjysbbpwJ7-1rMf3tATt3OlUrEKrktPyNpV8zu7GpAl2SCLCZ8arucVt1nzBv7zbluz2xNOCN3flQyQno0ZnLiVYC_yNiqFL72tG0b3aK8HYmjYOak0-Uui_d5lRczyxN85qz0lpsJspdw6SiuymYoFnzJbg5pOJxv60oIRgaiXX2q4ASXG3MfOd-OUnvGum4NR45PuzaBtSUUo8KL8oe1fCH0qTumSvFE2tDmRK1M1GNQWJfVjvniMy2sAPkXaRN4EiRFpOG_AhiNB5johBm95ellvloCUSEw"
            }]
        })).expect("fixture JWKS");
        let install_keys = |set: JwkSet| {
            let now = Instant::now();
            *verifier.keys.state.write().expect("fixture cache") = JwksState {
                fetched_at: Some(now),
                set: Some(set),
                next_refresh_at: Some(now + Duration::from_secs(300)),
            };
        };
        install_keys(jwks);
        let pem = STANDARD.decode(OIDC_RSA_FIXTURE).expect("fixture PEM");
        let signing = EncodingKey::from_rsa_pem(&pem).expect("fixture signing key");
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("fixture".to_owned());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("fixture clock")
            .as_secs();
        let digest = Sha256::digest(b"fixture-access");
        let claims = json!({
            "iss": "https://issuer.example", "sub": "provider-user",
            "aud": "fixture-client", "azp": "fixture-client",
            "exp": now + 300, "iat": now, "nonce": "transaction-nonce",
            "at_hash": URL_SAFE_NO_PAD.encode(&digest[..16])
        });
        let exchange = |claims: &serde_json::Value, access: &str| UnverifiedOidcExchange {
            tokens: OAuthTokenSet {
                access_token: Some(SecretString::new(access)),
                refresh_token: None,
                expires_in: Some(300),
                scope: Some("openid".to_owned()),
                token_type: Some("Bearer".to_owned()),
                refresh_token_expires_in: None,
            },
            id_token: SecretString::new(encode(&header, claims, &signing).expect("sign fixture")),
            expected_nonce: SecretString::new("transaction-nonce"),
        };
        let verified = verifier
            .verify(exchange(&claims, "fixture-access"))
            .await
            .expect("verified exchange");
        assert_eq!(
            verified.identity(),
            ("https://issuer.example", "provider-user")
        );
        assert_eq!(verified.exchange_started_at(), None);
        let exchange_started_at = Instant::now() - Duration::from_secs(2);
        let timed = verifier
            .verify_with_exchange_start(exchange(&claims, "fixture-access"), exchange_started_at)
            .await
            .expect("timed exchange");
        assert_eq!(timed.exchange_started_at(), Some(exchange_started_at));
        assert!(verifier
            .verify_with_exchange_start(
                exchange(&claims, "fixture-access"),
                Instant::now() + Duration::from_secs(60),
            )
            .await
            .is_err());
        let debug = format!("{verified:?}");
        assert!(!debug.contains("provider-user"));
        assert!(!debug.contains("fixture-access"));
        for (field, wrong) in [
            ("iss", json!("https://other.example")),
            ("aud", json!(["fixture-client", "other-client"])),
            ("aud", json!("other-client")),
            ("azp", json!("other-client")),
            ("azp", json!(null)),
            ("nonce", json!("different-transaction")),
            ("sub", json!("")),
            ("iat", json!(now + 120)),
            ("iat", json!(now.saturating_sub(601))),
            ("exp", json!(now.saturating_sub(1))),
            ("at_hash", json!("not-the-access-hash")),
            ("at_hash", json!(null)),
        ] {
            let mut invalid = claims.clone();
            invalid[field] = wrong;
            assert!(
                verifier
                    .verify(exchange(&invalid, "fixture-access"))
                    .await
                    .is_err(),
                "{field}"
            );
        }
        assert!(verifier
            .verify(exchange(&claims, "different-access"))
            .await
            .is_err());
        let mut invalid = exchange(&claims, "fixture-access");
        let token = invalid.id_token.expose_secret();
        let (prefix, signature) = token.rsplit_once('.').expect("signed compact fixture");
        let first = if signature.starts_with('A') { 'B' } else { 'A' };
        invalid.id_token = SecretString::new(format!("{prefix}.{first}{}", &signature[1..]));
        assert!(verifier.verify(invalid).await.is_err());
    }

    #[test]
    fn jwks_content_type_accepts_standard_json_suffixes() {
        assert!(is_json_content_type("application/json"));
        assert!(is_json_content_type("application/json; charset=utf-8"));
        assert!(is_json_content_type("application/jwk-set+json"));
        assert!(is_json_content_type(
            "APPLICATION/JWK-SET+JSON; charset=utf-8"
        ));
        assert!(!is_json_content_type("text/plain"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unknown_kid_refresh_reuses_fresh_cached_set() {
        let cache = JwksCache::new(
            "http://127.0.0.1:1/jwks".to_string(),
            Duration::from_secs(300),
        );
        let set = test_jwks("cached");
        {
            let mut state = cache.state.write().expect("jwks state lock");
            *state = JwksState {
                fetched_at: Some(Instant::now()),
                set: Some(set.clone()),
                next_refresh_at: Some(Instant::now() + Duration::from_secs(300)),
            };
        }

        let refreshed = cache
            .refresh_on_kid_miss()
            .await
            .expect("fresh unknown-kid miss should use cache");
        assert_eq!(refreshed, set);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unknown_kid_refresh_attempts_network_after_cooldown() {
        let cache = JwksCache::new(
            "http://127.0.0.1:1/jwks".to_string(),
            Duration::from_secs(300),
        );
        {
            let mut state = cache.state.write().expect("jwks state lock");
            *state = JwksState {
                fetched_at: Some(
                    Instant::now() - JWKS_KID_MISS_REFRESH_COOLDOWN - Duration::from_secs(1),
                ),
                set: Some(test_jwks("stale")),
                next_refresh_at: Some(Instant::now() + Duration::from_secs(300)),
            };
        }

        let err = cache
            .refresh_on_kid_miss()
            .await
            .expect_err("stale unknown-kid miss should attempt refresh");
        assert_jwks_provider_unavailable(err);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn jwks_http_5xx_is_a_provider_dependency_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind JWKS test server");
        let address = listener.local_addr().expect("JWKS test server address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept JWKS request");
            stream
                .write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .expect("write JWKS error response");
        });

        let cache = JwksCache::new(
            format!("http://127.0.0.1:{}/jwks", address.port()),
            Duration::from_secs(300),
        );
        let error = cache
            .fetch_jwks()
            .await
            .expect_err("JWKS provider HTTP 5xx must fail closed");
        server.await.expect("JWKS test server task");

        assert_jwks_provider_unavailable(error);
    }
}
