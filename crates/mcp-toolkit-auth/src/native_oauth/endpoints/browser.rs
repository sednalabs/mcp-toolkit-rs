//! Browser-bound native authorization and provider callback routes.
//!
//! Login preparation and provider identity/consent verification are trusted
//! application adapters. No callback query parameter establishes an identity.
//! Mount on the configured HTTPS issuer only, behind admission and rate limits.

mod durable;

use durable::DurableBrowserCustody;

#[cfg(test)]
use super::digest;
use super::{
    authorization_request, form_value, invalid_request, store_error, valid_url, NativeOAuthBackend,
    NativeOAuthError, NativeOAuthStore, SecretString, UniqueForm, MAX_FORM_BYTES,
};
use crate::native_oauth::consent::{
    BrowserConsentDecision, BrowserConsentStore, PendingBrowserConsent,
};
use crate::upstream_oauth::{
    pending_store::{PendingOAuthScope, PendingOAuthStore},
    OAuthTokenSet, PendingOAuthAuthorization,
};
use crate::{OidcIdentityVerifier, VerifiedOidcExchange};
use axum::{
    extract::{rejection::FormRejection, DefaultBodyLimit, Query, State},
    http::{
        header::{
            AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, ORIGIN, PRAGMA,
            PROXY_AUTHORIZATION, REFERRER_POLICY, SET_COOKIE,
        },
        HeaderMap, HeaderValue, StatusCode, Uri,
    },
    response::{IntoResponse, Response},
    routing::{get, post},
    Form, Router,
};
use reqwest::Url;
use std::{collections::BTreeSet, sync::Arc};

const CALLBACK_PATH: &str = "/oauth/provider/callback";
const FLOW: &str = "native-browser-login";
const CONSENT_PATH: &str = "/oauth/consent";

/// Verified identity, explicit downstream consent and provider credentials.
/// This value must be produced by trusted provider verification, never by
/// deserializing callback or client parameters.
pub struct VerifiedBrowserLogin<C> {
    pub subject: String,
    pub approved_scopes: BTreeSet<String>,
    pub credentials: Arc<C>,
}

/// Application-owned provider identity and consent boundary.
#[async_trait::async_trait]
pub trait NativeBrowserLogin<C>: Send + Sync {
    /// Prepare an upstream PKCE transaction for the admitted local request.
    /// # Errors
    /// Rejects a request that cannot be securely mapped to provider scopes.
    /// # Security
    /// Use trusted provider configuration and retain any OIDC nonce binding
    /// server-side. Never embed the local transaction secret in the URL.
    fn prepare(
        &self,
        transaction: &SecretString,
        client_id: &str,
        requested_scopes: &BTreeSet<String>,
    ) -> Result<PendingOAuthAuthorization, NativeOAuthError>;

    /// Verify provider identity, token authority and explicit local consent.
    /// # Errors
    /// Rejects unverified identity, missing or ambiguous consent and invalid
    /// credentials. Never accept unverified JWT claims or callback hints.
    /// # Security
    /// Validate the configured issuer, audience and nonce where applicable,
    /// bind the verified principal to these exact exchanged credentials, and
    /// return only explicitly approved downstream scopes. Provider consent
    /// alone does not establish downstream consent. No anonymous fallback.
    async fn verify(
        &self,
        transaction: &SecretString,
        requested_scopes: &BTreeSet<String>,
        tokens: OAuthTokenSet,
    ) -> Result<VerifiedBrowserLogin<C>, NativeOAuthError>;
}

/// Consent and credential custody for an already verified OIDC identity.
/// The subject is supplied by the cryptographic verifier, not this adapter.
pub struct ApprovedOidcLogin<C> {
    pub approved_scopes: BTreeSet<String>,
    pub credentials: Arc<C>,
}

/// Trusted application boundary for OIDC preparation and downstream consent.
#[async_trait::async_trait]
pub trait NativeOidcBrowserLogin<C>: Send + Sync {
    /// Prepare a nonce-bound upstream OIDC transaction for this client.
    /// # Errors
    /// Rejects requests that cannot be mapped to authorized provider scopes.
    /// # Security
    /// Use trusted provider configuration and explicit scopes. Keep the local
    /// transaction secret in server-side custody.
    fn prepare(
        &self,
        transaction: &SecretString,
        client_id: &str,
        requested_scopes: &BTreeSet<String>,
    ) -> Result<PendingOAuthAuthorization, NativeOAuthError>;

    /// Admit only explicitly approved downstream authority for a verified identity.
    /// With the explicit consent router, this runs only after the user approves
    /// the exact displayed request; validate the provider credentials and scopes.
    /// # Errors
    /// Rejects missing consent, incorrect provider scopes or invalid credentials.
    /// # Security
    /// Bind actual consent to this transaction, client, identity and requested
    /// scopes. Provider login or provider consent alone is not downstream consent.
    /// Keep upstream tokens separate from local MCP credentials.
    async fn consent(
        &self,
        transaction: &SecretString,
        client_id: &str,
        requested_scopes: &BTreeSet<String>,
        exchange: VerifiedOidcExchange,
    ) -> Result<ApprovedOidcLogin<C>, NativeOAuthError>;
}

enum LoginMode<C> {
    Provider(Arc<dyn NativeBrowserLogin<C>>),
    Oidc {
        login: Arc<dyn NativeOidcBrowserLogin<C>>,
        verifier: Arc<OidcIdentityVerifier>,
        consent: Option<Arc<BrowserConsentStore<VerifiedOidcExchange>>>,
    },
}

enum BrowserStorage {
    Local(Arc<PendingOAuthStore>),
    Durable(Arc<DurableBrowserCustody>),
}

struct BrowserState<C: Send + Sync + 'static> {
    native: Arc<dyn NativeOAuthBackend<C>>,
    storage: BrowserStorage,
    login: LoginMode<C>,
    provider: Url,
    provider_issuer: String,
    callback: String,
    origin: String,
}

/// Construct paired browser authorization and callback routes.
/// # Errors
/// Rejects insecure provider URLs or an issuer that cannot host the fixed
/// callback at its own HTTPS origin.
/// # Security
/// The pending store is process-local and must be dedicated to this router.
/// Use the same HTTPS origin for both routes. Do not advertise these routes
/// until the provider verification adapter and deployment are qualified.
/// The adapter must not treat a local transaction as an authenticated user.
pub fn browser_router<C: Send + Sync + 'static>(
    native: Arc<NativeOAuthStore<C>>,
    pending: Arc<PendingOAuthStore>,
    login: Arc<dyn NativeBrowserLogin<C>>,
    provider_endpoint: &str,
    provider_issuer: &str,
) -> Result<Router, NativeOAuthError> {
    browser_router_inner(
        native,
        pending,
        LoginMode::Provider(login),
        provider_endpoint,
        provider_issuer,
    )
}

/// Construct browser routes with mandatory cryptographic OIDC verification.
/// # Errors
/// Rejects invalid browser, issuer, client or trusted JWKS configuration.
/// # Security
/// Dedicate both stores to this router and its single pinned upstream issuer.
/// Only the verified subject can become the local subject; explicit application
/// consent is still required before any local code is issued. An ordinary OAuth
/// exchange cannot substitute for OIDC. Mount only behind HTTPS and rate limits.
pub fn oidc_browser_router<C: Send + Sync + 'static>(
    native: Arc<NativeOAuthStore<C>>,
    pending: Arc<PendingOAuthStore>,
    login: Arc<dyn NativeOidcBrowserLogin<C>>,
    provider_endpoint: &str,
    provider_issuer: &str,
    provider_client_id: &str,
    jwks_uri: &str,
) -> Result<Router, NativeOAuthError> {
    let verifier = OidcIdentityVerifier::new(provider_issuer, provider_client_id, jwks_uri)
        .map_err(|_| NativeOAuthError::InvalidConfiguration)?;
    browser_router_inner(
        native,
        pending,
        LoginMode::Oidc {
            login,
            verifier: Arc::new(verifier),
            consent: None,
        },
        provider_endpoint,
        provider_issuer,
    )
}

/// Construct OIDC browser routes with a mandatory, separate user consent POST.
/// The adapter validates provider authority after the user approves; it cannot
/// cause issuance at the provider callback alone.
/// # Errors
/// Rejects invalid issuer, provider, or consent custody configuration.
/// # Security
/// Mount at the configured HTTPS issuer with rate limits. This process-local
/// custody needs qualified affinity; never advertise it as distributed.
pub fn oidc_browser_consent_router<C: Send + Sync + 'static>(
    native: Arc<NativeOAuthStore<C>>,
    pending: Arc<PendingOAuthStore>,
    login: Arc<dyn NativeOidcBrowserLogin<C>>,
    provider_endpoint: &str,
    provider_issuer: &str,
    provider_client_id: &str,
    jwks_uri: &str,
) -> Result<Router, NativeOAuthError> {
    oidc_browser_consent_router_with_backend(
        native,
        pending,
        login,
        provider_endpoint,
        provider_issuer,
        provider_client_id,
        jwks_uri,
    )
}

/// Route verified browser consent and local code issuance through a trusted
/// asynchronous native backend. Upstream PKCE and consent payloads remain
/// process-local and require separate custody/affinity qualification.
/// # Errors
/// Rejects invalid browser or consent configuration.
/// # Security
/// Use the same backend for local token routes and resource verification.
pub fn oidc_browser_consent_router_with_backend<C: Send + Sync + 'static>(
    native: Arc<dyn NativeOAuthBackend<C>>,
    pending: Arc<PendingOAuthStore>,
    login: Arc<dyn NativeOidcBrowserLogin<C>>,
    provider_endpoint: &str,
    provider_issuer: &str,
    provider_client_id: &str,
    jwks_uri: &str,
) -> Result<Router, NativeOAuthError> {
    let verifier = OidcIdentityVerifier::new(provider_issuer, provider_client_id, jwks_uri)
        .map_err(|_| NativeOAuthError::InvalidConfiguration)?;
    let consent = BrowserConsentStore::new(
        native.config().limits.max_pending,
        native
            .config()
            .limits
            .pending_ttl
            .min(std::time::Duration::from_secs(300)),
    )?;
    browser_router_inner(
        native,
        pending,
        LoginMode::Oidc {
            login,
            verifier: Arc::new(verifier),
            consent: Some(Arc::new(consent)),
        },
        provider_endpoint,
        provider_issuer,
    )
}

/// Operator-provided browser storage, separate from native grant storage.
/// The repository must encrypt/authenticate payloads, enforce a distinct
/// namespace, use a shared authoritative clock, and never return stale data.
/// It receives sensitive PKCE and provider-token data; never log payloads.
pub struct DurableBrowserStorage {
    pub repository: Arc<dyn crate::native_oauth::durable::NativeStateRepository>,
    pub provider_client: crate::upstream_oauth::OAuthClientConfig,
}

/// Construct mandatory OIDC browser consent using shared, single-use custody.
/// No local storage fallback. The callback and consent POST may reach
/// different replicas. Consent re-verifies the original signed exchange.
/// # Errors
/// Rejects mismatched client, provider, issuer, or bounded storage policy.
/// # Security
/// Use a dedicated encrypted browser repository, not the native grant
/// repository; both must be identically configured across replicas. Keep the
/// public route gated until the deployment and repository are qualified.
pub fn oidc_browser_consent_router_with_durable_storage<C: Send + Sync + 'static>(
    native: Arc<dyn NativeOAuthBackend<C>>,
    storage: DurableBrowserStorage,
    login: Arc<dyn NativeOidcBrowserLogin<C>>,
    provider_issuer: &str,
    jwks_uri: &str,
) -> Result<Router, NativeOAuthError> {
    let verifier = OidcIdentityVerifier::new(
        provider_issuer,
        storage.provider_client.client_id(),
        jwks_uri,
    )
    .map_err(|_| NativeOAuthError::InvalidConfiguration)?;
    let provider_endpoint = storage.provider_client.authorization_endpoint().to_owned();
    let custody = DurableBrowserCustody::new(native.config(), storage, provider_issuer, jwks_uri)?;
    browser_router_with_storage(
        native,
        BrowserStorage::Durable(Arc::new(custody)),
        LoginMode::Oidc {
            login,
            verifier: Arc::new(verifier),
            consent: None,
        },
        &provider_endpoint,
        provider_issuer,
    )
}

fn browser_router_inner<C: Send + Sync + 'static>(
    native: Arc<dyn NativeOAuthBackend<C>>,
    pending: Arc<PendingOAuthStore>,
    login: LoginMode<C>,
    provider_endpoint: &str,
    provider_issuer: &str,
) -> Result<Router, NativeOAuthError> {
    browser_router_with_storage(
        native,
        BrowserStorage::Local(pending),
        login,
        provider_endpoint,
        provider_issuer,
    )
}

fn browser_router_with_storage<C: Send + Sync + 'static>(
    native: Arc<dyn NativeOAuthBackend<C>>,
    storage: BrowserStorage,
    login: LoginMode<C>,
    provider_endpoint: &str,
    provider_issuer: &str,
) -> Result<Router, NativeOAuthError> {
    if !valid_url(provider_endpoint, false) || !valid_url(provider_issuer, false) {
        return Err(NativeOAuthError::InvalidConfiguration);
    }
    let issuer =
        Url::parse(&native.config().issuer).map_err(|_| NativeOAuthError::InvalidConfiguration)?;
    if issuer.path() != "/" || issuer.query().is_some() {
        return Err(NativeOAuthError::InvalidConfiguration);
    }
    let provider =
        Url::parse(provider_endpoint).map_err(|_| NativeOAuthError::InvalidConfiguration)?;
    let callback_url = issuer
        .join(CALLBACK_PATH)
        .map_err(|_| NativeOAuthError::InvalidConfiguration)?
        .to_string();
    let origin = issuer.origin().ascii_serialization();
    let explicit_consent = matches!(&storage, BrowserStorage::Durable(_))
        || matches!(
            &login,
            LoginMode::Oidc {
                consent: Some(_),
                ..
            }
        );
    let state = Arc::new(BrowserState {
        native,
        storage,
        login,
        provider,
        provider_issuer: provider_issuer.to_owned(),
        callback: callback_url,
        origin,
    });
    let router = Router::new()
        .route(
            "/oauth/authorize",
            get(authorize::<C>).head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        )
        .route(
            CALLBACK_PATH,
            get(callback::<C>).head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        );
    let router = if explicit_consent {
        router.route(CONSENT_PATH, post(consent_decision::<C>))
    } else {
        router
    };
    Ok(router
        .layer(DefaultBodyLimit::max(MAX_FORM_BYTES))
        .with_state(state))
}

fn form(headers: &HeaderMap, uri: &Uri) -> Option<UniqueForm> {
    if uri.query().is_none_or(|query| query.len() > MAX_FORM_BYTES)
        || headers.contains_key(AUTHORIZATION)
        || headers.contains_key(PROXY_AUTHORIZATION)
    {
        return None;
    }
    Query::<UniqueForm>::try_from_uri(uri)
        .ok()
        .map(|Query(form)| form)
}

fn redirect(location: HeaderValue, cookie: HeaderValue) -> Response {
    let mut response = (
        StatusCode::SEE_OTHER,
        [
            (LOCATION, location),
            (CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (PRAGMA, HeaderValue::from_static("no-cache")),
            (REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
        ],
    )
        .into_response();
    response.headers_mut().append(SET_COOKIE, cookie);
    response
}

fn sensitive_location(value: &str) -> Option<HeaderValue> {
    let mut header = HeaderValue::from_str(value).ok()?;
    header.set_sensitive(true);
    Some(header)
}

async fn cancel<C: Send + Sync + 'static>(store: &dyn NativeOAuthBackend<C>, transaction: &str) {
    let _ = store.pending_request(transaction, true).await;
}

// Only called after browser-bound consent has been consumed. Use the exact
// previously admitted redirect and state; never accept either from the POST.
async fn deny_authorization<C: Send + Sync + 'static>(
    store: &dyn NativeOAuthBackend<C>,
    transaction: &str,
) -> Result<HeaderValue, NativeOAuthError> {
    let pending = store.pending_request(transaction, true).await?;
    let mut redirect =
        Url::parse(&pending.redirect_uri).map_err(|_| NativeOAuthError::InvalidGrant)?;
    redirect
        .query_pairs_mut()
        .append_pair("error", "access_denied")
        .append_pair("state", &pending.state);
    sensitive_location(redirect.as_str()).ok_or(NativeOAuthError::InvalidGrant)
}

async fn requested_authority<C: Send + Sync + 'static>(
    store: &dyn NativeOAuthBackend<C>,
    transaction: &str,
) -> Result<(String, BTreeSet<String>, String), NativeOAuthError> {
    let pending = store.pending_request(transaction, false).await?;
    Ok((pending.client_id, pending.scopes, pending.redirect_uri))
}

async fn authorize<C: Send + Sync + 'static>(
    State(state): State<Arc<BrowserState<C>>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let Some(request) = form(&headers, &uri)
        .as_ref()
        .and_then(authorization_request)
    else {
        return invalid_request();
    };
    let client_id = request.client_id.clone();
    let scopes = request.scopes.clone();
    let transaction = match state.native.begin(request).await {
        Ok(transaction) => transaction,
        Err(error) => return store_error(error),
    };
    let prepared = match &state.login {
        LoginMode::Provider(login) => login.prepare(&transaction, &client_id, &scopes),
        LoginMode::Oidc { login, .. } => login.prepare(&transaction, &client_id, &scopes),
    };
    if let Ok(prepared) = prepared {
        let raw = prepared.authorization_url();
        let location = valid_url(raw, false)
            .then(|| Url::parse(raw).ok())
            .flatten()
            .filter(|url| {
                url.origin() == state.provider.origin()
                    && url.path() == state.provider.path()
                    && prepared.redirect_uri() == state.callback
                    && !raw.contains(transaction.expose_secret())
                    && !url.query_pairs().any(|(key, value)| {
                        key.contains(transaction.expose_secret())
                            || value.contains(transaction.expose_secret())
                    })
            })
            .and_then(|url| sensitive_location(url.as_str()));
        if let Some(location) = location {
            // Before login, this scope is an opaque transaction binding, not
            // an asserted principal. Native and pending stores bound capacity.
            if let Ok(scope) = PendingOAuthScope::new(transaction.expose_secret(), FLOW) {
                let cookie = match &state.storage {
                    BrowserStorage::Local(pending) => pending
                        .insert_browser_cookie(scope, prepared)
                        .map(|(_, cookie)| cookie)
                        .map_err(|_| NativeOAuthError::Unavailable),
                    BrowserStorage::Durable(custody) => {
                        custody.stage_pending(scope, prepared).await
                    }
                };
                if let Ok(cookie) = cookie {
                    return redirect(location, cookie);
                }
            }
        }
    }
    cancel(state.native.as_ref(), transaction.expose_secret()).await;
    store_error(NativeOAuthError::Unavailable)
}

async fn callback<C: Send + Sync + 'static>(
    State(state): State<Arc<BrowserState<C>>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let Some(form) = form(&headers, &uri) else {
        return invalid_request();
    };
    const FIELDS: &[&str] = &[
        "state",
        "code",
        "error",
        "error_description",
        "error_uri",
        "scope",
        "authuser",
        "prompt",
        "iss",
    ];
    let code = form_value(&form, "code");
    let error = form_value(&form, "error");
    let Some(provider_state) = form_value(&form, "state") else {
        return invalid_request();
    };
    if form.0.keys().any(|key| !FIELDS.contains(&key.as_str()))
        || code.is_some() == error.is_some()
        || (form.0.contains_key("code") && code.is_none())
        || (form.0.contains_key("error") && error.is_none())
        || form
            .0
            .get("iss")
            .is_some_and(|issuer| issuer != &state.provider_issuer)
    {
        return invalid_request();
    }
    let claimed = match &state.storage {
        BrowserStorage::Local(pending) => pending
            .consume_browser_cookie(provider_state, &headers, FLOW, &state.callback)
            .map(|(bound, clear)| {
                let (scope, prepared) = bound.into_parts();
                (scope, prepared, clear)
            })
            .map_err(|_| NativeOAuthError::InvalidGrant),
        BrowserStorage::Durable(custody) => {
            custody
                .take_pending(provider_state, &headers, &state.callback)
                .await
        }
    };
    let (scope, pending, clear) = match claimed {
        Ok(claimed) => claimed,
        Err(error) => return store_error(error),
    };
    let transaction = SecretString::new(scope.principal());
    let result = async {
        let (client_id, requested, redirect_uri) =
            requested_authority(state.native.as_ref(), transaction.expose_secret()).await?;
        let verified = match &state.login {
            LoginMode::Provider(login) => {
                let tokens = pending
                    .finish(code, Some(provider_state), error)
                    .await
                    .map_err(|_| NativeOAuthError::InvalidGrant)?;
                login.verify(&transaction, &requested, tokens).await?
            }
            LoginMode::Oidc {
                login,
                verifier,
                consent,
            } => {
                // Capture before network I/O, not after verification or consent.
                let exchange_started_at = std::time::Instant::now();
                let exchange = pending
                    .finish_oidc(code, Some(provider_state), error)
                    .await
                    .map_err(|_| NativeOAuthError::InvalidGrant)?;
                // Retain the original signed exchange only for encrypted durable
                // consent. It is cryptographically reverified after one-use
                // consumption; no reconstructed "verified" object is trusted.
                let original = match &state.storage {
                    BrowserStorage::Durable(_) => {
                        Some(crate::upstream_oauth::UnverifiedOidcExchange {
                            tokens: exchange.tokens.clone(),
                            id_token: exchange.id_token.clone(),
                            expected_nonce: exchange.expected_nonce.clone(),
                        })
                    }
                    BrowserStorage::Local(_) => None,
                };
                let exchange = verifier
                    .verify_with_exchange_start(exchange, exchange_started_at)
                    .await
                    .map_err(|_| NativeOAuthError::InvalidGrant)?;
                let subject = exchange.identity().1.to_owned();
                if consent.is_some() || original.is_some() {
                    let issuer = exchange.identity().0.to_owned();
                    let body = match (&state.storage, original, consent) {
                        (BrowserStorage::Durable(custody), Some(original), _) => {
                            custody
                                .stage_consent(
                                    PendingBrowserConsent {
                                        transaction: transaction.clone(),
                                        client_id: client_id.clone(),
                                        issuer: issuer.clone(),
                                        subject: subject.clone(),
                                        scopes: requested.clone(),
                                        payload: original,
                                    },
                                    exchange_started_at,
                                )
                                .await?
                        }
                        (BrowserStorage::Local(_), None, Some(consent)) => {
                            consent.stage(PendingBrowserConsent {
                                transaction: transaction.clone(),
                                client_id: client_id.clone(),
                                issuer: issuer.clone(),
                                subject: subject.clone(),
                                scopes: requested.clone(),
                                payload: exchange,
                            })?
                        }
                        _ => return Err(NativeOAuthError::Unavailable),
                    };
                    let mut response = consent_page(
                        &state.native.config().resource,
                        &redirect_uri,
                        &client_id,
                        &issuer,
                        &subject,
                        &requested,
                        body.handle.expose_secret(),
                    );
                    response.headers_mut().append(SET_COOKIE, body.cookie);
                    response.headers_mut().append(SET_COOKIE, clear.clone());
                    return Ok(response);
                }
                let approved = login
                    .consent(&transaction, &client_id, &requested, exchange)
                    .await?;
                VerifiedBrowserLogin {
                    subject,
                    approved_scopes: approved.approved_scopes,
                    credentials: approved.credentials,
                }
            }
        };
        let location = state
            .native
            .complete(
                transaction.expose_secret(),
                verified.subject,
                &verified.approved_scopes,
                verified.credentials,
            )
            .await?;
        let location =
            sensitive_location(location.expose_secret()).ok_or(NativeOAuthError::InvalidGrant)?;
        Ok(redirect(location, clear.clone()))
    }
    .await;
    match result {
        Ok(response) => response,
        Err(error) => {
            cancel(state.native.as_ref(), transaction.expose_secret()).await;
            let mut response = store_error(error);
            response
                .headers_mut()
                .insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
            response.headers_mut().append(SET_COOKIE, clear);
            response
        }
    }
}

// Render only the trusted binding and an opaque form handle. Non-ASCII is
// displayed as escaped code points to prevent invisible/bidi identity spoofing.
fn display_text(value: &str) -> String {
    let mut ascii = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii() {
            ascii.push(ch);
        } else {
            ascii.extend(ch.escape_default());
        }
    }
    ascii
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn consent_page(
    resource: &str,
    redirect_uri: &str,
    client: &str,
    issuer: &str,
    subject: &str,
    scopes: &BTreeSet<String>,
    handle: &str,
) -> Response {
    let resource = display_text(resource);
    let redirect_uri = display_text(redirect_uri);
    let client = display_text(client);
    let issuer = display_text(issuer);
    let subject = display_text(subject);
    let scopes = display_text(&scopes.iter().cloned().collect::<Vec<_>>().join(" "));
    let handle = display_text(handle);
    let html = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><title>Authorize MCP client</title>
<h1>Authorize MCP client?</h1><dl><dt>Client</dt><dd>{client}</dd>
<dt>Resource</dt><dd>{resource}</dd><dt>Client redirect</dt><dd>{redirect_uri}</dd>
<dt>Identity issuer</dt><dd>{issuer}</dd>
<dt>Verified subject</dt><dd>{subject}</dd><dt>Requested scopes</dt><dd>{scopes}</dd></dl>
<form method="post" action="/oauth/consent" autocomplete="off">
<input type="hidden" name="handle" value="{handle}">
<button name="decision" value="approve" type="submit">Approve</button>
<button name="decision" value="deny" type="submit">Deny</button>
</form></html>"#
    );
    (
        StatusCode::OK,
        [
            ("content-type", "text/html; charset=utf-8"),
            ("cache-control", "no-store"),
            ("pragma", "no-cache"),
            // Origin-only avoids leaking callback query credentials in Referer
            // without making the browser's subsequent POST Origin opaque.
            ("referrer-policy", "origin"),
            (
                "content-security-policy",
                "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
            ),
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
        ],
        html,
    )
        .into_response()
}

fn exact_header(headers: &HeaderMap, key: axum::http::header::HeaderName, value: &str) -> bool {
    let all = headers.get_all(key);
    let mut values = all.iter();
    values
        .next()
        .is_some_and(|header| header.as_bytes() == value.as_bytes())
        && values.next().is_none()
}

async fn consent_decision<C: Send + Sync + 'static>(
    State(state): State<Arc<BrowserState<C>>>,
    headers: HeaderMap,
    uri: Uri,
    form: Result<Form<UniqueForm>, FormRejection>,
) -> Response {
    if uri.query().is_some()
        || headers.contains_key(AUTHORIZATION)
        || headers.contains_key(PROXY_AUTHORIZATION)
        || !exact_header(&headers, ORIGIN, &state.origin)
        || !exact_header(&headers, CONTENT_TYPE, "application/x-www-form-urlencoded")
    {
        return invalid_request();
    }
    let Ok(Form(form)) = form else {
        return invalid_request();
    };
    if form.0.len() != 2 {
        return invalid_request();
    }
    let Some(handle) = form_value(&form, "handle") else {
        return invalid_request();
    };
    let approve = match form_value(&form, "decision") {
        Some("approve") => true,
        Some("deny") => false,
        _ => return invalid_request(),
    };
    let LoginMode::Oidc {
        login,
        consent,
        verifier,
    } = &state.login
    else {
        return invalid_request();
    };
    let decided = match &state.storage {
        BrowserStorage::Local(_) => match consent {
            Some(consent) => consent.decide(handle, &headers, approve),
            None => Err(NativeOAuthError::InvalidGrant),
        },
        BrowserStorage::Durable(custody) => {
            custody.decide(handle, &headers, approve, verifier).await
        }
    };
    let (decision, clear) = match decided {
        Ok(decision) => decision,
        Err(error) => return store_error(error),
    };
    let (transaction, result) = match decision {
        BrowserConsentDecision::Denied { transaction } => {
            let result =
                deny_authorization(state.native.as_ref(), transaction.expose_secret()).await;
            (transaction, result)
        }
        BrowserConsentDecision::Approved(request) => {
            let transaction = request.transaction;
            let result = async {
                let (client_id, scopes, _) =
                    requested_authority(state.native.as_ref(), transaction.expose_secret()).await?;
                if client_id != request.client_id
                    || scopes != request.scopes
                    || request.payload.identity()
                        != (request.issuer.as_str(), request.subject.as_str())
                {
                    return Err(NativeOAuthError::InvalidGrant);
                }
                let approved = login
                    .consent(&transaction, &client_id, &scopes, request.payload)
                    .await?;
                let location = state
                    .native
                    .complete(
                        transaction.expose_secret(),
                        request.subject,
                        &approved.approved_scopes,
                        approved.credentials,
                    )
                    .await?;
                sensitive_location(location.expose_secret()).ok_or(NativeOAuthError::InvalidGrant)
            }
            .await;
            (transaction, result)
        }
    };
    match result {
        Ok(location) => redirect(location, clear),
        Err(error) => {
            cancel(state.native.as_ref(), transaction.expose_secret()).await;
            let mut response = store_error(error);
            response
                .headers_mut()
                .insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
            response.headers_mut().append(SET_COOKIE, clear);
            response
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        native_oauth::{NativeOAuthConfig, NativeOAuthLimits, NativePublicClient},
        upstream_oauth::{
            pending_store::PendingOAuthLimits, prepare_authorization, prepare_oidc_authorization,
            OAuthAuthorizationOptions, OAuthClientConfig,
        },
    };
    use axum::{
        body::Body,
        http::{header::COOKIE, Request},
        routing::post,
        Json,
    };
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use tower::ServiceExt;

    #[test]
    fn consent_display_escapes_markup_and_bidi() {
        assert_eq!(
            display_text("<script>&\"'"),
            "&lt;script&gt;&amp;&quot;&#39;"
        );
        assert_eq!(display_text("a\u{202e}b"), "a\\u{202e}b");
    }

    const RESOURCE: &str = "https://mcp.example/mcp";
    const CALLBACK: &str = "https://mcp.example/oauth/provider/callback";
    const PROVIDER: &str = "https://provider.example/authorize";
    const PROVIDER_ISSUER: &str = "https://provider.example";
    const REDIRECT: &str = "http://127.0.0.1:5555/callback";
    const VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    struct FixtureLogin {
        client: OAuthClientConfig,
        verifies: AtomicUsize,
        consent: bool,
    }

    #[async_trait::async_trait]
    impl NativeBrowserLogin<String> for FixtureLogin {
        fn prepare(
            &self,
            _transaction: &SecretString,
            client_id: &str,
            requested_scopes: &BTreeSet<String>,
        ) -> Result<PendingOAuthAuthorization, NativeOAuthError> {
            assert_eq!(client_id, "fixture");
            assert_eq!(requested_scopes, &BTreeSet::from(["read".to_owned()]));
            prepare_authorization(
                self.client.clone(),
                vec!["provider.read".to_owned()],
                OAuthAuthorizationOptions::new(CALLBACK),
            )
            .map_err(|_| NativeOAuthError::Unavailable)
        }

        async fn verify(
            &self,
            _transaction: &SecretString,
            requested_scopes: &BTreeSet<String>,
            tokens: OAuthTokenSet,
        ) -> Result<VerifiedBrowserLogin<String>, NativeOAuthError> {
            self.verifies.fetch_add(1, Ordering::SeqCst);
            assert_eq!(tokens.scope.as_deref(), Some("provider.read"));
            assert_eq!(
                tokens
                    .access_token
                    .as_ref()
                    .map(SecretString::expose_secret),
                Some("offline-fixture-token")
            );
            if !self.consent {
                return Err(NativeOAuthError::InvalidGrant);
            }
            Ok(VerifiedBrowserLogin {
                subject: "verified-fixture-subject".to_owned(),
                approved_scopes: requested_scopes.clone(),
                credentials: Arc::new("offline-fixture-credentials".to_owned()),
            })
        }
    }

    struct OidcFixtureLogin {
        client: OAuthClientConfig,
        prepare_oidc: bool,
        approve: bool,
        consents: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl NativeOidcBrowserLogin<String> for OidcFixtureLogin {
        fn prepare(
            &self,
            _transaction: &SecretString,
            _client_id: &str,
            _requested_scopes: &BTreeSet<String>,
        ) -> Result<PendingOAuthAuthorization, NativeOAuthError> {
            let scopes = vec!["openid".to_owned(), "provider.read".to_owned()];
            let options = OAuthAuthorizationOptions::new(CALLBACK);
            let pending = if self.prepare_oidc {
                prepare_oidc_authorization(self.client.clone(), scopes, options)
            } else {
                prepare_authorization(self.client.clone(), scopes, options)
            };
            pending.map_err(|_| NativeOAuthError::Unavailable)
        }

        async fn consent(
            &self,
            _transaction: &SecretString,
            client_id: &str,
            requested_scopes: &BTreeSet<String>,
            exchange: VerifiedOidcExchange,
        ) -> Result<ApprovedOidcLogin<String>, NativeOAuthError> {
            self.consents.fetch_add(1, Ordering::SeqCst);
            assert_eq!(client_id, "fixture");
            assert_eq!(requested_scopes, &BTreeSet::from(["read".to_owned()]));
            assert_eq!(
                exchange.identity(),
                (PROVIDER_ISSUER, "signed-fixture-subject")
            );
            let started = exchange
                .exchange_started_at()
                .expect("toolkit browser exchange start");
            assert!(started <= std::time::Instant::now());
            let (_, _, tokens) = exchange.into_parts();
            assert_eq!(tokens.scope.as_deref(), Some("openid provider.read"));
            assert_eq!(
                tokens
                    .access_token
                    .as_ref()
                    .map(SecretString::expose_secret),
                Some("offline-fixture-token")
            );
            if !self.approve {
                return Err(NativeOAuthError::InvalidGrant);
            }
            Ok(ApprovedOidcLogin {
                approved_scopes: requested_scopes.clone(),
                credentials: Arc::new("signed-fixture-credentials".to_owned()),
            })
        }
    }

    fn fixture() -> (Arc<NativeOAuthStore<String>>, Arc<PendingOAuthStore>) {
        let native = NativeOAuthStore::new(NativeOAuthConfig {
            issuer: "https://mcp.example".to_owned(),
            resource: RESOURCE.to_owned(),
            clients: vec![NativePublicClient {
                client_id: "fixture".to_owned(),
                redirect_uris: vec![REDIRECT.to_owned()],
                scopes: BTreeSet::from(["read".to_owned()]),
            }],
            limits: NativeOAuthLimits {
                max_pending: 2,
                max_grants: 2,
                pending_ttl: Duration::from_secs(60),
                code_ttl: Duration::from_secs(30),
                access_ttl: Duration::from_secs(60),
                grant_ttl: Duration::from_secs(120),
            },
        })
        .expect("native fixture");
        let pending = PendingOAuthStore::new(PendingOAuthLimits {
            max_pending: 2,
            max_pending_per_principal: 1,
            max_lifetime: Duration::from_secs(60),
            max_authorization_url_bytes: 4096,
        })
        .expect("pending fixture");
        (Arc::new(native), Arc::new(pending))
    }

    fn query(fields: &[(&str, &str)]) -> String {
        let mut url = Url::parse("https://fixture.example").expect("fixture URL");
        url.query_pairs_mut().extend_pairs(fields.iter().copied());
        url.query().expect("query").to_owned()
    }

    async fn send(router: &Router, path: &str, cookie: Option<&str>) -> Response {
        let mut request = Request::get(path);
        if let Some(cookie) = cookie {
            request = request.header(COOKIE, cookie);
        }
        let response = router
            .clone()
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("router");
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        response
    }

    async fn start_with_nonce(router: &Router) -> (String, String, Option<String>) {
        let fields = query(&[
            ("response_type", "code"),
            ("client_id", "fixture"),
            ("redirect_uri", REDIRECT),
            ("resource", RESOURCE),
            ("state", "original-client-state"),
            ("scope", "read"),
            ("code_challenge", &digest(VERIFIER)),
            ("code_challenge_method", "S256"),
        ]);
        let response = send(router, &format!("/oauth/authorize?{fields}"), None).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert!(response.headers()[LOCATION].is_sensitive());
        assert!(response.headers()[SET_COOKIE].is_sensitive());
        let url = Url::parse(response.headers()[LOCATION].to_str().expect("location"))
            .expect("provider URL");
        let state = url
            .query_pairs()
            .find(|(key, _)| key == "state")
            .expect("provider state")
            .1
            .into_owned();
        let cookie = response.headers()[SET_COOKIE]
            .to_str()
            .expect("cookie")
            .split(';')
            .next()
            .expect("cookie pair")
            .to_owned();
        let nonce = url
            .query_pairs()
            .find(|(key, _)| key == "nonce")
            .map(|(_, value)| value.into_owned());
        (state, cookie, nonce)
    }

    async fn start(router: &Router) -> (String, String) {
        let (state, cookie, _) = start_with_nonce(router).await;
        (state, cookie)
    }

    #[tokio::test]
    async fn oidc_browser_rejects_downgrade_and_unverified_identity_before_consent() {
        for (prepare_oidc, include_id_token) in [(false, false), (true, false), (true, true)] {
            let calls = Arc::new(AtomicUsize::new(0));
            let calls_for_server = Arc::clone(&calls);
            let provider = Router::new().route(
                "/token",
                post(move || async move {
                    calls_for_server.fetch_add(1, Ordering::SeqCst);
                    let mut response = serde_json::json!({
                        "access_token": "offline-fixture-token",
                        "token_type": "Bearer",
                        "scope": "openid provider.read",
                        "expires_in": 60
                    });
                    if include_id_token {
                        response["id_token"] = serde_json::json!("not-a-signed-token");
                    }
                    Json(response)
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("loopback");
            let token_url = format!(
                "http://{}/token",
                listener.local_addr().expect("bound address")
            );
            let server = tokio::spawn(async move {
                axum::serve(listener, provider)
                    .await
                    .expect("fixture server");
            });
            let (native, pending) = fixture();
            let login = Arc::new(OidcFixtureLogin {
                client: OAuthClientConfig::new_allow_insecure_loopback(
                    "upstream-fixture",
                    None,
                    PROVIDER,
                    token_url,
                )
                .expect("offline provider"),
                prepare_oidc,
                approve: false,
                consents: AtomicUsize::new(0),
            });
            let router = oidc_browser_router(
                Arc::clone(&native),
                pending,
                login.clone(),
                PROVIDER,
                PROVIDER_ISSUER,
                "upstream-fixture",
                "https://provider.example/jwks",
            )
            .expect("router");
            let (state, cookie) = start(&router).await;
            let callback = format!(
                "{CALLBACK_PATH}?{}",
                query(&[("state", &state), ("code", "offline-code")])
            );
            let response = send(&router, &callback, Some(&cookie)).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(!response.headers().contains_key(LOCATION));
            assert!(response.headers()[SET_COOKIE]
                .to_str()
                .expect("clear")
                .contains("Max-Age=0"));
            let expected_calls = if prepare_oidc { 1 } else { 0 };
            assert_eq!(calls.load(Ordering::SeqCst), expected_calls);
            assert_eq!(login.consents.load(Ordering::SeqCst), 0);
            assert!(native.state.lock().expect("state").pending.is_empty());
            assert!(native.state.lock().expect("state").codes.is_empty());
            assert_eq!(
                send(&router, &callback, Some(&cookie)).await.status(),
                StatusCode::BAD_REQUEST
            );
            assert_eq!(calls.load(Ordering::SeqCst), expected_calls);
            server.abort();
        }
    }

    #[tokio::test]
    async fn signed_oidc_browser_binds_nonce_consent_and_local_code() {
        for (correct_nonce, approve, explicit) in [
            (false, true, false),
            (true, false, false),
            (true, true, false),
            (false, true, true),
            (true, false, true),
            (true, true, true),
        ] {
            let nonce = Arc::new(std::sync::Mutex::new(String::new()));
            let calls = Arc::new(AtomicUsize::new(0));
            let provider_nonce = Arc::clone(&nonce);
            let provider_calls = Arc::clone(&calls);
            let provider = Router::new().route(
                "/token",
                post(move || async move {
                    provider_calls.fetch_add(1, Ordering::SeqCst);
                    let nonce = provider_nonce.lock().expect("fixture nonce").clone();
                    let signed = OidcIdentityVerifier::sign_browser_fixture(
                        PROVIDER_ISSUER,
                        "upstream-fixture",
                        &nonce,
                    );
                    Json(serde_json::json!({
                        "access_token": "offline-fixture-token",
                        "token_type": "Bearer",
                        "scope": "openid provider.read",
                        "expires_in": 60,
                        "id_token": signed
                    }))
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("loopback");
            let token_url = format!(
                "http://{}/token",
                listener.local_addr().expect("bound address")
            );
            let server = tokio::spawn(async move {
                axum::serve(listener, provider)
                    .await
                    .expect("fixture server");
            });
            let (native, pending) = fixture();
            let login = Arc::new(OidcFixtureLogin {
                client: OAuthClientConfig::new_allow_insecure_loopback(
                    "upstream-fixture",
                    None,
                    PROVIDER,
                    token_url,
                )
                .expect("offline provider"),
                prepare_oidc: true,
                approve,
                consents: AtomicUsize::new(0),
            });
            // Only the trusted key cache is seeded. All signature, claim,
            // nonce, exchange and route checks are the production code.
            let verifier =
                OidcIdentityVerifier::signed_browser_fixture(PROVIDER_ISSUER, "upstream-fixture");
            let router = browser_router_inner(
                native.clone(),
                pending,
                LoginMode::Oidc {
                    login: login.clone(),
                    verifier: Arc::new(verifier),
                    consent: explicit.then(|| {
                        Arc::new(
                            BrowserConsentStore::new(2, Duration::from_secs(60))
                                .expect("consent fixture"),
                        )
                    }),
                },
                PROVIDER,
                PROVIDER_ISSUER,
            )
            .expect("router");
            let (state, cookie, expected_nonce) = start_with_nonce(&router).await;
            let expected_nonce = expected_nonce.expect("OIDC nonce");
            *nonce.lock().expect("fixture nonce") = if correct_nonce {
                expected_nonce
            } else {
                "wrong-fixture-nonce".to_owned()
            };
            let callback = format!(
                "{CALLBACK_PATH}?{}",
                query(&[("state", &state), ("code", "offline-code")])
            );
            let mut response = send(&router, &callback, Some(&cookie)).await;
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            if explicit && correct_nonce {
                assert_eq!(response.status(), StatusCode::OK);
                assert!(!response.headers().contains_key(LOCATION));
                assert_eq!(login.consents.load(Ordering::SeqCst), 0);
                assert!(native.state.lock().expect("state").codes.is_empty());
                let consent_cookie = response
                    .headers()
                    .get_all(SET_COOKIE)
                    .iter()
                    .find(|header| {
                        header
                            .to_str()
                            .expect("cookie")
                            .starts_with("__Host-mcp-consent-")
                    })
                    .expect("consent cookie")
                    .to_str()
                    .expect("cookie")
                    .split(';')
                    .next()
                    .expect("pair")
                    .to_owned();
                let old_response = std::mem::replace(&mut response, invalid_request());
                let body = axum::body::to_bytes(old_response.into_body(), 16384)
                    .await
                    .expect("page");
                let page = std::str::from_utf8(&body).expect("HTML");
                assert!(page.contains("signed-fixture-subject"));
                assert!(!page.contains("offline-fixture-token"));
                let handle = page
                    .split("name=\"handle\" value=\"")
                    .nth(1)
                    .expect("handle")
                    .split('"')
                    .next()
                    .expect("value");
                let payload = format!(
                    "handle={handle}&decision={}",
                    if approve { "approve" } else { "deny" }
                );
                for (origin, proof, body) in [
                    (
                        "https://wrong.example",
                        consent_cookie.as_str(),
                        payload.clone(),
                    ),
                    ("https://mcp.example", cookie.as_str(), payload.clone()),
                    (
                        "https://mcp.example",
                        consent_cookie.as_str(),
                        format!("{payload}&decision=approve"),
                    ),
                ] {
                    let request = Request::post(CONSENT_PATH)
                        .header(ORIGIN, origin)
                        .header(COOKIE, proof)
                        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Body::from(body))
                        .expect("request");
                    assert_eq!(
                        router
                            .clone()
                            .oneshot(request)
                            .await
                            .expect("router")
                            .status(),
                        StatusCode::BAD_REQUEST
                    );
                    assert!(native.state.lock().expect("state").codes.is_empty());
                }
                for replay in [false, true] {
                    let request = Request::post(CONSENT_PATH)
                        .header(ORIGIN, "https://mcp.example")
                        .header(COOKIE, consent_cookie.as_str())
                        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Body::from(payload.clone()))
                        .expect("request");
                    let decision = router.clone().oneshot(request).await.expect("router");
                    if replay {
                        assert_eq!(decision.status(), StatusCode::BAD_REQUEST);
                    } else {
                        response = decision;
                    }
                }
            }
            assert_eq!(
                login.consents.load(Ordering::SeqCst),
                usize::from(correct_nonce && (!explicit || approve))
            );
            if correct_nonce && approve {
                assert_eq!(response.status(), StatusCode::SEE_OTHER);
                let location = response.headers()[LOCATION].to_str().expect("redirect");
                assert!(!location.contains("offline-fixture-token"));
                let url = Url::parse(location).expect("redirect URL");
                let pairs: std::collections::BTreeMap<_, _> = url.query_pairs().collect();
                assert_eq!(pairs["state"], "original-client-state");
                let tokens = native
                    .exchange_code("fixture", REDIRECT, RESOURCE, &pairs["code"], VERIFIER)
                    .expect("local code");
                let grant = native
                    .verified_grant(tokens.access_token.expose_secret())
                    .expect("verified grant");
                assert_eq!(grant.subject, "signed-fixture-subject");
                assert_eq!(grant.credentials.as_str(), "signed-fixture-credentials");
                assert!(native
                    .exchange_code("fixture", REDIRECT, RESOURCE, &pairs["code"], VERIFIER)
                    .is_err());
            } else if correct_nonce && explicit {
                assert_eq!(response.status(), StatusCode::SEE_OTHER);
                let location = &response.headers()[LOCATION];
                assert!(location.is_sensitive());
                let location = location.to_str().expect("redirect");
                let mut url = Url::parse(location).expect("redirect URL");
                let pairs: std::collections::BTreeMap<_, _> =
                    url.query_pairs().into_owned().collect();
                assert_eq!(pairs.len(), 2);
                assert_eq!(pairs["state"], "original-client-state");
                assert_eq!(pairs["error"], "access_denied");
                url.set_query(None);
                assert_eq!(url.as_str(), REDIRECT);
                let state = native.state.lock().expect("state");
                assert!(state.pending.is_empty());
                assert!(state.codes.is_empty());
                assert!(state.grants.is_empty());
            } else {
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                assert!(!response.headers().contains_key(LOCATION));
                assert!(native.state.lock().expect("state").codes.is_empty());
            }
            assert_eq!(
                send(&router, &callback, Some(&cookie)).await.status(),
                StatusCode::BAD_REQUEST
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            server.abort();
        }
    }

    #[tokio::test]
    async fn browser_callback_is_single_use_and_requires_verified_consent() {
        for consent in [false, true] {
            let calls = Arc::new(AtomicUsize::new(0));
            let calls_for_server = Arc::clone(&calls);
            let provider = Router::new().route(
                "/token",
                post(move || async move {
                    calls_for_server.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({
                        "access_token": "offline-fixture-token",
                        "token_type": "Bearer",
                        "scope": "provider.read",
                        "expires_in": 60
                    }))
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("loopback");
            let token_url = format!(
                "http://{}/token",
                listener.local_addr().expect("bound address")
            );
            let server = tokio::spawn(async move {
                axum::serve(listener, provider)
                    .await
                    .expect("fixture server");
            });
            let (native, pending) = fixture();
            let login = Arc::new(FixtureLogin {
                client: OAuthClientConfig::new_allow_insecure_loopback(
                    "upstream-fixture",
                    None,
                    PROVIDER,
                    token_url,
                )
                .expect("offline provider"),
                verifies: AtomicUsize::new(0),
                consent,
            });
            let router = browser_router(
                Arc::clone(&native),
                pending,
                login.clone(),
                PROVIDER,
                PROVIDER_ISSUER,
            )
            .expect("router");
            let (state, cookie) = start(&router).await;
            let (other_state, other_cookie) = start(&router).await;
            let callback = format!(
                "{CALLBACK_PATH}?{}",
                query(&[("state", &state), ("code", "offline-code")])
            );
            for wrong in [None, Some(other_cookie.as_str())] {
                let response = send(&router, &callback, wrong).await;
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                assert!(!response.headers().contains_key(SET_COOKIE));
            }
            let duplicate = format!("{callback}&state=duplicate");
            assert_eq!(
                send(&router, &duplicate, Some(&cookie)).await.status(),
                StatusCode::BAD_REQUEST
            );
            let wrong_issuer = format!("{callback}&iss=https%3A%2F%2Fwrong.example");
            assert_eq!(
                send(&router, &wrong_issuer, Some(&cookie)).await.status(),
                StatusCode::BAD_REQUEST
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            let response = send(&router, &callback, Some(&cookie)).await;
            assert!(response.headers()[SET_COOKIE]
                .to_str()
                .expect("clear")
                .contains("Max-Age=0"));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(login.verifies.load(Ordering::SeqCst), 1);
            if consent {
                assert_eq!(response.status(), StatusCode::SEE_OTHER);
                let location = response.headers()[LOCATION]
                    .to_str()
                    .expect("local redirect");
                assert!(!location.contains("offline-fixture-token"));
                let url = Url::parse(location).expect("redirect");
                let pairs: std::collections::BTreeMap<_, _> = url.query_pairs().collect();
                assert_eq!(pairs["state"], "original-client-state");
                let tokens = native
                    .exchange_code("fixture", REDIRECT, RESOURCE, &pairs["code"], VERIFIER)
                    .expect("local code");
                let grant = native
                    .verified_grant(tokens.access_token.expose_secret())
                    .expect("verified grant");
                assert_eq!(grant.subject, "verified-fixture-subject");
                assert_eq!(grant.credentials.as_str(), "offline-fixture-credentials");
            } else {
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                assert!(!response.headers().contains_key(LOCATION));
            }
            assert_eq!(
                send(&router, &callback, Some(&cookie)).await.status(),
                StatusCode::BAD_REQUEST
            );
            let denied = format!(
                "{CALLBACK_PATH}?{}",
                query(&[("state", &other_state), ("error", "access_denied")])
            );
            let response = send(&router, &denied, Some(&other_cookie)).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(response.headers()[SET_COOKIE]
                .to_str()
                .expect("clear")
                .contains("Max-Age=0"));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(login.verifies.load(Ordering::SeqCst), 1);
            assert!(native.state.lock().expect("state").pending.is_empty());
            server.abort();
        }
    }
}
