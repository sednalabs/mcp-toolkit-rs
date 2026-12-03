//! Bounded public-client authorization, token and local revocation HTTP routes.
//!
//! Mount behind the application's HTTPS transport admission and rate limits.
//! Authorization admission delegates login preparation to a trusted adapter.
//! Consent, callback verification, provider revocation and distributed
//! custody remain application responsibilities.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
};

use axum::{
    extract::{rejection::FormRejection, DefaultBodyLimit, Query, State},
    http::{
        header::{
            AUTHORIZATION, CACHE_CONTROL, LOCATION, PRAGMA, PROXY_AUTHORIZATION, REFERRER_POLICY,
        },
        HeaderMap, HeaderValue, StatusCode, Uri,
    },
    response::{IntoResponse, Response},
    routing::{get, post},
    Form, Json, Router,
};
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};

use super::{
    valid_scope, valid_url, NativeAuthorizationRequest, NativeOAuthBackend, NativeOAuthConfig,
    NativeOAuthError, NativeOAuthStore, NativeTokenResponse,
};
use crate::upstream_oauth::SecretString;

#[cfg(test)]
use super::digest;

pub mod browser;

const MAX_FORM_BYTES: usize = 8192;

struct UniqueForm(BTreeMap<String, String>);

impl<'de> Deserialize<'de> for UniqueForm {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueFields;

        impl<'de> Visitor<'de> for UniqueFields {
            type Value = UniqueForm;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("unique OAuth form fields")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut fields = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, String>()? {
                    if fields.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate OAuth form field"));
                    }
                }
                Ok(UniqueForm(fields))
            }
        }

        deserializer.deserialize_map(UniqueFields)
    }
}

/// Construct token and revocation routes for a trusted native grant store.
///
/// Only static public clients using form-encoded requests are supported.
/// The caller must advertise these exact paths only when its verified login
/// and consent callback is available. Do not mount on an unauthenticated
/// plaintext public listener or treat these endpoints as upstream revocation.
pub fn token_router<C: Send + Sync + 'static>(store: Arc<NativeOAuthStore<C>>) -> Router {
    token_router_with_backend(store)
}

/// Mount the same bounded token routes over a trusted asynchronous backend.
/// # Security
/// Use the same backend and immutable policy for admission and verification.
/// Never fall back to process-local state on backend failure.
pub fn token_router_with_backend<C: Send + Sync + 'static>(
    store: Arc<dyn NativeOAuthBackend<C>>,
) -> Router {
    Router::new()
        .route("/oauth/token", post(token::<C>))
        .route("/oauth/revoke", post(revoke::<C>))
        .layer(DefaultBodyLimit::max(MAX_FORM_BYTES))
        .with_state(store)
}

/// Construct RFC 8414 and RFC 9728 discovery for the static public-client
/// native OAuth routes. Metadata is derived from immutable store configuration,
/// never from Host or forwarded headers.
///
/// # Errors
/// Rejects non-root issuers, cross-origin resources, query-bearing URLs and
/// resource paths that cannot be mounted as literal Axum routes.
/// # Security
/// Mount only alongside the complete verified login/consent callback, token
/// and revocation routes. This advertises neither dynamic registration nor
/// upstream provider revocation. All advertised URLs must be externally reachable.
pub fn discovery_router<C>(store: &NativeOAuthStore<C>) -> Result<Router, NativeOAuthError> {
    discovery_router_for_config(&store.config)
}

/// Derive discovery from the same validated backend that issues local tokens.
/// # Errors
/// Rejects unsupported issuer or resource URLs.
pub fn discovery_router_with_backend<C: Send + Sync + 'static>(
    store: &dyn NativeOAuthBackend<C>,
) -> Result<Router, NativeOAuthError> {
    discovery_router_for_config(store.config())
}

fn discovery_router_for_config(config: &NativeOAuthConfig) -> Result<Router, NativeOAuthError> {
    let issuer =
        reqwest::Url::parse(&config.issuer).map_err(|_| NativeOAuthError::InvalidConfiguration)?;
    let resource = reqwest::Url::parse(&config.resource)
        .map_err(|_| NativeOAuthError::InvalidConfiguration)?;
    if issuer.path() != "/"
        || issuer.query().is_some()
        || resource.query().is_some()
        || issuer.origin() != resource.origin()
        || !resource.path().bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'_' | b'~')
        })
        || resource.path().contains("//")
    {
        return Err(NativeOAuthError::InvalidConfiguration);
    }
    let endpoint = |path| {
        issuer
            .join(path)
            .map(|url| url.to_string())
            .map_err(|_| NativeOAuthError::InvalidConfiguration)
    };
    let scopes: BTreeSet<_> = config
        .clients
        .iter()
        .flat_map(|client| client.scopes.iter().cloned())
        .collect();
    let authorization_metadata = json!({
        "issuer": config.issuer,
        "authorization_endpoint": endpoint("/oauth/authorize")?,
        "token_endpoint": endpoint("/oauth/token")?,
        "revocation_endpoint": endpoint("/oauth/revoke")?,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": scopes,
    });
    let resource_metadata = json!({
        "resource": config.resource,
        "authorization_servers": [config.issuer],
        "bearer_methods_supported": ["header"],
        "scopes_supported": scopes,
    });
    let resource_path = if resource.path() == "/" {
        "/.well-known/oauth-protected-resource".to_owned()
    } else {
        format!("/.well-known/oauth-protected-resource{}", resource.path())
    };
    Ok(Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || async move { reply(StatusCode::OK, authorization_metadata) }),
        )
        .route(
            &resource_path,
            get(move || async move { reply(StatusCode::OK, resource_metadata) }),
        ))
}

/// Trusted provider login integration. The application must bind the pending
/// transaction to its upstream PKCE state and browser session, and verify the
/// provider identity and actual consent before completing the local grant.
#[async_trait::async_trait]
pub trait NativeLoginStarter: Send + Sync {
    /// Start login for validated client and scope parameters.
    ///
    /// # Errors
    /// Return an error if upstream state cannot be securely prepared.
    /// # Security
    /// Keep the transaction secret in server-side custody. Return only the
    /// upstream browser authorization URL; never put the transaction into it.
    async fn start(
        &self,
        transaction: SecretString,
        client_id: String,
        scopes: BTreeSet<String>,
    ) -> Result<SecretString, NativeOAuthError>;
}

/// Construct authorization admission with a trusted upstream login adapter.
///
/// # Errors
/// Rejects invalid or insecure configured provider authorization URLs.
/// # Security
/// Mount only behind HTTPS admission and rate limits. The adapter must bind
/// browser state and verify identity and consent; this route issues no code
/// or tokens. Only the configured provider origin and path may be redirected to.
pub fn authorization_router<C: Send + Sync + 'static>(
    store: Arc<NativeOAuthStore<C>>,
    starter: Arc<dyn NativeLoginStarter>,
    provider_endpoint: &str,
) -> Result<Router, NativeOAuthError> {
    authorization_router_with_backend(store, starter, provider_endpoint)
}

/// Mount authorization admission over a trusted asynchronous backend.
/// # Errors
/// Rejects unsafe provider configuration.
/// # Security
/// The provider adapter must bind and independently verify browser login.
pub fn authorization_router_with_backend<C: Send + Sync + 'static>(
    store: Arc<dyn NativeOAuthBackend<C>>,
    starter: Arc<dyn NativeLoginStarter>,
    provider_endpoint: &str,
) -> Result<Router, NativeOAuthError> {
    if !valid_url(provider_endpoint, false) {
        return Err(NativeOAuthError::InvalidConfiguration);
    }
    let endpoint = reqwest::Url::parse(provider_endpoint)
        .map_err(|_| NativeOAuthError::InvalidConfiguration)?;
    Ok(Router::new()
        .route(
            "/oauth/authorize",
            get(authorize::<C>).head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        )
        .with_state((store, starter, endpoint)))
}

fn authorization_request(form: &UniqueForm) -> Option<NativeAuthorizationRequest> {
    const FIELDS: &[&str] = &[
        "response_type",
        "client_id",
        "redirect_uri",
        "resource",
        "state",
        "scope",
        "code_challenge",
        "code_challenge_method",
    ];
    if form.0.keys().any(|key| !FIELDS.contains(&key.as_str()))
        || form_value(form, "response_type") != Some("code")
        || form_value(form, "code_challenge_method") != Some("S256")
    {
        return None;
    }
    let scope = form_value(form, "scope")?;
    if !scope.split(' ').all(valid_scope) {
        return None;
    }
    Some(NativeAuthorizationRequest {
        client_id: form_value(form, "client_id")?.to_owned(),
        redirect_uri: form_value(form, "redirect_uri")?.to_owned(),
        resource: form_value(form, "resource")?.to_owned(),
        state: form_value(form, "state")?.to_owned(),
        scopes: scope.split(' ').map(str::to_owned).collect(),
        s256_challenge: form_value(form, "code_challenge")?.to_owned(),
    })
}

type AuthorizationState<C> = (
    Arc<dyn NativeOAuthBackend<C>>,
    Arc<dyn NativeLoginStarter>,
    reqwest::Url,
);

async fn authorize<C: Send + Sync + 'static>(
    State((store, starter, endpoint)): State<AuthorizationState<C>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if uri.query().is_none_or(|query| query.len() > MAX_FORM_BYTES)
        || headers.contains_key(AUTHORIZATION)
        || headers.contains_key(PROXY_AUTHORIZATION)
    {
        return invalid_request();
    }
    let Ok(Query(form)) = Query::<UniqueForm>::try_from_uri(&uri) else {
        return invalid_request();
    };
    let Some(request) = authorization_request(&form) else {
        return invalid_request();
    };
    let client_id = request.client_id.clone();
    let scopes = request.scopes.clone();
    let transaction = match store.begin(request).await {
        Ok(transaction) => transaction,
        Err(err) => return store_error(err),
    };
    let result = starter.start(transaction.clone(), client_id, scopes).await;
    if let Ok(url) = result {
        let raw = url.expose_secret();
        let location = valid_url(raw, false)
            .then(|| reqwest::Url::parse(raw).ok())
            .flatten()
            .filter(|url| {
                url.origin() == endpoint.origin()
                    && url.path() == endpoint.path()
                    && !raw.contains(transaction.expose_secret())
                    && !url.query_pairs().any(|(key, value)| {
                        key.contains(transaction.expose_secret())
                            || value.contains(transaction.expose_secret())
                    })
            })
            .and_then(|url| HeaderValue::from_str(url.as_str()).ok());
        if let Some(location) = location {
            return (
                StatusCode::SEE_OTHER,
                [
                    (LOCATION, location),
                    (CACHE_CONTROL, HeaderValue::from_static("no-store")),
                    (PRAGMA, HeaderValue::from_static("no-cache")),
                    (REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
                ],
            )
                .into_response();
        }
    }
    // Do not retain a local pending authorization when upstream login failed.
    let _ = store
        .pending_request(transaction.expose_secret(), true)
        .await;
    error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
}

fn reply(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(CACHE_CONTROL, "no-store"), (PRAGMA, "no-cache")],
        Json(body),
    )
        .into_response()
}

fn error(status: StatusCode, code: &str) -> Response {
    reply(status, json!({"error": code}))
}

fn invalid_request() -> Response {
    error(StatusCode::BAD_REQUEST, "invalid_request")
}

fn store_error(err: NativeOAuthError) -> Response {
    match err {
        NativeOAuthError::InvalidGrant => error(StatusCode::BAD_REQUEST, "invalid_grant"),
        NativeOAuthError::InvalidRequest => invalid_request(),
        NativeOAuthError::Capacity
        | NativeOAuthError::Unavailable
        | NativeOAuthError::InvalidConfiguration => {
            error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
    }
}

fn token_reply(result: Result<NativeTokenResponse, NativeOAuthError>) -> Response {
    match result {
        Ok(tokens) => reply(
            StatusCode::OK,
            json!({
                "token_type": "Bearer",
                "access_token": tokens.access_token.expose_secret(),
                "refresh_token": tokens.refresh_token.expose_secret(),
                "expires_in": tokens.expires_in,
                "scope": tokens.scope,
            }),
        ),
        Err(err) => store_error(err),
    }
}

fn form_value<'a>(form: &'a UniqueForm, key: &str) -> Option<&'a str> {
    form.0
        .get(key)
        .map(String::as_str)
        .filter(|v| !v.is_empty())
}

fn public_client<'a>(
    config: &NativeOAuthConfig,
    headers: &HeaderMap,
    form: &'a UniqueForm,
) -> Option<&'a str> {
    if headers.contains_key(AUTHORIZATION)
        || headers.contains_key(PROXY_AUTHORIZATION)
        || form.0.contains_key("client_secret")
        || form.0.contains_key("client_assertion")
        || form.0.contains_key("client_assertion_type")
    {
        return None;
    }
    let client_id = form_value(form, "client_id")?;
    config
        .clients
        .iter()
        .any(|client| client.client_id == client_id)
        .then_some(client_id)
}

async fn token<C: Send + Sync + 'static>(
    State(store): State<Arc<dyn NativeOAuthBackend<C>>>,
    headers: HeaderMap,
    form: Result<Form<UniqueForm>, FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return invalid_request();
    };
    let Some(client_id) = public_client(store.config(), &headers, &form) else {
        return error(StatusCode::BAD_REQUEST, "invalid_client");
    };
    let Some(resource) = form_value(&form, "resource") else {
        return invalid_request();
    };
    match form_value(&form, "grant_type") {
        Some("authorization_code") => {
            let (Some(code), Some(redirect), Some(verifier)) = (
                form_value(&form, "code"),
                form_value(&form, "redirect_uri"),
                form_value(&form, "code_verifier"),
            ) else {
                return invalid_request();
            };
            if form.0.contains_key("refresh_token") || form.0.contains_key("scope") {
                return invalid_request();
            }
            token_reply(
                store
                    .exchange_code(client_id, redirect, resource, code, verifier)
                    .await,
            )
        }
        Some("refresh_token") => {
            let Some(refresh_token) = form_value(&form, "refresh_token") else {
                return invalid_request();
            };
            if ["code", "code_verifier", "redirect_uri"]
                .iter()
                .any(|key| form.0.contains_key(*key))
            {
                return invalid_request();
            }
            let scopes = if let Some(value) = form.0.get("scope") {
                if !value.split(' ').all(valid_scope) {
                    return error(StatusCode::BAD_REQUEST, "invalid_scope");
                }
                Some(value.split(' ').map(str::to_owned).collect())
            } else {
                None
            };
            token_reply(
                store
                    .refresh(client_id, resource, refresh_token, scopes.as_ref())
                    .await,
            )
        }
        Some(_) => error(StatusCode::BAD_REQUEST, "unsupported_grant_type"),
        None => invalid_request(),
    }
}

async fn revoke<C: Send + Sync + 'static>(
    State(store): State<Arc<dyn NativeOAuthBackend<C>>>,
    headers: HeaderMap,
    form: Result<Form<UniqueForm>, FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return invalid_request();
    };
    let Some(client_id) = public_client(store.config(), &headers, &form) else {
        return error(StatusCode::BAD_REQUEST, "invalid_client");
    };
    let Some(token) = form_value(&form, "token") else {
        return invalid_request();
    };
    match store.revoke(client_id, token).await {
        Ok(()) => (
            StatusCode::OK,
            [(CACHE_CONTROL, "no-store"), (PRAGMA, "no-cache")],
        )
            .into_response(),
        Err(err) => store_error(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_oauth::{NativeOAuthConfig, NativeOAuthLimits, NativePublicClient};
    use axum::{
        body::{to_bytes, Body},
        http::{header::CONTENT_TYPE, Request},
    };
    use std::time::Duration;
    use tower::ServiceExt;

    const RESOURCE: &str = "https://mcp.example/mcp";
    const REDIRECT: &str = "http://127.0.0.1:5555/callback";
    const VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    fn fixture() -> Arc<NativeOAuthStore<String>> {
        Arc::new(
            NativeOAuthStore::new(NativeOAuthConfig {
                issuer: "https://mcp.example".into(),
                resource: RESOURCE.into(),
                clients: vec![NativePublicClient {
                    client_id: "fixture".into(),
                    redirect_uris: vec![REDIRECT.into()],
                    scopes: BTreeSet::from(["read".into()]),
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
            .expect("valid offline grant store"),
        )
    }

    fn form(fields: &[(&str, &str)]) -> String {
        let mut url = reqwest::Url::parse("https://fixture.example").unwrap();
        url.query_pairs_mut().extend_pairs(fields.iter().copied());
        url.query().unwrap().to_owned()
    }

    async fn send(router: &Router, path: &str, body: String) -> (StatusCode, String) {
        let response = router
            .clone()
            .oneshot(
                Request::post(path)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[PRAGMA], "no-cache");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), MAX_FORM_BYTES)
            .await
            .unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn discovery_advertises_only_configured_native_capabilities() {
        let store = fixture();
        let router = discovery_router(&store).unwrap();
        for (path, expected) in [
            (
                "/.well-known/oauth-authorization-server",
                json!({
                    "issuer": "https://mcp.example",
                    "authorization_endpoint": "https://mcp.example/oauth/authorize",
                    "token_endpoint": "https://mcp.example/oauth/token",
                    "revocation_endpoint": "https://mcp.example/oauth/revoke",
                    "response_types_supported": ["code"],
                    "response_modes_supported": ["query"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": ["none"],
                    "revocation_endpoint_auth_methods_supported": ["none"],
                    "scopes_supported": ["read"],
                }),
            ),
            (
                "/.well-known/oauth-protected-resource/mcp",
                json!({
                    "resource": RESOURCE,
                    "authorization_servers": ["https://mcp.example"],
                    "bearer_methods_supported": ["header"],
                    "scopes_supported": ["read"],
                }),
            ),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::get(path)
                        .header("host", "untrusted.example")
                        .header("x-forwarded-host", "untrusted.example")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), MAX_FORM_BYTES)
                .await
                .unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
        }
    }

    #[test]
    fn discovery_rejects_unsupported_mount_configurations() {
        for (issuer, resource) in [
            ("https://mcp.example/issuer", RESOURCE),
            ("https://mcp.example?query=x", RESOURCE),
            ("https://mcp.example", "https://other.example/mcp"),
            ("https://mcp.example", "https://mcp.example/mcp?query=x"),
            ("https://mcp.example", "https://mcp.example/{tenant}"),
            ("https://mcp.example", "https://mcp.example//mcp"),
        ] {
            let mut store = Arc::try_unwrap(fixture()).unwrap();
            store.config.issuer = issuer.into();
            store.config.resource = resource.into();
            assert!(matches!(
                discovery_router(&store),
                Err(NativeOAuthError::InvalidConfiguration)
            ));
        }
    }

    struct FixtureLogin {
        calls: std::sync::atomic::AtomicUsize,
        url: &'static str,
    }

    #[async_trait::async_trait]
    impl NativeLoginStarter for FixtureLogin {
        async fn start(
            &self,
            _transaction: SecretString,
            client_id: String,
            scopes: BTreeSet<String>,
        ) -> Result<SecretString, NativeOAuthError> {
            assert_eq!(client_id, "fixture");
            assert_eq!(scopes, BTreeSet::from(["read".into()]));
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(SecretString::new(self.url))
        }
    }

    fn authorization_query() -> String {
        form(&[
            ("response_type", "code"),
            ("client_id", "fixture"),
            ("resource", RESOURCE),
            ("redirect_uri", REDIRECT),
            ("state", "fixture-state"),
            ("scope", "read"),
            ("code_challenge", &digest(VERIFIER)),
            ("code_challenge_method", "S256"),
        ])
    }

    async fn send_authorize(router: &Router, query: &str) -> Response {
        router
            .clone()
            .oneshot(
                Request::get(format!("/oauth/authorize?{query}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn authorization_admission_rejects_invalid_client_parameters_before_login() {
        use std::sync::atomic::Ordering;

        let store = fixture();
        let starter = Arc::new(FixtureLogin {
            calls: std::sync::atomic::AtomicUsize::new(0),
            url: "https://provider.example/login?state=upstream-fixture&hint=café",
        });
        let router = authorization_router(
            store.clone(),
            starter.clone(),
            "https://provider.example/login",
        )
        .unwrap();
        let query = authorization_query();
        for invalid in [
            format!("{query}&client_id=fixture"),
            format!("{query}&request_uri=https://other.example"),
            query.replace("S256", "plain"),
            query.replace("scope=read", "scope=write"),
            query.replace("client_id=fixture", "client_id=other"),
            format!("{query}&oversized={}", "x".repeat(MAX_FORM_BYTES)),
        ] {
            let response = send_authorize(&router, &invalid).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(!response.headers().contains_key(LOCATION));
        }
        assert_eq!(starter.calls.load(Ordering::SeqCst), 0);
        let response = send_authorize(&router, &query).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers()[LOCATION],
            "https://provider.example/login?state=upstream-fixture&hint=caf%C3%A9"
        );
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[REFERRER_POLICY], "no-referrer");
        assert_eq!(starter.calls.load(Ordering::SeqCst), 1);
        assert_eq!(store.state.lock().unwrap().pending.len(), 1);
    }

    #[tokio::test]
    async fn authorization_admission_discards_pending_on_untrusted_redirect() {
        use std::sync::atomic::Ordering;

        let store = fixture();
        let starter = Arc::new(FixtureLogin {
            calls: std::sync::atomic::AtomicUsize::new(0),
            url: "https://other.example/login?state=fixture",
        });
        let router = authorization_router(
            store.clone(),
            starter.clone(),
            "https://provider.example/login",
        )
        .unwrap();
        for _ in 0..3 {
            let response = send_authorize(&router, &authorization_query()).await;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(!response.headers().contains_key(LOCATION));
        }
        assert_eq!(starter.calls.load(Ordering::SeqCst), 3);
        assert!(store.state.lock().unwrap().pending.is_empty());
    }

    #[tokio::test]
    async fn native_public_client_token_http_round_trip() {
        let store = fixture();
        let pending = store
            .begin(NativeAuthorizationRequest {
                client_id: "fixture".into(),
                redirect_uri: REDIRECT.into(),
                resource: RESOURCE.into(),
                state: "fixture-state".into(),
                scopes: BTreeSet::from(["read".into()]),
                s256_challenge: digest(VERIFIER),
            })
            .unwrap();
        let redirect = store
            .complete(
                pending.expose_secret(),
                "verified-fixture".into(),
                &BTreeSet::from(["read".into()]),
                Arc::new("upstream-private-fixture".into()),
            )
            .unwrap();
        let url = reqwest::Url::parse(redirect.expose_secret()).unwrap();
        let code = url
            .query_pairs()
            .find(|(key, _)| key == "code")
            .unwrap()
            .1
            .into_owned();
        let router = token_router(store.clone());
        let request = form(&[
            ("grant_type", "authorization_code"),
            ("client_id", "fixture"),
            ("resource", RESOURCE),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
            ("code", &code),
        ]);
        let (status, body) = send(&router, "/oauth/token", request.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.contains("upstream-private-fixture"));
        let tokens: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(tokens["token_type"], "Bearer");
        let access = tokens["access_token"].as_str().unwrap();
        let refresh = tokens["refresh_token"].as_str().unwrap();
        assert_eq!(
            store.verified_grant(access).unwrap().subject,
            "verified-fixture"
        );
        let (status, body) = send(
            &router,
            "/oauth/token",
            form(&[
                ("grant_type", "refresh_token"),
                ("client_id", "fixture"),
                ("resource", RESOURCE),
                ("refresh_token", refresh),
            ]),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(store.verified_grant(access).is_err());
        let rotated: Value = serde_json::from_str(&body).unwrap();
        let new_access = rotated["access_token"].as_str().unwrap();
        let (status, _) = send(
            &router,
            "/oauth/revoke",
            form(&[("client_id", "fixture"), ("token", new_access)]),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(store.verified_grant(new_access).is_err());
        let (status, _) = send(&router, "/oauth/token", request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn malformed_public_client_forms_fail_without_echoing_values() {
        let router = token_router(fixture());
        for (request, expected) in [
            (
                "client_id=fixture&client_id=fixture".into(),
                "invalid_request",
            ),
            (
                "client_id=fixture&ignored=one&ignored=two".into(),
                "invalid_request",
            ),
            (
                "client_id=fixture&client_secret=private-fixture".into(),
                "invalid_client",
            ),
            ("client_id=other".into(), "invalid_client"),
            ("client_id=fixture".into(), "invalid_request"),
            (
                format!("ignored={}", "x".repeat(MAX_FORM_BYTES)),
                "invalid_request",
            ),
        ] {
            let (status, body) = send(&router, "/oauth/token", request).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(
                serde_json::from_str::<Value>(&body).unwrap()["error"],
                expected
            );
            assert!(!body.contains("private-fixture"));
        }
        let (status, _) = send(
            &router,
            "/oauth/revoke",
            "client_id=fixture&token=unknown-fixture".into(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
}
