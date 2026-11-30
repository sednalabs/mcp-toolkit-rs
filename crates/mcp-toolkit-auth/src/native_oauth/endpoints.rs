//! Bounded public-client token and local revocation HTTP routes.
//!
//! Mount behind the application's HTTPS transport admission and rate limits.
//! These routes do not implement upstream login, consent, callback, discovery,
//! provider revocation, or distributed custody.

use std::{collections::BTreeMap, fmt, sync::Arc};

use axum::{
    extract::{rejection::FormRejection, DefaultBodyLimit, State},
    http::{
        header::{AUTHORIZATION, CACHE_CONTROL, PRAGMA, PROXY_AUTHORIZATION},
        HeaderMap, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::post,
    Form, Json, Router,
};
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};

use super::{valid_scope, NativeOAuthError, NativeOAuthStore, NativeTokenResponse};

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
    Router::new()
        .route("/oauth/token", post(token::<C>))
        .route("/oauth/revoke", post(revoke::<C>))
        .layer(DefaultBodyLimit::max(MAX_FORM_BYTES))
        .with_state(store)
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

fn public_client<'a, C>(
    store: &NativeOAuthStore<C>,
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
    store
        .config
        .clients
        .iter()
        .any(|client| client.client_id == client_id)
        .then_some(client_id)
}

async fn token<C: Send + Sync + 'static>(
    State(store): State<Arc<NativeOAuthStore<C>>>,
    headers: HeaderMap,
    form: Result<Form<UniqueForm>, FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return invalid_request();
    };
    let Some(client_id) = public_client(&store, &headers, &form) else {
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
            token_reply(store.exchange_code(client_id, redirect, resource, code, verifier))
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
            token_reply(store.refresh(client_id, resource, refresh_token, scopes.as_ref()))
        }
        Some(_) => error(StatusCode::BAD_REQUEST, "unsupported_grant_type"),
        None => invalid_request(),
    }
}

async fn revoke<C: Send + Sync + 'static>(
    State(store): State<Arc<NativeOAuthStore<C>>>,
    headers: HeaderMap,
    form: Result<Form<UniqueForm>, FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return invalid_request();
    };
    let Some(client_id) = public_client(&store, &headers, &form) else {
        return error(StatusCode::BAD_REQUEST, "invalid_client");
    };
    let Some(token) = form_value(&form, "token") else {
        return invalid_request();
    };
    match store.revoke(client_id, token) {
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
    use crate::native_oauth::{
        digest, NativeAuthorizationRequest, NativeOAuthConfig, NativeOAuthLimits,
        NativePublicClient,
    };
    use axum::{
        body::{to_bytes, Body},
        http::{header::CONTENT_TYPE, Request},
    };
    use std::{collections::BTreeSet, time::Duration};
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
