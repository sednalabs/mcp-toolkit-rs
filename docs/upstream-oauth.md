# Upstream OAuth

`mcp_toolkit_auth::upstream_oauth` is for MCP servers that need to call an
upstream API with user or operator consent. It is separate from MCP Auth:

- MCP Auth proves that a client may call the MCP server.
- Upstream OAuth proves that the MCP server may call a provider API.

The `upstream` name is intentional: it marks server-to-provider API
authorization, not inbound MCP authorization. Treat the module path as alpha API
until the first non-alpha `0.1.0` release.

A hosted MCP server can use both. Keep the tool names, configuration, and docs
clear so operators know which side of the boundary they are changing.

For operator-facing setup, profile, quota-project, service-account, and MCP
client configuration guidance, use
`docs/provider-auth-and-client-config.md`.

## Recommended Server Shape

For provider APIs such as Google Search Console or Google Analytics, expose a
small setup surface:

- `auth_status`: reports configured credential sources, selected scopes, cache
  presence, and optional token-acquisition proof without returning tokens;
- `auth_browser_login`: starts or runs an explicit browser login flow;
- `auth_reauth`: repeats browser login with provider-specific forced consent
  when the refresh token is invalid or stale;
- `auth_logout`: removes the local cache and explains provider-side revocation
  separately;
- `auth_probe`: calls a low-cost read-only endpoint to prove upstream access.

Data tools should never open a browser. They should either use a configured
credential source or return a next-step error that points to the setup tool.

## Google Browser OAuth Defaults

For Google upstream APIs, the toolkit provides:

- `google_oauth_client_from_file` / `google_oauth_client_from_slice` for
  downloaded OAuth client JSON;
- `google_authorized_user_adc_from_file` /
  `google_authorized_user_adc_from_slice` for server-specific gcloud
  authorized-user ADC files;
- `save_google_authorized_user_adc` for storing a browser OAuth refresh token
  as a Google authorized-user ADC file with the toolkit's owner-only file
  safeguards;
- `LoopbackOAuthOptions::google_login()` for normal browser login with offline
  access;
- `LoopbackOAuthOptions::google_reauth()` for fresh consent when replacing a
  refresh token;
- `start_loopback_authorization` for PKCE S256 authorization-code flow using a
  local loopback callback. `PendingLoopbackAuthorization` can finish either
  from the loopback listener or from a pasted loopback callback URL, which is
  useful on SSH hosts where the browser cannot reach the remote loopback port;
- `RefreshTokenFileStore` for refresh-token cache files with Unix owner-only
  permissions and cross-platform symlink/non-file guards, including symlinked
  ancestor directories;
- `RefreshTokenProvider` for cached access-token refreshes, including
  provider-issued replacement refresh tokens.

Provider-neutral hosted deployments can use `prepare_authorization` with
`OAuthAuthorizationOptions` instead of binding a loopback listener. Use
`upstream_oauth::pending_store::PendingOAuthStore` to bind each transaction to
the verified initiating principal and trusted provider-flow configuration.
The store enforces global and per-principal capacity, an absolute lifetime
cap, bounded browser URL size, hashed state correlation and atomic single-use
consumption. Wrong-route and wrong-scope callbacks fail without consuming a
valid transaction. Use `consume_callback` with the expected flow and redirect
URI from trusted route configuration; the consumed transaction retains the
original initiating scope. If the callback is itself authenticated, use
`consume_for_scope` instead. Call `finish` with the original callback code,
state, and error fields, and persist credentials only under the bound scope.
Do not log the browser URL, state, or returned tokens, and never send tokens
back in the browser response. Cancellation removes pending local transactions
only, not previously exchanged provider credentials.

For a hosted browser flow, use `insert_browser_bound` instead of `insert`.
It generates a separate high-entropy browser secret and retains only its digest
alongside the prepared authorization. Send the secret in a transaction-specific
Secure, HttpOnly, SameSite=Lax cookie with a bounded lifetime (never in the
provider URL or callback query). Reject duplicate cookies and clear the
transaction cookie when handling the callback. Use `consume_browser_callback`
with the cookie secret, provider state and configured route/redirect URI.
Wrong-browser, wrong-route and replayed callbacks are denied; the older
callback consumption methods cannot claim a browser-bound transaction.
The browser secret is not a verified identity or consent decision: the
application must independently verify upstream identity and user consent
before issuing a local MCP authorization code. This is a process-local
custody primitive, not a complete cookie handler or deployed OAuth flow.

`PendingOAuthAuthorization` is intentionally an in-process value: it contains
the PKCE verifier and monotonic expiry state and is not serializable. A
multi-instance service must use sticky routing for the complete authorization
transaction or wrap provider-specific serializable transaction state in a
shared, encrypted coordination layer. Do not assume an arbitrary callback can
finish on a different instance.

`RefreshTokenStore` is the provider-neutral persistence boundary.
`RefreshTokenFileStore` implements it for single-host services; distributed
deployments should provide an encrypted implementation with principal/account
isolation and atomic replacement when the provider rotates refresh tokens.

The helper uses `oauth2` for authorization URL construction, PKCE, code
exchange, refresh-token exchange, and response parsing. Token endpoint HTTP is
toolkit-owned and disables redirects, so downstream servers do not need to pass
or correctly configure a lower-level HTTP client. Provider-neutral configs can
select request-body or HTTP Basic client authentication with
`OAuthClientAuthMethod`.

The Google parser accepts `installed` and `web` client-secret JSON objects, but
the easiest local trial path should use a Desktop client where possible.
Desktop clients are the normal choice for dynamic loopback ports. Web clients
work when the generated loopback redirect URI exactly matches one of the client
file's registered redirect URIs. For Google loopback web-client trials, a
registered URI without a port can also match a runtime port when the scheme,
path, and query are the same and the hosts are common loopback aliases such as
`localhost`, `127.0.0.1`, or `[::1]`. With the default callback path, register
`http://localhost/oauth/callback` or `http://127.0.0.1/oauth/callback` for that
shape. Otherwise the helper fails before sending the user into consent.

For gcloud-backed local user credentials, prefer a server-specific
`CLOUDSDK_CONFIG` directory and parse that directory's
`application_default_credentials.json` with the authorized-user ADC helper.
The conventional gcloud ADC file is global to the OS user; logging one Google
MCP in with a narrower or different scope set can replace the grant another
Google MCP expected.

When exposing a Google ADC MCP helper, build the login response with
`GoogleProviderAuthConfig::adc_login_command_contract()` and report status with
the shared `token_check`, `access_check`, `operator_scope_check`,
`adc_quota_project`, and `runtime_quota_project` fields described in
`docs/provider-auth-and-client-config.md`. Keep shared ADC as an explicit
operator choice; the default local-user path should remain server-specific.

## SSH And Headless Operation

The loopback helper returns the authorization URL and redirect URI before it
waits for completion. Servers can use that in two low-friction ways:

- a CLI command can print the URL, listen on the loopback port, and wait;
- a two-step MCP tool can return a URL/session first, then complete on a follow
  up tool call while the server keeps the pending listener.

For SSH or remote hosts, bind the callback to loopback on the remote host and
use an SSH local port forward from the browser-capable machine. Prefer a fresh
port for retry after state mismatch, stale tabs, or callback refusal.

When a port forward is not available, a CLI can ask the operator to copy the
final `http://127.0.0.1:...` browser redirect URL from the address bar and pass
it to `PendingLoopbackAuthorization::finish_with_callback_url`. Treat that URL
as secret-bearing because it contains an authorization code. Do not log it or
return it from MCP tools.

For a hosted MCP server, prefer a registered HTTPS callback and
`prepare_authorization` over exposing or forwarding the server's loopback port.
Keep the callback route narrowly scoped, bind each pending transaction to the
authenticated principal in the service-owned store, consume the transaction
before exchanging the code, and return only a generic success or failure page.

## Token Handling Rules

Do not log, return, serialize into tool output, or include in errors:

- access tokens;
- refresh tokens;
- client secrets;
- private keys;
- bearer headers;
- raw credential JSON.

Use status booleans and redacted metadata instead: client id present, cache
path, refresh-token present, scopes, expiry metadata, and last verification
result. On Unix, file-backed refresh-token caches must be owner-only. On other
platforms, prefer the user's profile-protected config directory or a
platform-native secret store when stronger local-at-rest guarantees are needed.
The file store hardens directories it creates for the cache, but it does not
chmod existing parent directories; use an app-specific cache path rather than a
shared directory when possible. Symlinked cache files or ancestor directories
are rejected so a cache path cannot silently escape the intended config tree.
When `RefreshTokenProvider::take_replacement_refresh_token()` returns metadata,
persist the replacement token, scopes, token type, and expiry promptly so
providers that rotate refresh tokens do not strand the next refresh or leave
status output stale.

## Generator Guidance

Future OpenAPI or documentation-to-MCP generators should treat upstream OAuth as
a reusable provider seam:

1. Read OAuth security schemes and scope metadata from the source document.
2. Generate setup/status/probe tools from the toolkit pattern.
3. Generate provider config and token-provider plumbing, not provider-specific
   ad hoc token exchange code.
4. Leave exact scopes, read/write profile gates, and first useful probe endpoint
   in the generated review report for maintainer confirmation.

Generated servers should default to read-only scopes when available, avoid raw
HTTP pass-through tools, and require review before exposing mutating operations.

## Native MCP OAuth grant custody

The `native_oauth::NativeOAuthStore<C>` supplies a bounded local OAuth
state machine for application-owned HTTPS authorization/token/revocation routes.
It uses static exact public-client registrations, resource-bound S256 PKCE,
single-use expiring authorization codes, opaque MCP access/refresh tokens,
atomic refresh rotation, scope narrowing, immediate local revocation and
separate typed upstream credential custody. `Authenticator::new_with_local_token_verifier`
reuses the common issuer/audience/scope checks and request-bound auth surface
without remote-introspection fallback or caching. Do not issue Google access
or refresh tokens to MCP clients.

The HTTP integration must enforce unique fields, request limits, registered
redirects, verified upstream identity and explicit user consent, correct
metadata and no-store token responses, TLS, and upstream credential refresh
and revocation. The trusted application calls `complete` only after its own
provider callback verifies identity and consent. This store is process-local;
restart invalidates its tokens. Dynamic registration, durable multi-replica
custody and provider-specific login routes are not implemented by this module.

### Native public-client token routes

`native_oauth::endpoints::token_router` supplies the shared Axum POST
`/oauth/token` and `/oauth/revoke` routes for a `NativeOAuthStore`. The token
route accepts form-encoded public-client authorization-code (S256) and refresh
grants with the exact `resource`, and returns only local MCP tokens. Both routes
reject duplicate fields and unsupported client authentication, limit request
bodies to 8 KiB, and emit non-cacheable responses without echoing secrets.
Revocation invalidates local grants only. Mount behind HTTPS transport admission
and application rate limits only once trusted login, consent, and provider
callback handling are implemented. The router does not advertise discovery or
activate a hosted OAuth server by itself.
