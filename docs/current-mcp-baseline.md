# Current MCP Baseline

Workspace source identity rechecked 2026-12-26; prior qualification baseline
recorded 2026-11-06.

The workspace pins `rmcp` and `rmcp-macros` to `3.17.0`, with a maintained
source override described below. [SDK PR #12](https://github.com/sednalabs/rust-sdk/pull/12)
qualifies the retained source; [PR #330](https://github.com/sednalabs/mcp-toolkit-rs/pull/330)
records the previous 3.8 qualification, not proof for this source. The protocol baseline remains
[`2026-07-28`](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning);
an SDK release number does not change the protocol date.

The workspace patches `rmcp` and `rmcp-macros` to maintained SDK revision
[`8e189709e96ebb8ff99b6ae776060aad98166b99`](https://github.com/sednalabs/rust-sdk/commit/8e189709e96ebb8ff99b6ae776060aad98166b99)
on top of the complete `3.17.0` release. The carry retains duplicate-`Origin`
rejection, strict serialized `Origin` parsing, and current-protocol no-SSE-replay
behavior that the official release does not supply. It also retains the typed
optional Events model (without dropping upstream unknown capabilities) and
boxes large dispatcher futures. This is not the unmodified official SDK.
The core crate selects upstream default features explicitly without `chrono`;
3.17.0 uses `jiff` for internal clock and wire-time formatting. The old local
time implementation is not carried. The path-scoped portable-core CI checks
the Android core dependency graph for absence of `chrono` and runs
`cargo check` for `aarch64-linux-android`; it does not link or certify an Android
application.
The official [rmcp 3.17.0 release](https://github.com/modelcontextprotocol/rust-sdk/releases/tag/rmcp-v3.17.0)
was published 2026-12-22 (source `e447c074e8391165a9dc4e4c6ce27768cb9f3696`).
The SDK [qualification run](https://github.com/sednalabs/rust-sdk/actions/runs/51897622966)
passed all 13 native gates for the exact maintained source. SDK PR #12 landed
as `b419ff40a24414f2565b8b3a7b7a168e0b9958d4`; the toolkit pins its qualified
parent revision above, not the later merge. This does not by itself qualify
the toolkit workspace or any downstream deployment.
The toolkit workspace can therefore validate and consume that exact source
revision. Cargo patch tables are root-workspace-local: a consumer of toolkit
crates does not inherit this override. Consumers that need the correction must
add their own root-level override until a compatible RMCP release is available.
This is a source-build contract, not a hosted-validation, landing, or
crates.io-release promise.

The maintained baseline preserves discovery as a lifecycle-neutral bootstrap probe,
returns handler-generated invalid-parameter errors in-band, and supplies missing
cache hints for current-protocol peers. The maintained stdio templates test
`server/discover` followed by current metadata-bearing requests and, separately,
by legacy `initialize`/`notifications/initialized` requests. The current path
asserts `resultType`, `ttlMs`, and `cacheScope`; the legacy path asserts that
the current result discriminator is not added to legacy tool results.

## Gap matrix

| Boundary | Current evidence | Deliberate gap or next proof | Downstream consumer benefit |
| --- | --- | --- | --- |
| Protocol era selection | Toolkit exercises legacy `2025-11-25` and explicitly selects modern `2026-07-28`; SDK `LATEST` selects the newest stateless era, while `LATEST_WITH_INITIALIZE` selects the newest handshake era. | Hosted HTTP/stdio contract runs must bind the exact candidate head and lockfile. | `google-search-console-mcp` and other template consumers avoid silently negotiating the legacy era. |
| HTTP lifecycle and headers | SDK owns lifecycle, header, `Origin`, and discovery behavior; toolkit remains deployment assembly. | Re-run toolkit current/legacy HTTP probes. Downstream discovery configurations require their own adoption tests. | `cloudflare-mcp` gets a stable header/auth deployment boundary without a second protocol parser. |
| Session replay | Legacy `2025-11-25` sessions may use `SessionManager::event_store` for GET plus `Last-Event-ID` replay and persisted streams when the hook is wired. The current `2026-07-28` protocol removes the GET stream endpoint and resumable replay; Toolkit current GET/DELETE requests return 405. Toolkit recording managers do not forward the SDK event-store hook. | A consumer claiming legacy replay must wire and test the SDK hook, including ordering, dedupe, snapshots, and authorization. | Consumers can distinguish recording/observability from durable replay instead of relying on an unsafe blanket claim. |
| Domain behavior | Toolkit contract and pattern manifests cover transport, schemas, and selected auth/release evidence. | Each downstream repository must retest its own domain contracts against the candidate revision. | `postgres-mcp` retains ownership of SQL policy and database behavior while consuming the shared transport baseline. |
| Dependency follow-up | `rustls 0.23.46` is included; PostgreSQL floor is raised. | Further OpenTelemetry, JSON Schema, and general dependency refreshes remain separately gated; no blind `reqwest`/`jsonwebtoken` refresh. | Downstreams receive a bounded SDK migration rather than unrelated policy or dependency churn. |

No row above asserts that this SDK upgrade has passed hosted checks. Toolkit acceptance requires
hosted evidence bound to its repository, exact head SHA, workflow/run identity,
and lockfile. Downstream adoption is separate and additionally binds the
consumer revision; toolkit validation alone does not prove it.

## Public current-protocol route hints

`mcp_toolkit_server::http::declares_current_protocol` and
`payload_declares_current_protocol` expose the server's existing HTTP-header
and JSON-body route declarations for downstream composition. They use RMCP's
protocol-version representation and ordering, which can classify opaque or
unsupported version strings as current. They do not validate version syntax,
protocol support, the protocol exchange, or stateless lifecycle behavior. They
grant no authentication, session, or actor authority. Delegate protocol
validation and request semantics to RMCP.

The SDK's `initialize` handling remains on its legacy handshake path even when
one of these hints recognizes a current-era declaration. Downstream callers
must retain their session and actor checks for `initialize`; a current-era hint
must not be used to bypass those checks or any normal authorization decision.

## Optional extensions and client contracts

The [official extension registry](https://modelcontextprotocol.io/extensions/overview)
currently marks MCP Apps and the two authorization extensions stable, and
Tasks, Skills, Server Cards and Events beta. Official Events is distinct from
the existing host-specific ChatGPT Events surface. They remain opt-in;
upgrading RMCP does not advertise them or prove client support. RMCP 3.9 introduced
Skills types, manifest-boundary checks and negotiated handlers. Toolkit exposes
those upstream types rather than introducing a parallel protocol model.

The maintained SDK also carries the optional top-level ChatGPT `events`
capability, absent by default. This is distinct from `resources/subscribe` and
`subscriptions/listen`. The [ChatGPT Events contract](https://developers.openai.com/plugins/build/mcp-events)
requires application event methods and secure webhook delivery; capability
serialization alone implements neither. Consumer acceptance still needs actual
ChatGPT end-to-end evidence. The candidate includes a downstream compile/wire
regression test proving that Skills and Events remain independent opt-ins.
