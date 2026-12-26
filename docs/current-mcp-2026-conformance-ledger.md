# MCP 2026-07-28 conformance evidence ledger (source audit 26 December 2026)

Reference: [stable 2026-07-28 changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog).
Latest official Rust SDK release observed: **[rmcp 3.17.0 (22 December 2026)](https://github.com/modelcontextprotocol/rust-sdk/releases/tag/rmcp-v3.17.0)**,
source `e447c074e8391165a9dc4e4c6ce27768cb9f3696`.
The currently pinned toolkit source remains **rmcp 3.9.0 with a
project-maintained fork**, at `2ba02e79829d90f08fa7b6588f6b94a2eb85d0a7`.
The earlier [SDK PR #8](https://github.com/sednalabs/rust-sdk/pull/8) and 3.8
qualification in PR #330 do not qualify the latest official release.
See [the current baseline](current-mcp-baseline.md) for the exact source revision
and retained hardening. This is not the unmodified official SDK.

This is a **scope and qualification ledger**, not a declaration of full
specification certification or acceptance by any particular client.

| Spec capability | Current toolkit evidence | Residual proof or migration |
| --- | --- | --- |
| Stateless 2026 requests without initialize/session | `http_current_protocol` tests; `current_protocol_contract` now rejects modern SSE event IDs in the test-only assertion | Hosted qualification and recheck each consumer over its deployed OAuth boundary |
| `server/discover` and version selection | Existing discovery response assertion; real HTTP proof landed in PR #323 | Consumer negative unsupported-version tests |
| SEP-2243 method/name/parameter headers | `http_current_protocol` positive, mismatch and duplicate rejection | Validate real hosted client and latest SDK |
| Cacheable results, private/public TTL and resultType | `current_cacheable_result_contract` and real HTTP `tools/list` test (landed PR #329); this source change corrects fractional numeric TTL in both test helpers | Qualify this change with hosted tests; apply contract to authenticated `resources/read`, `resources/list`, and prompts where exposed |
| `subscriptions/listen` versus legacy methods | SDK API forwarding and existing Ops/IRC consumers; resource invalidation (landed PR #326) | Live acknowledgement, subscriptionId, cancellation and gap-inventory tests |
| InputRequired MRTR, requestState | RMCP handles protocol; toolkit has no universal service proof | Add proof only for consumers which support MRTR; do not invent capability |
| Tasks / other extensions | Optional SDK extensions, not automatically advertised by toolkit | Do not claim compliance for unimplemented capabilities |
| OAuth PRM, issuer, PKCE and scopes | AuthSurface and Apps contract tests; metadata and challenge helpers (landed PRs #327 and #328) | Exercise real issuer, token audience, scope increment and Client ID Metadata |
| Result JSON Schema 2020-12 | Generic dialect validator and schema-snapshot helper | Validate consumer-specific refs/composition limits and actual tools |
| RMCP SDK currency | Pinned 3.9.0 fork includes transport hardening, optional host Events model and direct Time port | Qualify 3.17 with retained carry; requalify dependent apps; remove a carry only after equivalent upstream fixes and tests are proven |
| Client compatibility | Hosted toolkit tests plus consumer CI | Run real ChatGPT, Codex and a current SDK client, including unsupported features |

The [stable schema](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/c33716f4d9605b149876361fe8a924518018e89d/schema/2026-07-28/schema.ts) defines `ttlMs` as a nonnegative number (not necessarily an integer). The stable changelog removes SSE event IDs for modern transport. These checks are test-only and keep private-cache and explicit maximum-lifetime policy unchanged.

The [draft changelog](https://modelcontextprotocol.io/specification/draft/changelog) separately updates CIMD to draft-03, clarifies error-output schema and resource-template notifications, and restores selected input metadata / JSON number and null schema semantics. It is not a released protocol version or a current conformance requirement. Official extension stages are tracked separately in the [extension registry](https://modelcontextprotocol.io/extensions/overview); no extension is inferred from SDK dependency presence.

The test helper is intentionally transport-facing but test-only: it validates a
provided real JSON HTTP response and its privacy hints, without creating
sessions, authenticating callers or rewriting results.

Do not mistake a green unit test for complete server conformance. The final
qualification requires implementation-specific feature claims, the official
conformance suite, supported client versions and live OAuth integration.
