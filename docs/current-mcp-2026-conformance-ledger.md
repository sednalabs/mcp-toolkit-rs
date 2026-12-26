# MCP 2026-07-28 conformance evidence ledger (updated 26 December 2026)

Reference: [stable 2026-07-28 changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog).
Latest official Rust SDK release observed: **[rmcp 3.17.0 (22 December 2026)](https://github.com/modelcontextprotocol/rust-sdk/releases/tag/rmcp-v3.17.0)**,
source `e447c074e8391165a9dc4e4c6ce27768cb9f3696`.
The selected toolkit source for this upgrade is **rmcp 3.17.0 with a
project-maintained fork**, at `8e189709e96ebb8ff99b6ae776060aad98166b99`.
The exact SDK qualification is [SDK PR #12](https://github.com/sednalabs/rust-sdk/pull/12)
and [native run 51897622966](https://github.com/sednalabs/rust-sdk/actions/runs/51897622966).
Earlier 3.8 and 3.9 toolkit qualification does not establish toolkit acceptance
at this new source; current-base native and official diagnostic evidence must
bind the new toolkit candidate and lockfile.
See [the current baseline](current-mcp-baseline.md) for the exact source revision
and retained hardening. This is not the unmodified official SDK.

This is a **scope and qualification ledger**, not a declaration of full
specification certification or acceptance by any particular client.

| Spec capability | Current toolkit evidence | Residual proof or migration |
| --- | --- | --- |
| Stateless 2026 requests without initialize/session | `http_current_protocol` tests; `current_protocol_contract` now rejects modern SSE event IDs in the test-only assertion | Hosted qualification and recheck each consumer over its deployed OAuth boundary |
| `server/discover` and version selection | Existing discovery response assertion; real HTTP proof landed in PR #323 | Consumer negative unsupported-version tests |
| SEP-2243 method/name/parameter headers | `http_current_protocol` positive, mismatch and duplicate rejection | Validate real hosted client and latest SDK |
| Cacheable results, private/public TTL and resultType | `current_cacheable_result_contract` and real HTTP `tools/list` test (landed PR #329); PR #434 includes corrected fractional numeric TTL in both test helpers | Qualify this change with hosted tests; apply contract to authenticated `resources/read`, `resources/list`, and prompts where exposed |
| `subscriptions/listen` versus legacy methods | SDK API forwarding and existing Ops/IRC consumers; resource invalidation (landed PR #326) | Live acknowledgement, subscriptionId, cancellation and gap-inventory tests |
| InputRequired MRTR, requestState | RMCP handles protocol; toolkit has no universal service proof | Add proof only for consumers which support MRTR; do not invent capability |
| Tasks / other extensions | Optional SDK extensions, not automatically advertised by toolkit | Do not claim compliance for unimplemented capabilities |
| OAuth PRM, issuer, PKCE and scopes | AuthSurface and Apps contract tests; metadata and challenge helpers (landed PRs #327 and #328) | Exercise real issuer, token audience, scope increment and Client ID Metadata |
| Result JSON Schema 2020-12 | Generic dialect validator and schema-snapshot helper | Validate consumer-specific refs/composition limits and actual tools |
| RMCP SDK currency | Selected 3.17.0 maintained source with transport hardening, typed host Events and boxed request futures; SDK PR #12 | Qualify toolkit on this pin; requalify dependent apps; remove a carry only after equivalent upstream fixes and tests are proven |
| Client compatibility | Hosted toolkit tests plus consumer CI | Run real ChatGPT, Codex and a current SDK client, including unsupported features |

The [stable schema](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/c33716f4d9605b149876361fe8a924518018e89d/schema/2026-07-28/schema.ts) defines `ttlMs` as a nonnegative number (not necessarily an integer). The stable changelog removes SSE event IDs for modern transport. These checks are test-only and keep private-cache and explicit maximum-lifetime policy unchanged.

The [draft changelog](https://modelcontextprotocol.io/specification/draft/changelog) separately updates CIMD to draft-03, clarifies error-output schema and resource-template notifications, and restores selected input metadata / JSON number and null schema semantics. It is not a released protocol version or a current conformance requirement. Official extension stages are tracked separately in the [extension registry](https://modelcontextprotocol.io/extensions/overview); no extension is inferred from SDK dependency presence.

The test helper is intentionally transport-facing but test-only: it validates a
provided real JSON HTTP response and its privacy hints, without creating
sessions, authenticating callers or rewriting results.

Do not mistake a green unit test for complete server conformance. The final
qualification requires implementation-specific feature claims, the official
conformance suite, supported client versions and live OAuth integration.

## Prior diagnostic reference (not the 3.17 toolkit result)

The exact pre-upgrade [PR #434](https://github.com/sednalabs/mcp-toolkit-rs/pull/434)
qualification used toolkit candidate `6c427f6334f94d4605389f247a530ab24bd6df6a`
with the 3.9.0 fork for server fixtures. Required scenario reports:
[wire smoke](https://github.com/sednalabs/mcp-toolkit-rs/actions/runs/51904562229)
19 successful checks;
[modern server](https://github.com/sednalabs/mcp-toolkit-rs/actions/runs/51904562203)
37 scored scenarios, 121 successful checks;
[legacy server](https://github.com/sednalabs/mcp-toolkit-rs/actions/runs/51904562224)
30 scored scenarios, 70 successful checks. Required failure counts were zero.
The [SDK client fixture](https://github.com/sednalabs/mcp-toolkit-rs/actions/runs/51904562190)
already used the exact qualified 3.17.0 fork: 32 scored scenarios,
398 successful checks, 10 conditional skips, zero required failures.
Optional DPoP/nonce/WIF failures remain visible and unscored. These are
historical exact-run receipts, not a claim that the new toolkit source has
passed, is deployed, or qualifies every consumer. Repeat all applicable
fixtures on the current-base upgrade.
