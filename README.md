# mcp-toolkit-rs — the Sedna Labs MCP Toolkit for Rust

Published and maintained by Sedna Labs.

An independent, open-source Rust developer toolkit for building services that
use the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/). This
project is not affiliated with other Sedna-branded products and is not the
official Model Context Protocol implementation.

This pre-1.0 workspace provides protocol-adjacent substrate—authentication
helpers, HTTP/session support, policy primitives, tool inventories,
observability, process utilities, and test harnesses—without becoming a
provider or deployment framework. The Rust crates are not published to
crates.io yet; consumers should use Git dependencies and commit their own
`Cargo.lock`.

## Find your starting point

- **Evaluating or consuming the toolkit:** read [the documentation map](docs/README.md), then [the golden path](docs/golden-path.md) and [the toolkit boundary](docs/toolkit-boundary.md).
- **Authoring a new server:** choose a maintained [starter template](docs/starter-templates.md), consult the [reference-server atlas](docs/reference-server-atlas.md), and follow the [new-server delivery lane](docs/new-server-delivery-lane.md).
- **Adopting an existing server:** begin with [tool inventory migration](docs/tool-inventory-migration.md), [provider auth and client configuration](docs/provider-auth-and-client-config.md), and [contract testing](docs/contract-testing.md).
- **Designing a security-sensitive surface:** read [security profiles](docs/security-profiles.md), [auth surface](docs/auth-surface.md), [guarded actions](docs/guarded-action-pattern.md), and [upstream OAuth](docs/upstream-oauth.md).
- **Reporting a vulnerability:** follow [SECURITY.md](SECURITY.md). Do not include credentials or sensitive deployment details in a public issue.
- **Contributing or preparing a release:** read [CONTRIBUTING.md](CONTRIBUTING.md), [public landing policy](docs/public-landing-policy.md), and [dependency governance](docs/dependency-governance.md).

## Choose a hosting boundary

Start with the smallest surface your client needs. RMCP handles protocol
messages. The toolkit composes transport, authentication and policy helpers.
Your application decides which resources a caller may use and which actions
may actually run.

| Client requirement | Starting point | Responsibility retained by the application |
| --- | --- | --- |
| A local client launches a subprocess | `stdio::serve_stdio` or `StdioServerBuilder` | Restrict process credentials, file access and provider operations. Keep stdout available for protocol messages. |
| A client connects over Streamable HTTP | [LocalMcpHttpServerBuilder](crates/mcp-toolkit-server/src/http.rs) | Choose the listener, TLS boundary, allowed hosts and origins, authentication and limits. |
| An existing router has its own middleware or health contract | `LocalMcpHttpRuntimeBuilder` with `LocalMcpHttpRouterBuilder` | Check middleware order across MCP, discovery and health routes. Preserve any stricter response and identity rules. |
| Several independent upstream servers must appear behind one endpoint | Evaluate a separate MCP gateway | Define routing, tool naming, per-upstream credentials, failure isolation and caller propagation before aggregating anything. |

### Compose a protected HTTP service

- Start with the [composition guide](docs/server-composition-layer.md) and
  [hosted example](templates/hosted-http-auth-server/src/lib.rs). Check the
  resolved Cargo features. The example demonstrates a delegation mode.
  Select the authenticator appropriate to your trust model.
- Configure the [auth surface](docs/auth-surface.md) with a trusted issuer,
  the intended resource and required scopes as applicable. With the
  `auth` feature, install the layer using `.auth_layer(layer)` before
  `.build(factory)`. Setting `.auth_enabled(true)` alone does **not**
  install an authenticator. Check the actual bind address before serving.
- Derive the caller from verified request context. Keep provider credentials
  separate. A session identifier supports transport continuity and cannot
  prove ownership of a job or authorize a write. Recheck access when a tool
  runs, even if it appeared in a filtered tool list.
- For an irreversible operation, follow the [guarded action pattern](docs/guarded-action-pattern.md).
  Bind approval to the caller, target and exact action. If dispatch times
  out, reconcile the outcome before attempting another write.

### Verify an adoption

Capture the current tool list, response shapes and denial behaviour with
synthetic fixtures. Change one layer at a time. Check an allowed read, an
unauthenticated request, a wrong audience, insufficient scope, a disallowed
Host or Origin and a second caller trying to reuse state. Check discovery
and health independently, including what they disclose. Exercise each
supported protocol and session mode. Confirm denied calls have no provider
side effects.

Run the [contract tests](docs/contract-testing.md) in the consuming workspace.
Record the resolved revisions, features and lockfile. Cargo patches at the
toolkit workspace root do not automatically apply downstream. Keep the
previous configuration and lockfile together for rollback. See the
[toolkit boundary](docs/toolkit-boundary.md) before proposing a new helper.

## Sedna Labs package family

The canonical first-wave package family for the Sedna Labs MCP Toolkit for Rust
contains exactly these nine crates. Their descriptive `mcp-toolkit-*` names are
preserved for Cargo consumers.

<!-- canonical-sedna-labs-first-wave:start -->

| Crate | Purpose |
| --- | --- |
| `mcp-toolkit-core` | Protocol helpers, notifications, query evidence, and tool inventories. |
| `mcp-toolkit-observability` | Redaction, sanitization, tracing, metrics, and optional OTel helpers. |
| `mcp-toolkit-policy-core` | Pure policy decisions and deterministic validators. |
| `mcp-toolkit-http` | OAuth/PRM metadata, device-authorization metadata, and HTTP sessions. |
| `mcp-toolkit-scratchpad` | Optional DuckDB-backed sessions and bounded read-only SQL. |
| `mcp-toolkit-testing` | Tool-schema and auth-surface contract-test helpers. |
| `mcp-toolkit-policy-conformance` | Policy conformance checks and contract vectors. |
| `mcp-toolkit-auth` | Bearer authentication, token validation, and replay protection. |
| `mcp-toolkit-server` | Optional stdio and hosted HTTP server composition. |

<!-- canonical-sedna-labs-first-wave:end -->

Other similarly named workspace crates, including the umbrella, runtime,
adapter, process, documentation, database, and private-artifact crates, are
not part of this canonical Sedna Labs package family.

## Workspace crates

| Crate | Purpose |
| --- | --- |
| `mcp-toolkit` | Umbrella crate with optional feature groups. |
| `mcp-toolkit-core` | Protocol helpers, notifications, query evidence, and tool inventories. |
| `mcp-toolkit-auth` | Bearer authentication, token validation, replay protection, and auth-surface helpers. |
| `mcp-toolkit-http` | OAuth/PRM metadata, device-authorization metadata, and optional Streamable HTTP sessions. |
| `mcp-toolkit-observability` | Redaction, sanitization, tracing, metrics, and optional OTel helpers. |
| `mcp-toolkit-policy-core` / `mcp-toolkit-policy-runtime` | Pure policy decisions and runtime authority adapters. |
| `mcp-toolkit-policy-conformance` / `mcp-toolkit-policy-ffi` / `mcp-toolkit-policy-kernel-adapters` | Policy conformance, optional FFI loading, and compatibility adapters. |
| `mcp-toolkit-postgres` | PostgreSQL connection, TLS, and target-identity helpers. |
| `mcp-toolkit-private-artifact` | Descriptor-bound, bounded reads of private local artifacts. |
| `mcp-toolkit-process` | Process supervision, signals, and [bounded output capture](docs/bounded-process-capture.md). |
| `mcp-toolkit-scratchpad` | Optional DuckDB-backed sessions and bounded read-only SQL. |
| `mcp-toolkit-tasks` | Principal-bound authority and observation around RMCP's native Tasks implementation. |
| `mcp-toolkit-server` | Optional stdio and hosted HTTP server composition. |
| `mcp-toolkit-testing` | Tool-schema and auth-surface contract-test helpers. |
| `mcp-toolkit-docs` | Documentation and tool-metadata helpers. |

## Focused runtime helpers

- [Compact tool results](docs/compact-tool-results.md): opt-in text projection,
  unchanged structured content and explicit MCP success/error signaling within
  caller-selected byte budgets. Inputs must already be safe for the caller.
- [Bounded process capture](docs/bounded-process-capture.md): capped stdout/stderr
  over existing supervision, with explicit deadlines and environment entries.
  This is not a sandbox or a whole-process-tree termination guarantee.
- [Contract testing](docs/contract-testing.md): reusable assertions and portable
  descriptor-profile fixtures, with each profile's acceptance limits explicit.

## Git dependency example

Use only the crates and features your service needs:

```toml
[dependencies]
mcp-toolkit-core = { git = "https://github.com/sednalabs/mcp-toolkit-rs", branch = "main" }
mcp-toolkit-http = { git = "https://github.com/sednalabs/mcp-toolkit-rs", branch = "main", features = ["session"] }

[dev-dependencies]
mcp-toolkit-testing = { git = "https://github.com/sednalabs/mcp-toolkit-rs", branch = "main" }
```

The umbrella crate is available when explicit feature selection from one
dependency is preferable. Resolve dependencies in the consuming repository,
commit its lockfile, and treat that lockfile as the record of the toolkit SHA.
The toolkit currently has no crates.io package or docs.rs publication to rely
on.

The current RMCP source override is local to this workspace. A consumer that
needs the same correction must declare its own root-level Cargo override; the
toolkit dependency does not pass a `[patch.crates-io]` table to downstream
workspaces. See the [current MCP baseline](docs/current-mcp-baseline.md) for the
exact revision and scope.

## Scope and status

Keep provider clients, domain tools, deployment policy, and deployment-specific
terminology in the service repository. Toolkit APIs should remain useful to
unrelated MCP servers. This workspace is pre-1.0, so review the linked
decision records and current contract tests before depending on behavior.

For contribution workflow, hosted validation, security reporting, and release
boundaries, see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
