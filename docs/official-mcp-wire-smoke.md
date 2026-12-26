# Official MCP wire smoke and qualification matrix

This is a public synthetic socket-level integration check, not a certification
of a toolkit library, a consuming service, or any particular deployment.

## Referee and scope

The official [MCP conformance release v0.2.0](https://github.com/modelcontextprotocol/conformance/releases/tag/v0.2.0)
(17 December 2026) defaults to MCP 2026-07-28. CI builds the referee from its
exact release source [42652fa](https://github.com/modelcontextprotocol/conformance/commit/42652fa94e5797dab97380c765564ecb2d4ccbbe)
and its own npm lockfile. The toolkit fixture is built with the workspace Cargo
lockfile. The workflow publishes the exact toolkit and referee SHAs, Rust and
Node versions, RMCP dependency tree, and synthetic scenario reports.

The workflow deliberately selects four official scenarios on **each** wire:

| Scenario | Actual external evidence |
| --- | --- |
| `tools-list` | Discovery/negotiation through the selected lifecycle and a real tool inventory; schema and version-specific list checks |
| `tools-call-simple-text` | Successful text tool invocation, with the revision's wire schema |
| `tools-call-error` | Tool-level error as a result, not a fabricated transport success |
| `dns-rebinding-protection` | Official local Host/Origin rejection/acceptance checks |

The fixture is a server using `LocalMcpHttpServerBuilder` on a loopback-only
TCP listener. It exposes two harmless synthetic tools, no authentication,
no external services, no private data, and no consumer credentials. It is not
an all-capabilities SDK fixture. Requests traverse the real HTTP route bundle
and RMCP transport, not a fake HTTP responder or a direct handler call. The
legacy and modern runs must both occur: the former has the stateful initialize
exchange, the latter uses per-request metadata. An exit-zero inapplicable
scenario is not enough: the local gate requires an actual report and successful
core scenario-specific checks; the tool scenarios must also exercise the
official wire-schema check. Additional reported failures fail the lane.
Warnings are preserved in the reports, not promoted to passes.

Native in-process toolkit tests remain important for details beyond the four
scenarios. In particular, the local authority and Origin contract tests are
not replaced by the combined official Host/Origin smoke.

## Complete official requirements, not smoke claims

The immutable referee's [2026-07-28 list](https://github.com/modelcontextprotocol/conformance/blob/42652fa94e5797dab97380c765564ecb2d4ccbbe/requirements/2026-07-28.yaml)
contains 37 scored server scenarios and 32 scored client scenarios. Its frozen
anchor is the day-before-release 0.2.0-alpha.10 referee. The
[2025-11-25 list](https://github.com/modelcontextprotocol/conformance/blob/42652fa94e5797dab97380c765564ecb2d4ccbbe/requirements/2025-11-25.yaml)
contains 30 scored server and 18 scored client scenarios; it is a
retrospective reconstruction at that same referee anchor, not a contemporaneous
2025 snapshot. Both lists retain unscored extension/pending entries explicitly.

Modern scored server coverage groups, with exact scenario names in the frozen
list:

| Group | Count | Additional fixture/application work beyond smoke |
| --- | ---: | --- |
| Stateless lifecycle (`server-stateless`) | 1 | Version/header rejection and error IDs, client capability enforcement, removed methods, stream and subscription checks. The official scenario needs diagnostic tools for capability, logging and streaming behavior, and mutation hooks where list-change capabilities are advertised. |
| Completion (`completion-complete`) | 1 | Completion capability and deterministic candidates |
| Tools | 8 | List/text/error covered; image, audio, embedded resource, mixed content and progress remain |
| Concurrent SSE (`server-sse-multiple-streams`) | 1 | Concurrent request streams and request-associated notification isolation |
| Resources | 5 | List, text/binary read, templates and not-found contract |
| Prompts | 5 | List, simple/argument/resource/image messages |
| Local Host/Origin | 1 | Selected official smoke; retain finer native checks |
| Caching (`caching`) | 1 | All five cacheable endpoints; the official scenario calls prompts/resources even when a minimal tools-only fixture does not offer them |
| Multi-round-trip result | 14 | Elicitation, sampling, roots, request state, multiple inputs/rounds, errors, result type, unsupported methods, tampering, capability enforcement, additional parameter handling and validation |
| **Total** | **37** | Four selected scenarios are not the complete set |

The 32 client scenarios belong to a different test direction; they include
tool calls, metadata, HTTP headers, request-state behavior, schema references
and OAuth discovery/registration/scope/token/issuer interactions. This server
fixture tests none of those client scenarios. Consumer-specific authentication,
authorization, principal isolation and actual deployed client compatibility
must be qualified separately. Do not run an official client suite against a
server and report it as passing.

The current requirements also list unscored Tasks extension scenarios and
pending modern schema/header validation scenarios. Extensions and experimental
features are not mandatory tier claims. Modern subscriptions and cache behavior
still matter wherever the corresponding server capabilities are advertised.
Authorization-server scenarios are outside the MCP implementation requirements
list; they are a distinct leg for an actual authorization server.

## Reproducing the smoke

From the toolkit root (with its pinned Rust toolchain and Node 22), build
the fixture:

```sh
cargo build --locked -p mcp-toolkit-server --features http --example conformance_smoke_server
target/debug/examples/conformance_smoke_server
```

In a separate shell, build the exact official referee as CI does and use its
`dist/index.js`, for example:

```sh
node /path/to/conformance/dist/index.js server \
  --url http://127.0.0.1:38471/mcp \
  --spec-version 2026-07-28 --scenario tools-list --output-dir /tmp/wire-smoke/2026-07-28
```

For the full official requirement set on a suitably complete diagnostic
fixture, use the mutually exclusive selector
`server --url <loopback fixture URL> --requirements 2026-07-28`.
Do not combine it with `--scenario`, `--suite` or `--spec-version`. Run
2025-11-25 separately when supporting that wire. Use the official `list`
command to inspect each frozen requirement set. A full result requires actual
scenario output at the stated revision; neither this matrix nor a successful
Rust build constitutes that result.

## RMCP upgrade qualification

Do not infer transport equivalence from the latest RMCP version number. First
verify Cargo resolution for both workspace and consumer overrides, then run
native protocol, auth and transport contracts and this selected official smoke
on each exact candidate. Review unresolved mandatory wire cases against the
[frozen modern requirements](https://github.com/modelcontextprotocol/conformance/blob/42652fa94e5797dab97380c765564ecb2d4ccbbe/requirements/2026-07-28.yaml).
A full modern SDK conformance fixture and real consumer integration remain
separate work. Follow the repository's current MCP baseline for retained
transport corrections; this workflow does not change dependency versions or
remove a source override.
