# Official RMCP SDK client qualification

This is a separate SDK qualification lane, **not** a toolkit MCP client
implementation. It uses the unmodified upstream diagnostic client from an
exact public SDK qualification candidate. The toolkit dependency pin is
not changed by this workflow.

## Exact candidate

- Public SDK candidate [8e18970](https://github.com/sednalabs/rust-sdk/commit/8e189709e96ebb8ff99b6ae776060aad98166b99)
  is the 3.17.0 retained-carry qualification source, not an assertion of
  subsequent adoption.
- The SDK's `conformance/src/bin/client.rs` blob is
  `cdc864c61b45fc36f55203a3790b17f279d1d615`.
- Official referee [v0.2.0](https://github.com/modelcontextprotocol/conformance/releases/tag/v0.2.0)
  source [42652fa](https://github.com/modelcontextprotocol/conformance/commit/42652fa94e5797dab97380c765564ecb2d4ccbbe),
  frozen [2026-07-28 requirements](https://github.com/modelcontextprotocol/conformance/blob/42652fa94e5797dab97380c765564ecb2d4ccbbe/requirements/2026-07-28.yaml).
  Git blob `b0c4f8560429e8f4b6c89833cc0b35405bc004ff`.

The upstream SDK library does not commit a workspace Cargo lockfile. The
job generates one in the public SDK checkout, records it, builds
`mcp-conformance --bin conformance-client` with `--locked`, and records
the dependency tree. The SDK source and fixture are unchanged. A later
dependency resolution may differ; qualification is tied to the recorded
source and generated lock. No provider account or real authentication
credential is involved: the referee starts synthetic local mock servers
and authorization endpoints. Only scenario checks, the generated lock and
source/version evidence are retained as artifacts, not raw client
stdout/stderr.

The official modern client requirement set contains 32 required scenarios
and 7 unscored scenarios (6 optional authentication extensions and 1
added-after-release schema-preservation scenario). There is no
expected-failure baseline. The report gate requires every named report
and an actually successful non-schema check for each required scenario;
warnings, skips and unscored failures remain visible in the summary.

The exact run is:

```sh
node /path/to/conformance/dist/index.js client \
  --command /path/to/rust-sdk/target/debug/conformance-client \
  --requirements 2026-07-28 --output-dir /tmp/sdk-client-results
```

## Ownership: SDK, toolkit helpers, real consumers

The toolkit is a reusable substrate around RMCP, not a parallel MCP
protocol implementation. Its current public APIs are scoped accordingly:

| Required modern client scenario group | Count | Actual responsibility |
| --- | ---: | --- |
| Tool calls, request metadata | 2 | RMCP client lifecycle and transport. `core::rmcp_models::client_info` constructs a model; `client_config` renders configuration, not network behavior. |
| Request-state round trips | 1 | RMCP request/response and input-result handling; application supplies actual user interaction. |
| Standard/custom/invalid HTTP headers | 3 | RMCP request construction and validation. Toolkit's policy header classifier is only forwarding policy, not a header synthesizer. |
| Schema reference no-dereference | 1 | RMCP client receives schema as supplied. Toolkit schema-dialect validation is opt-in at registration/projection; it must not become automatic client dereferencing. |
| MCP authorization | 25 | RMCP client discovery, registration, scopes, authorization flow, token routing and issuer state. Toolkit PRM/AS URL and metadata validators are reusable bounded helpers, not the complete client state machine. |
| **Total** | **32** | Official SDK requirements, not a facade certification. |

Toolkit `upstream_oauth` is expressly server-to-provider API authorization,
distinct from authorization of an MCP client calling an MCP server. Native
authorization-server helpers are a different test direction, as are outbound
DPoP/token exchange primitives. Current toolkit facade features enable RMCP
server/transport support; a consuming MCP client still selects its actual
RMCP client transport features.

If a gateway or client application integrates toolkit helpers, qualify that
actual composition at its adopted SDK pin and independently test the
application's credential routing, policy and trust boundaries. Passing
this SDK diagnostic is not proof of those application-specific obligations,
nor does a server-side conformance pass imply a client-side pass.

The workflow is targeted to its own files and is manually dispatchable.
It does not alter SDK source, the toolkit Cargo manifests/lock, or required
merge policy. Refresh the explicit source pin after SDK adoption review
and rerun; never report an older qualification as a new candidate result.

The CI report gate runs from a dedicated POSIX result directory containing
`requirements.yaml`; it reads the sibling fixed `sdk-client-raw-reports/`
location, selects exact scenario/timestamp report directories and retains only
validated `checks.json` bytes through no-follow, exclusive file access. Raw
client stdout/stderr stays outside the uploaded result directory.
