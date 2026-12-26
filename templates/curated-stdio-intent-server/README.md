# Curated Stdio Intent Server Starter

This template is the smallest maintained path for a process-local MCP server
with a curated set of read-only intent tools.

It demonstrates:

- `mcp-toolkit-server::stdio::StdioServerBuilder` for the stdio transport;
- an rmcp `ToolRouter` with typed input schemas;
- `mcp-toolkit-core::tool_inventory::ToolCatalog` for explicit tool exposure
  metadata with derived inventory checks;
- standard `read_only` and `operator` catalog profiles, with
  `EXAMPLE_MCP_TOOL_PROFILE=read_only` as the default live MCP surface;
- generated catalog-profile contract tests for `read_only` and `operator`;
- `mcp-toolkit-testing::assert_tool_schema_snapshot` for contract drift;
- a real stdio JSON-RPC smoke test that initializes, runs `tools/list`, and
  checks a starter tool response for common secret substrings;
- `--print-tools` and `--print-tool-schema` for local tool-surface inspection
  without starting an MCP client;
- `--doctor` and `--print-client-config` for project-local readiness and
  Codex-style MCP client configuration snippets;
- `spec/mcp_probe_stdio_smoke.v1.json` for a portable scripted `mcp-probe`
  smoke scenario.

## Use

From this repository:

```bash
cargo test --manifest-path templates/curated-stdio-intent-server/Cargo.toml
```

When copying the template into a new repository, replace the path dependencies
in `Cargo.toml` with Git dependencies, then keep the same tests in CI.

Inspect the active profile's tool surface without starting a client:

```bash
cargo run --manifest-path templates/curated-stdio-intent-server/Cargo.toml -- --print-tools
cargo run --manifest-path templates/curated-stdio-intent-server/Cargo.toml -- --print-tool-schema
```

After copying or generating this starter, run these commands from the generated
project directory:

```bash
cargo run -- --doctor
cargo run -- --print-client-config
```

## Contract And Probe Checks

The generated tests cover profile contracts, schema drift, stdio startup, and a
small response-safety check:

```bash
cargo test --manifest-path templates/curated-stdio-intent-server/Cargo.toml \
  --all-targets --all-features
```

The scripted probe scenario exercises the same binary boundary with a real MCP
client:

```bash
MCP_PROBE_ALLOW_STDIO=1 \
node /path/to/mcp-probe/dist/index.js run \
  --script spec/mcp_probe_stdio_smoke.v1.json
```

## Snapshot Workflow

Strict mode:

```bash
cargo test --manifest-path templates/curated-stdio-intent-server/Cargo.toml \
  tool_schema_snapshot_contract_is_stable
```

Intentional rebaseline:

```bash
MCP_TOOLKIT_UPDATE_TOOL_SNAPSHOTS=1 \
cargo test --manifest-path templates/curated-stdio-intent-server/Cargo.toml \
  tool_schema_snapshot_contract_is_stable
```

Review the generated `spec/tool_schema_snapshot.v1.json` diff before merging.

## Portable first run

The emitted `rust-toolchain.toml` selects Rust 1.100.0, including rustfmt and
Clippy. Run Cargo from this directory; rustup can install that toolchain on first
use. After the initial dependency resolution, retain `Cargo.lock` and use
`cargo test --locked` for repeatable builds.

`--print-client-config` works even after copying just the binary to a path with
spaces and running it outside the source tree. It points to that exact executable
and emits the public `read_only` default, not values inherited from your shell.
`--doctor` remains a static source-project check; it does not check provider
connectivity. For JSON config or a fixed read-only service with no profile setting,
reuse `render_executable_client_config` with `McpServersJson` and an empty
environment slice instead of maintaining handwritten JSON.

## Optional incoming line bound

Use `StdioServerBuilder::with_max_line_length(NonZeroUsize)` to set a
service-specific incoming frame limit without replacing the toolkit's stdio
startup path. The template exposes this as
`EXAMPLE_MCP_STDIO_MAX_LINE_BYTES` (a positive byte count including the final
LF). Leave it unset to retain the pinned RMCP default. Over-limit input is
discarded through its next LF; subsequent valid requests still work.
RMCP may return a generic JSON-RPC Invalid Request error (`-32600`) if the
request ID is safely recoverable from a bounded prefix. Uncorrelatable
oversized requests are discarded without a JSON-RPC response. The setting
neither limits outgoing response size nor replaces authorization, transport
access control, or tool input validation.
