# Installed stdio release readback

The starter already has a tool-schema snapshot and a real stdio smoke test. This example connects those checks across the three boundaries where a release can drift: **checked-in contract → origin binary → installed client entry**. No change to template generation or CI is needed.

Run the offline fixture from the toolkit root (Python 3.11+):

```sh
python3 tests/release_readback/check.py --demo
```

The fixture launches separate stdio processes. It loads the installed entry from a staged Codex-format TOML document, takes a fresh nonce through MCP `tools/call`, and requires the exact answer. It also proves that a missing advertised tool and a successful-looking but wrong tool result both fail. The receipt includes the common schema digest and elapsed wall time from probe entry through installed readback. Comparison covers name, description, inputSchema and outputSchema (where present); it is not a check of all MCP metadata.

For the actual curated-stdio starter, optionally pass an absolute path to a built origin binary and a trusted local TOML file containing the installed entry:

```sh
python3 tests/release_readback/check.py \
  --origin /absolute/path/to/origin/curated-stdio-intent-server \
  --installed-config /absolute/path/to/staged-client.toml
```

Generate the TOML with the starter's existing `--print-client-config` on the copied/installed binary, not the origin copy. This example executes the stated stdio command directly; it does not start Codex or inspect a provider's hosted install. Only use a trusted synthetic starter configuration. Paths to private apps, secrets and production connectors are out of scope.

Every receipt is explicitly **local/staged** (`live_verified: false`). Production evidence is the same schema/known-answer readback **from the actual installed client**, using the production app's own read-only test operation and normal access checks. A local process, origin-only check or green CI is not that evidence.
