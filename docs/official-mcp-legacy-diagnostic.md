# Full legacy server diagnostic qualification

The targeted legacy lane complements the current-protocol diagnostic and
the small two-wire smoke. It reuses the exact same public SDK fixture
generator and toolkit composition as [the modern diagnostic](official-mcp-diagnostic.md).
There is no second protocol implementation or dependency override.

The pinned official conformance v0.2.0 release
([42652fa](https://github.com/modelcontextprotocol/conformance/commit/42652fa94e5797dab97380c765564ecb2d4ccbbe))
contains its frozen [2025-11-25 requirement set](https://github.com/modelcontextprotocol/conformance/blob/42652fa94e5797dab97380c765564ecb2d4ccbbe/requirements/2025-11-25.yaml)
(Git blob `cc29607b78868a33563900f3fafd24af6c301a7a`). This set is a
retrospective reconstruction at the 2026-07-27 referee anchor, not a
contemporaneous list from November 2025. It contains 30 scored server
scenarios and 3 unscored server scenarios. It is not the modern 37-scenario
set and must run on the stateful initialize/session wire.

CI builds the same isolated SDK diagnostic handler through
`LocalMcpHttpServerBuilder`, verifies source and lock identities, starts
on loopback, and invokes the official CLI with the distinct requirement
selector:

```sh
node /path/to/conformance/dist/index.js server \
  --url http://127.0.0.1:38472/mcp \
  --requirements 2025-11-25 --output-dir /tmp/official-legacy-diagnostic
```

The report gate requires every scored and unscored scenario report, plus
successful non-schema checks and no failures for each scored scenario.
It preserves warning, skipped and unscored results rather than assigning
them unsupported success claims. The three unscored scenarios are
server-session-lifecycle (added after the anchor) and json-schema-2020-12 /
server-sse-polling (pending). They are run for evidence but excluded from
the official score.

This qualifies the synthetic toolkit server composition only at the
recorded SDK source, not any consumer service or authentication boundary.
The 18 legacy client requirements are a different test direction.
Run the full modern and legacy diagnostic lanes separately after a change
to the SDK pin or its public fixture adapter; no prior run automatically
qualifies another dependency revision. Neither run is a claim about an
unexercised feature or deployment.
