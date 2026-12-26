# Full modern server diagnostic qualification (public fixture)

This opt-in / targeted-PR CI lane tests the actual toolkit composition against
the official 2026-07-28 frozen server requirement set. It is separate from
the smaller two-wire smoke. It is a **qualification diagnostic**, not a
statement that every consumer or deployment conforms.

## Public source and isolation

- Referee: [conformance v0.2.0](https://github.com/modelcontextprotocol/conformance/releases/tag/v0.2.0),
  commit [42652fa](https://github.com/modelcontextprotocol/conformance/commit/42652fa94e5797dab97380c765564ecb2d4ccbbe).
- SDK fixture: the currently pinned public RMCP 3.9.0 fork commit
  [2ba02e7](https://github.com/sednalabs/rust-sdk/commit/2ba02e79829d90f08fa7b6588f6b94a2eb85d0a7),
  `conformance/src/bin/server.rs`, Git blob
  `6ceddfedfd6cc73cca2a115ad33cb4bc86551d24`.
- Protocol requirement set: `requirements/2026-07-28.yaml` from the pinned
  referee, Git blob `b0c4f8560429e8f4b6c89833cc0b35405bc004ff`.

The SDK fixture stays in its original public checkout, with its upstream
license. The generator verifies raw SHA-256 from the reviewed source manifest
and changes only the
transport/import and startup-composition regions in a temporary copy:
`LocalMcpHttpServerBuilder` replaces the direct `StreamableHttpService`
router. All diagnostic handlers, protocol fixtures, and tests remain
unchanged. Bound only to loopback, the generated server contains synthetic
fixture state, not production providers, credentials or consumer data.

The CI workflow builds in a disposable toolkit tree from `git archive HEAD`.
Its extra SDK feature selection (request-state, elicitation, client helpers)
may add dependency edges among packages already in the workspace lock.
The verifier requires the same package identities, source revisions and
checksums, and permits only the expected RMCP feature dependency edges.
No source, manifest, dependency override or lockfile mutation is committed
to the toolkit to run this fixture. The actual before/after lockfiles and
the generated source digest are retained as public synthetic evidence.

Do not silently update the source pins when upgrading RMCP. The generated
fixture currently matches the public retained toolkit fork, not unmodified
upstream 3.17.0. Change the explicit pins only with the SDK adoption review;
revalidate the source substitution and lock identity invariant at that
exact revision. This lane does not purport to qualify an untested newer SDK.

## Scope

The workflow runs the official CLI's `server --requirements 2026-07-28`
selection against the toolkit TCP socket, not a simulated server reply.
This includes 37 required server scenarios and 13 unscored server
scenarios (10 optional Tasks extension and 3 pending). No expected-failure
baseline is applied. The official exit code controls required failures, and
our additional gate requires all named reports plus an actual successful
non-schema check for every scored scenario. Warnings and skips are
preserved; unscored failures are visible but are not counted as required
failures or successes. Consult the report rather than interpreting a
successful CLI process as complete per-check coverage.

The diagnostic exercises discovery, per-request metadata, client
capability enforcement, method/error semantics, streaming/subscriptions,
completion, tool content, resources/templates, prompts, caching and
multi-round-trip input through SDK-provided fixture handlers. The fixture
does not prove any consuming application's own handlers, authorization,
principal binding, persistence, deployment, or live OAuth boundary. It
does not test the 32 official client scenarios, and this modern diagnostic
lane does not qualify the full historical stateful server suite.

The workflow is targeted to edits of its own implementation and can be
dispatched explicitly. It is not a new required merge check across all
toolkit edits. The two-revision smoke and native protocol/transport tests
remain complementary recurring coverage. Once the SDK upgrade is ready,
run this lane at the exact candidate before broadening required CI policy.

## Reproduction

Use the exact source checkouts above and the pinned toolkit Rust version.
In a disposable archive of the toolkit, generate the fixture:

```sh
cp /path/to/rust-sdk/conformance/src/bin/server.rs /path/to/disposable-toolkit/upstream-diagnostic-server.rs
(
  cd /path/to/disposable-toolkit
  python3 /path/to/toolkit/scripts/prepare_official_diagnostic_fixture.py generate
)
```

Build the generated example with
`cargo build -p mcp-toolkit-server --features http,rmcp/request-state,rmcp/elicitation,rmcp/client --example official_diagnostic_server`
from the disposable toolkit. Verify the original and resolved lockfiles
with the generator's `verify-lock` mode in a dedicated result directory
containing the fixed `original-Cargo.lock` and `resolved-Cargo.lock` files.
Start the generated example;
it binds to `127.0.0.1:38472`. Build the pinned referee using its own
lockfile and run:

```sh
node /path/to/conformance/dist/index.js server \
  --url http://127.0.0.1:38472/mcp \
  --requirements 2026-07-28 --output-dir /tmp/official-diagnostic
```

Run the gate `scripts/check_official_diagnostic_reports.py` from the trusted,
disposable POSIX result directory containing `requirements.yaml` and
`reports/`. Inputs are opened descriptor-relative without following symlinks;
only exact pinned scenario names and referee timestamp suffixes are selected. All claims are conditional on the
actual run results at the recorded source and dependency identities.
