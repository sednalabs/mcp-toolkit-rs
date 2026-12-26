# Synthetic OTLP acceptance CLI

This opt-in example compares a matched bounded fictional workload with the typed
sink disabled, enabled, and enabled during an externally controlled synthetic
outage. It never starts a real service, sends user/request content, changes a
backend, or decides whether an endpoint is authorized. The operator provides
a dedicated synthetic mTLS receiver and its explicitly enrolled identity.

Build/test from an exact qualified guarded-OTLP Toolkit pin:

```sh
cargo test --locked -p mcp-toolkit-observability --features guarded-otlp --example synthetic_otlp_acceptance
cargo build --locked --release -p mcp-toolkit-observability --features guarded-otlp --example synthetic_otlp_acceptance
```

Use a different caller-chosen 12-hex-digit fictional run prefix for every
backend-visible run; each produces deterministic synthetic UUID-shaped
correlations. Keep call count identical (1 through 64) and use the explicit
`paced` cadence (750 ms between calls) for the matched comparison. The
fixture queue is bounded at eight facts in every networked mode; each call
submits two facts. Off mode accepts no configuration and performs no
exporter setup:

```sh
synthetic_otlp_acceptance off 000000000001 8 synthetic.fixture paced
synthetic_otlp_acceptance on 000000000002 8 synthetic.fixture paced fixture-config.json
synthetic_otlp_acceptance outage 000000000003 8 synthetic.fixture paced fixture-config.json
synthetic_otlp_acceptance on 000000000004 8 synthetic.fixture paced fixture-config.json
```

The operator owns the restricted local fixture configuration (no actual
configuration or credential is checked in). It is a JSON object containing
exactly four nonempty strings: `origin` (explicit approved HTTPS origin),
`ca_pem_path`, `identity_pem_path` (combined client PEM), `service_name` (synthetic-only label). Use trusted caller-owned regular private files on a non-hostile filesystem, the dedicated
fixture CA and only a fixture certificate. The example rejects labels not
starting with `synthetic`; the receiver's own exact identity and typed field
policy still applies. Use the same synthetic tool label in every mode and register it in the receiver fixture's exact allowlist. Alternatively pass the generic `_OTHER` bucket: the example uses an empty registry and a fixed fictional unregistered name, so only the bounded fallback label is emitted. No raw requested name is accepted.

For a separate rapid eight-call pressure observation use `burst` (15 ms
between calls), still with queue capacity eight. An on run that drops any fact
reports `local_success=false` and exits nonzero, with an intact JSON receipt.
Do not treat this separate pressure run as a non-overload overhead sample.

```sh
synthetic_otlp_acceptance on 000000000005 8 synthetic.fixture burst fixture-config.json
```

JSON v2 output contains the explicit cadence and configured queue capacity,
local per-call monotonic timing percentiles (nearest rank,
nanoseconds), equal paced workload duration, bounded-drain duration,
closed queue/export counters and fictional request IDs. It omits endpoint,
path, credential, service label, raw input and remote text. On fails if
local queue/export accounting is not fully successful; outage mode reports
observations without claiming a specific outcome. Off's null counters mean
disabled, not remotely observed zeros. Use an external local process
resource monitor for CPU/RSS; repeat paired runs and report sample size.

Independently query the authorized backend for the exact fictional event IDs
`<request_id>:attempt:1` and `<request_id>:logical`, duplicates, missing IDs,
and bounded metric labels. In a pressure run compare the exact IDs whose
per-fact disposition is `accepted` against the backend, and report separately
any `full`/`closed` IDs (local drops, not backend losses); never infer durable receipt from a successful HTTP
response. Receiver-unavailable and durable-backend-unavailable are different
synthetic outage conditions. Restore controlled fixture state and reconcile
within an explicit finite window. Do not use this example for ordinary
production telemetry, real identity enrollment, real payloads, or external
destinations.
