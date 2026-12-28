# Observability Adapter Migration And Rollout Checklist

This runbook explains how to migrate Rust MCP servers onto the
`mcp-toolkit-observability` adapters.

It is written as a template. Replace placeholder server names, binary names,
and environment variables with values from your service.

## Goals

- Standardize tracing events through toolkit `tracing-bridge` helpers.
- Standardize baseline metrics names and labels through `metrics_facade`.
- Keep OpenTelemetry export optional and deployment-specific.
- Prefer payload-free typed invocation facts for new tool/attempt telemetry; keep
  existing MCP wire logging contracts separate from private telemetry.
- Preserve sanitize/redaction invariants across all paths.

## Feature Defaults

Toolkit crate: `mcp-toolkit-observability`

- Default features:
  - sanitize/redaction helpers;
  - no metrics recorder or OpenTelemetry exporter required.
- Optional features:
  - `tracing-bridge`: adapter event/span primitives;
  - `metrics-facade`: baseline counters and histograms;
  - `otel-export`: existing tracing export wiring and opt-in typed log/metric sink.
  - `guarded-otlp`: explicit caller-owned guarded log/metric OTLP HTTP
    transport (no ambient endpoint, no trace export).

Recommended server adoption order:

1. Enable `tracing-bridge` first.
2. Enable `metrics-facade` once tracing events are stable.
3. For new invocation metrics, use one typed fact path. Do not record the same
   fact through both the facade and the private OpenTelemetry sink.
4. Enable `guarded-otlp` only for an explicitly admitted private receiver and
   caller-owned TLS identity, after local fake-exporter and synthetic receiver
   acceptance. Existing `otel-export` tracing configuration is a separate legacy
   API, not the guarded private invocation transport.

## Typed invocation facts and explicit OTLP rollout

For new service integrations, `invocation_facts` separates a logical invocation
from each actual dispatch attempt. Mint an independent canonical UUID v4
correlation value at the observed service boundary. Construct one bounded
`ToolLabelRegistry` from the trusted registered catalogue (at most 256 distinct
names). Unknown requested names resolve to `_OTHER`, without retaining the
raw name. Do not attach arguments, peer JSON-RPC IDs, raw errors, credentials,
principal/session identifiers or source payloads to these facts.

Build one `InvocationContext::new` with the caller-minted correlation ID,
observing `InvocationRole` and actual `TransportMode`. Construct
`Invocation::tool_call` with the registry and requested name, or
`Invocation::operation` for a non-tool operation. Call `start_attempt` only
for an actual dispatch (including an observed retry); it returns `None` at
ordinal exhaustion rather than wrapping. Consume each observed attempt with
`finish(outcome, duration)`, and submit or drop its borrowed fact before
consuming the logical invocation. Consume the logical invocation with
`finish(outcome, cache, duration)` once. The application owns the lifecycle:
dropping a future does not emit a fact or establish a terminal cancellation.
A server dispatch observation does not imply an upstream provider retry count.
Prove actual success, denial, tool/protocol error and observed cancellation in
the receiving service's own synthetic lifecycle tests.

### Choose one metrics path

With no configured sink, no private exporter or endpoint is needed. For a
facade-only deployment enable `metrics-facade` and consume the fact with
`record_metrics`. For the private typed sink use
`PrivateOtelRuntime::record_invocation` and `record_attempt` instead, not
both. The runtime records native metrics for submitted facts even if log
admission fails. Metric attributes are closed role, transport, operation,
registered/fallback tool, outcome and (for logical facts) cache labels; there
are no request, parent or event IDs or identity labels. For large tool
catalogues, `PrivateOtelRuntime::new_with_duration_labels` with
`DurationLabels::PerTool` keeps those detailed counters and event records
while aggregating latency by role, transport, operation and tool. Each
invocation and each attempt still contributes one duration measurement to
its respective histogram. The default constructor keeps detailed histogram
labels. Compare distribution counts as well as the encoded request size for
the selected dimensions before enabling a receiver. SDK cardinality and
overflow policy still applies; verify exact counts and actual encoded batch
size under the intended roster. Numeric descriptor observations are a separate
v1 contract and this exporter does not map them.

### Optional guarded transport

1. Enable `guarded-otlp` (which includes `otel-export`) only for a service
   with an explicit admission decision. Construct the exporters and runtime
   off the request path. The generic API selects no destination or credentials.
2. Supply `GuardedOtlpExporters::new` with an approved HTTPS origin, one dedicated
   trust certificate in PEM, caller-owned combined client certificate/key PEM,
   `GuardedOtlpLimits` (connect/total timeouts and request/response byte caps),
   and SDK cumulative or delta temporality. Hand its `logs` and `metrics` to
   `PrivateOtelRuntime::new(service_name, config, logs, metrics)` with a trusted,
   non-secret configured service label and explicit `PrivateOtelConfig`
   queue capacity and metric interval. Alternatively, the sink accepts
   caller-owned SDK exporters for local fake tests or a separately qualified
   transport. Do not log PEM, endpoint strings or response content.
3. The guarded transport sends only binary protobuf to the two fixed OTLP
   log/metric POST paths. It verifies TLS chain/hostname and uses the supplied
   client identity. It refuses ambient header/compression/keylog variable
   presence and does not use ambient endpoint, proxy, redirect, retry or
   global exporter configuration. It is neither trace export nor a general
   HTTP client. The encoded byte limit bounds the wire body, not the original
   SDK model. Size the source-side batch/cardinality separately.
4. Bound both queues: the sink has 1–4096 queued log facts plus at most one
   worker-held batch of `min(queue_capacity, 64)` facts; each guarded signal
   has one queued job plus one in-flight job. The sink uses non-waiting
   `try_send` for log admission.
   `QueueDisposition::{Accepted, Full, Closed}` and `stats()` distinguish
   submitted, queued, dropped-full/closed and exporter results. A drop is a
   local log-admission outcome, not an inferred backend loss. Metrics may
   count facts whose logs dropped; do not combine the two count families
   as separate invocations.
5. At quiescent service shutdown, consume the runtime with `shutdown()`
   (blocking lifecycle operation, not a request-path operation). It drains
   accepted log work and returns final local counters, worker and metric
   shutdown status. Choose the deployment stop budget from actual queue depth,
   exporter deadlines and measured drain under outage; there is no universal
   fixed shutdown latency. Dropping the runtime is not a verified flush.
   There is no disk spool, crash recovery, automatic retry, durable receipt
   or exactly-once claim.

The guarded receiver must return HTTP 200 with a bounded, valid protobuf
response and no partial rejection or reported error. Local success is not a
durable backend receipt; a timeout/reset/rejection can be ambiguous. The
operator owns independent receipt reconciliation and duplicate detection.

A configured `service_name` is a label, not an authenticated identity.
The receiving operator must bind a separately enrolled service/issuer
identity to its explicit receiver policy and exact label catalogue. The
receiver must verify the enrolled client service identity under that policy;
certificate possession does not establish a physical device, end-user, agent,
or session identity.
Correlation IDs and event keys are for observation, not authentication,
authorization, provenance or replay authority. Do not overload these fields
with identity data.

See [typed invocation sink](private-otel-invocation-sink.md) and
[guarded transport](guarded-otlp-exporter.md) for exact contracts.

### Fictional qualification before service enrollment

The [synthetic OTLP acceptance CLI](synthetic-otlp-acceptance.md) is an opt-in
fixture, not a production producer. The public native qualification uses an
isolated loopback TLS receiver and ephemeral fixture credentials. It separately
probes the receiver using TLS 1.2 and TLS 1.3 fixture-only clients, then
exercises the CLI's paced off/on, typed fallback, separate bounded burst/drop
observation, receiver rejection and recovery. Start with local fake exporters
and prove lifecycle and exact label/count controls; then run the fictional
fixture on the exact qualified build.

Compare matched paced off/on/outage/recovery calls with independently chosen
fictional identifiers and the same cadence. Off mode has no exporter setup;
null local counters do not mean remotely observed zeros. Keep the separate
burst pressure observation out of non-overload overhead comparisons. Review
local admission and export counters independently of backend queries. Query
only authorized exact fictional event IDs within trusted service/issuer scope:
`<request_id>:logical` and `<request_id>:attempt:<ordinal>`, checking
duplicates, missing admitted IDs and the bounded metric labels. An observed
drop must be reported, not hidden by increasing the queue. A receiver rejection
and a durable backend outage are distinct fixtures. Reconcile within an
explicit finite window; do not infer permanent loss or exactly-once ingestion
from local export status. Repeat paired measurements and report sample sizes;
this does not establish general service latency or resource overhead.

Real service identity enrollment, collector admission, credentials, backend
access/retention and production data policy are separate operator-approved
deployment work. The synthetic test does not establish these, and enabling
the feature alone does not enable telemetry.

## Structured secret fields

`redaction::DEFAULT_REDACT_KEYS` includes `private_key`, `password`, and
`api_key` alongside token, client-secret and authorization fields.
`redact_json_keys` traverses objects and arrays and replaces the whole value
at matching keys. Matching is case-insensitive and exact: `private_key_id`
and `api_key_count` do not match. Explicit caller key lists are not extended.

The [synthetic structured-field corpus](../crates/mcp-toolkit-observability/tests/fixtures/README.md)
covers escaping, nested values, Unicode, and preservation of operational fields.
It does not prove arbitrary free-text scrubbing. The recursive helper has no
depth or size admission limit; callers must bound input and use allowlisted
client-error fields. Redaction remains heuristic telemetry defense in depth,
not a guarantee that a tool response is safe to disclose.

## Before / After Pattern

Before:

```rust
let error = sanitize_error_message(&err.to_string(), 512);
tracing::warn!(error = %error, "event store replay failed");
```

After:

```rust
use mcp_toolkit_observability::{emit_error, EventContext, Level};

emit_error(
    Level::WARN,
    "mcp.event_store.replay.failed",
    &EventContext::new(),
    &err,
);
```

Before:

```rust
tracing::info!("tool started");
tracing::info!("tool finished");
```

After:

```rust
use std::time::Duration;
use mcp_toolkit_observability::{
    DiagnosticToolName, RequestCorrelationId, ToolCallTerminalDiagnostic,
};

ToolCallTerminalDiagnostic::success(
    RequestCorrelationId::parse("018f3f8e-7b9a-4d12-8c34-1234567890ab")?,
    DiagnosticToolName::new("example.search")?,
    Duration::from_millis(12),
)
.emit();
# Ok::<(), Box<dyn std::error::Error>>(())
```

For the existing tracing-bridge terminal diagnostic, this typed terminal record
is the preferred completion boundary. It is distinct from the new logical and
physical-attempt facts used by the private invocation sink. It
emits one `mcp.tool_call.terminal` event with a fixed schema and consumes the
record. This guarantees at-most-once emission for that record instance; the
server lifecycle remains responsible for constructing one record per real tool
call. Failure records accept only toolkit-owned error code and class enum
variants. There is deliberately no API for arguments, request or response
bodies, tokens, claims, raw errors, or dynamic error identifiers. Request
correlation accepts only canonical lowercase RFC4122 UUID v4 values.
Schema/catalogue revisions accept only a fixed-width SHA-256 fingerprint.

UUID v4 validation checks syntax, version, and variant; it cannot prove that a
caller used a secure random source or establish trusted origin. Generate the
identifier with a cryptographically secure random source. Treat it only as a
correlation value, never as identity, authentication, authorization,
provenance, replay, or audit authority.

`DiagnosticToolName` validates only the identifier alphabet and byte bound; it
does not prove catalogue membership. Each server integration must source the
value from its registered catalogue entry and prove that mapping in its own
lifecycle tests.

Principal and session correlation are intentionally outside this initial
generic contract. Adding either requires a separately reviewed identity and
cryptographic substrate that owns key management, domain separation, rotation,
and correlation policy. Callers must not overload the request UUID, tool name,
or catalogue fingerprint with principal or session data.

## Server Migration Checklist

Use this checklist per server.

1. Add dependency features in the server `Cargo.toml`.
   - Minimum: `mcp-toolkit-observability` with `features = ["tracing-bridge"]`.
   - Optional metrics: add `metrics-facade`.
   - Legacy optional trace export or caller-owned typed sink: add `otel-export`.
   - Optional guarded log/metric transport: add `guarded-otlp` only with an
     explicitly admitted receiver.
2. Introduce a local `observability.rs` helper module.
   - Centralize event names.
   - Centralize context construction.
   - Avoid ad hoc event naming at call sites.
3. Replace startup and error-path logs.
   - Startup listening event.
   - Auth failure path.
   - Transport/session replay failures.
4. Replace tool completion logs with one typed terminal record.
   - `mcp.tool_call.terminal` with `outcome=success`.
   - `mcp.tool_call.terminal` with `outcome=failure` and closed error enums.
   - Keep start/progress events separate and low-volume only when operationally required.
   - Make the server lifecycle construct and consume one terminal record for
     each observed terminal result, including explicitly observed cancellation;
     do not invent an outcome on unobserved drop or panic.
5. Add task lifecycle logs if the server uses tasks.
6. Add metrics facade calls if metrics are enabled. For a typed invocation
   sink, use its fact recording APIs instead of duplicating facade counts.
7. Validate with toolkit tests, server smoke tests, and log redaction checks.
8. For typed invocation adoption, separately verify logical versus actual attempt
   accounting and bounded catalogue labels, preserving the existing wire contract.
   An exporter must be off by default unless explicitly configured and admitted.

## Rollout Sequence

Use a staged rollout:

1. Pilot one low-risk reference service.
   - Validate event names and payload quality.
   - Validate no secret leakage in emitted logs.
2. Apply the same pattern to read-only services.
   - These are usually safer than mutation-capable services.
   - Reuse the pilot helper module shape where possible.
3. Apply to mutation-capable or data-sensitive services.
   - Add stronger redaction and failure-path checks.
   - Enable metrics only after labels are reviewed for bounded cardinality.

## Operator Verification Checklist

After deploying a migrated server, verify:

1. Startup and auth diagnostics.
   - Expect a structured startup event.
   - Trigger an auth failure and confirm no raw token or secret appears.
2. Tool lifecycle diagnostics.
   - Run at least one successful tool call and one failing tool call.
   - Confirm the server integration creates exactly one terminal record for
     each call; the toolkit enforces only at-most-once emission per record.
   - Confirm the terminal event has the same request correlation identifier as
     the enclosing request path.
   - Confirm no identity, authorization, provenance, or replay decision relies
     on the request correlation identifier.
   - Confirm no principal, session, or device identity value is present; any
     configured service label does not itself authenticate a producer.
3. Metrics health if `metrics-facade` is enabled.
   - Confirm metrics exist and labels are bounded.
4. Redaction guarantees.
   - Inject a benign test token, URL, or control characters.
   - Confirm logs and metrics labels do not contain raw sensitive values.
5. Optional exporter health.
   - For legacy tracing, verify the existing configured endpoint policy.
   - For guarded private invocation export, verify the explicit admitted origin,
     client identity and trust, local queue/export counters, and independently
     query only the authorized exact fictional IDs at the backend.
   - Confirm exporter-off operation performs no private endpoint call.
   - Test receiver-unavailable versus backend-unavailable separately; a
     successful local OTLP response is not a durable receipt.

## Troubleshooting

`No adapter events appear`

- Confirm the server enabled the `tracing-bridge` feature.
- Confirm the tracing subscriber filter includes the relevant levels.

`Metrics missing`

- Confirm the `metrics-facade` feature is enabled.
- Confirm a metrics recorder or exporter is installed by the runtime.

`Legacy tracing OTel init error on startup`

- Confirm the legacy `otel-export` tracing path is explicitly intended.
- That existing API uses its supported gRPC trace protocol and may load
  `OTEL_EXPORTER_OTLP_ENDPOINT` from the environment; it is not the guarded
  private invocation path.

`Guarded private invocation exporter initialization or export error`

- Confirm the optional `guarded-otlp` feature and the caller-owned explicit
  HTTPS origin, trust certificate and client identity are correctly supplied.
- This path refuses ambient OTLP header/compression/keylog configuration and
  has no automatic external endpoint, retry, proxy, or trace transport.
- Use the closed result/counter receipt and authorized synthetic receiver query;
  do not print credentials, remote response text, or untrusted payloads.

`Unexpected high-cardinality labels`

- For the legacy facade, use its bounded label normalizers and remove
  user-input metric dimensions.
- For typed invocation facts, use the exact registered catalogue and closed
  enums; never turn arbitrary user values into metric labels.

`A terminal event needs additional payload`

- Do not add an arbitrary field map or raw error to the terminal contract.
- Map failures to a stable code and class.
- Put high-volume debugging data behind a separately reviewed diagnostic path.

`A service-specific error value needs to be recorded`

- Map it onto the closest toolkit-owned code and class enum at the service boundary.
- Propose an explicit enum extension when no existing code describes the failure.
- Do not leak dynamic error text, tenant identifiers, or dependency payloads
  through error identifiers.

## Rollback Strategy

1. Disable optional features in the server dependency declaration.
   - Stop and explicitly shut down any guarded private invocation sink first;
     disable `guarded-otlp` and its caller-owned configuration if withdrawing it.
   - Drop legacy `otel-export` if that tracing path is being withdrawn.
   - Drop `metrics-facade` next if needed.
   - Retain `tracing-bridge` unless a full rollback is required.
2. Revert server-local call-site migration commits if event semantics need a
   reset.
3. Re-run startup and auth-failure smoke checks after rollback.

## Validation Commands

Toolkit-level checks:

```bash
cargo test -p mcp-toolkit-observability --lib --tests
cargo test -p mcp-toolkit-observability --features tracing-bridge,metrics-facade,otel-export --lib --tests
cargo test --locked -p mcp-toolkit-observability --no-default-features --features guarded-otlp --lib guarded_otlp
cargo test --locked -p mcp-toolkit-observability --no-default-features --features guarded-otlp --example synthetic_otlp_acceptance
cargo build --locked -p mcp-toolkit-observability --no-default-features --features guarded-otlp --example synthetic_otlp_acceptance
python3 scripts/qualify_synthetic_otlp_cli.py debug
```

The fictional CLI commands above require a disposable Linux environment with
Python 3.10+, OpenSSL, and no actual receiver, account or credential. The
runner creates and cleans up the loopback fixture. Follow the linked CLI
runbook for release-mode qualification and a separately admitted synthetic
receiver; never substitute a production service in the fixture.

Legacy service-local smoke template (fictional placeholders, not an OTLP
receiver configuration):

```bash
cargo test
EXAMPLE_MCP_AUTH_MODE=delegation \
EXAMPLE_MCP_AUTH_DELEGATION_SECRET=dev-secret \
EXAMPLE_MCP_AUTH_DELEGATION_ISSUER=example-issuer \
EXAMPLE_MCP_AUTH_DELEGATION_AUDIENCE=example-service \
cargo run --release --bin <your-mcp-server-binary>
```

## References

- `docs/observability-evolution.md`
- `crates/mcp-toolkit-observability/src/tracing_bridge.rs`
- `crates/mcp-toolkit-observability/src/metrics_facade.rs`
- `crates/mcp-toolkit-observability/src/otel_export.rs`
- [Typed invocation sink](private-otel-invocation-sink.md)
- [Guarded OTLP exporter](guarded-otlp-exporter.md)
- [Synthetic OTLP acceptance CLI](synthetic-otlp-acceptance.md)
- [Runtime substrate umbrella issue #182](https://github.com/sednalabs/mcp-toolkit-rs/issues/182)
