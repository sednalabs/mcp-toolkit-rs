# Opt-in native OpenTelemetry invocation sink

The optional `mcp_toolkit_observability::private_otel_sink` module uses the
existing `otel-export` feature. It does not configure a destination, read
endpoint/auth headers, select a proxy, install a global tracer/meter/logger or
metrics recorder, or enable network export by default. The application must
construct and supply a **caller-owned** OpenTelemetry SDK `LogExporter` and
`PushMetricExporter`. This supports the existing locked SDK 0.32 APIs; there
are no new dependencies or feature changes. The exporters must be appropriate
for SDK-owned synchronous worker threads, use finite timeouts and implement
the application's explicit transport, TLS, authentication and privacy policy.
An endpoint factory and production collector configuration are separate work.

## Semantics

Consume the existing typed v1 `InvocationFact` or `AttemptFact` using
`PrivateOtelRuntime::record_invocation` or `record_attempt`, not their
separate facade `record_metrics` methods. The runtime records native
OpenTelemetry counters and latency histograms regardless of log-queue
admission. The two metric families are:

- `mcp.toolkit.invocations`, `mcp.toolkit.invocation.duration`
- `mcp.toolkit.invocation.attempts`, `mcp.toolkit.invocation.attempt.duration`

Only the registered/fallback tool, closed role, transport, operation, outcome
and logical cache labels are attached. No request/parent/event identifier,
attempt ordinal, user/device identity or source payload is present in metric
attributes. Ambient context is detached while recording metric observations.
Consumers must reuse a bounded service registry, not create unbounded new
registries across calls. The SDK's own configured cardinality/overflow policy remains applicable;
do not infer exact per-label counts from overflowed series. Do not add these
metrics to the existing facade families as if they were independent calls.

The private usage log snapshot has only fact version, logical/attempt kind,
caller-minted correlation ID (optional parent), closed labels and measured
duration. Logical observations include cache and attempts started; physical
attempts include the ordinal. It uses fixed event/body name
`mcp_toolkit_invocation_fact_v1`, `duration_ms` as fractional milliseconds,
and the timestamp at local observation. There are no arbitrary attribute
maps, raw payloads, raw error strings, baggage, claimed identity or inferred
device. The registered label catalogue and service label must be trusted
non-secret configuration. Correlation and event IDs are for observation only,
not authority, proof of provenance, or replay prevention.

For reconciliation the deterministic event key is the caller-minted invocation
ID plus `:logical` or `:attempt:<ordinal>`. Reconcile within trusted service/
issuer scope, and mint a distinct ID per real logical invocation. If the
producer reuses a correlation ID, event-key uniqueness is not guaranteed.
This module does not deduplicate or persist the facts.

## Backpressure and shutdown

The logical/attempt fact is consumed and copied to a closed owned snapshot.
Native SDK metrics are recorded locally. One background log worker drains a
bounded queue (1–4096 pending records) and immediately coalesces up to 64
available records into one exporter call. A worker-held batch is also bounded,
so at most `queue_capacity + min(queue_capacity, 64)` records are resident.
Submission uses `try_send`, reporting accepted/full/closed without waiting for
the exporter. Record admission and native metrics remain independent of log
export. Queue-full/dropped, queue admission, per-record exporter result and
metric export result counters are separately exposed through a local health
snapshot. Caller-owned exporters remain responsible for their own internal
diagnostics.

A queue acceptance is not a durable receipt. Exporter success is not proof of
backend observation, absence of partial rejection, or exactly-once ingestion.
A live snapshot can transiently race with another producer/worker; quiescent
shutdown drains accepted work in bounded batches and reports final local
counts, worker and metric shutdown status. With a caller exporter that honors
finite per-call deadlines, shutdown work is bounded by the accepted record
limit and exporter deadline (at queue capacity 64, at most two log export
calls plus exporter shutdown). Invoke it at lifecycle teardown, not on a
request path. Dropping the runtime closes its sender but is not a
verified flush. No disk spool, retries beyond caller exporter behavior, or
crash recovery is claimed. Exact accounting additionally requires bounded
authenticated backend acknowledgment and separate receipt reconciliation.

Numeric descriptor-stage facts remain in the v1 contract; this exporter
slice maps logical and physical invocation observations only. No existing
terminal tool diagnostics, tracing initialization or facade APIs are changed.
The path-scoped observability contract workflow exercises locked no-default,
facade-only and OTel-only feature modes, in addition to the ordinary full
qualification after retargeting. No production endpoint is used by the native
tests: fake SDK exporters check
actual aggregate numeric counts despite private queue saturation, closed
attribute keys and unknown-label redaction, event ordinal, exporter failure
separated from acceptance, bounded burst coalescing, and explicit drain.

## Primary API basis

[OpenTelemetry Rust OTLP 0.32.0](https://github.com/open-telemetry/opentelemetry-rust/tree/opentelemetry-otlp-0.32.0)
has logs/metrics in default features and the SDK exposes native
[LogExporter](https://github.com/open-telemetry/opentelemetry-rust/blob/opentelemetry-otlp-0.32.0/opentelemetry-sdk/src/logs/export.rs)
and [PushMetricExporter](https://github.com/open-telemetry/opentelemetry-rust/blob/opentelemetry-otlp-0.32.0/opentelemetry-sdk/src/metrics/exporter.rs).
The internal fact names are not asserted to conform to the development-stage
MCP GenAI semantic conventions; a future versioned export mapping can be
qualified separately.
