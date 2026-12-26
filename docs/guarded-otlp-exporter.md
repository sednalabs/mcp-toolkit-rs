# Opt-in guarded OTLP/HTTP exporters

The `guarded-otlp` feature is explicitly opt-in. The caller provides an
approved HTTPS origin (authority only, no empty port or noncanonical numerical
IPv4 alias), one dedicated trust certificate,
combined PEM client identity, request/response byte and time limits, and
metric temporality. No ambient exporter, endpoint, credential, headers,
compression selection, proxies, redirects, retries, key logging, or global
registration. Ambient OTLP header/compression/keylog variable presence
refuses operation; other ambient exporter settings do not select behavior.
Only canonical `/v1/logs` and `/v1/metrics` via fixed POST with binary
protobuf content/accept headers. TLS chain/hostname verification is mandatory.

Use `GuardedOtlpExporters::new` then pass its `logs` and `metrics` to
`PrivateOtelRuntime::new` in the explicitly configured service. The application
owns approved enrollment, credential custody, origin choice, source-side
typed privacy validation and service identity binding. This is not general HTTP
execution, an ambient telemetry initialization, or a replacement for the
invocation sink's source privacy contract. The SDK-to-proto transforms are
the official OpenTelemetry grouping and metric conversions.

Each signal owns a non-runtime worker and local bounded channel (one queued
plus one in flight). No blocking client construction, network I/O, or client
destruction on the request path. The existing typed sink offers facts
nonblocking to its separate worker. Exporter calls themselves are synchronous
bounded operations inside SDK workers; do not call them on an async request
thread. An encoded length limit bounds the transmitted body, not the memory of
the original caller-owned SDK model. Configure total and connect timeouts
explicitly; each queued job carries an absolute deadline, and the receiver
wait is bounded even when the worker is still completing network I/O.
Shutdown closes admission, drains bounded admitted work, and reports
timeout/uncertainty instead of retrying; call explicit SDK shutdown.

HTTP status must be 200 with protobuf content type and no unsupported
content encoding. Fixed and streamed bodies are bounded, invalid protobuf,
partial rejection (including negative counts), and reported error messages
fail closed. Errors and Debug representations are closed and do not report
response bodies, headers, raw credentials or endpoint text. Export success
only says the local OTLP response was successful; timeout/rejection/reset
can be ambiguous and is not proof of zero backend ingestion. No retry or
exactly-once/durable receipt claim.

## Synthetic qualification

Linux native fixture uses ephemeral OpenSSL CA and client/server credentials
and only isolated loopback TLS sockets, never an actual endpoint or account.
Portable pure config/protobuf-response tests also run wherever the feature
builds. The native fixture checks both SDK exporters through the private
invocation sink, mTLS negatives, explicit authority, strict response,
redirect/proxy refusal, ambient-header rejection, bounded slow response,
shutdown and no raw response/error disclosure. No test keys committed.

```sh
cargo test --locked -p mcp-toolkit-observability --no-default-features --features guarded-otlp --lib guarded_otlp
```
