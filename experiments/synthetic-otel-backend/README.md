# Disposable OpenTelemetry / OpenObserve OSS qualification

This experiment runs synthetic fictional tool facts only on a public hosted
runner. No real tool payload, user identities, device identifiers, repository
credentials, or existing telemetry endpoint is read. It creates a temporary
internal Docker network and loopback-only published ports; the backend's
telemetry and MMDB downloads are disabled. The root password is generated in
process and passed by environment variable, not saved to source or printed.
Only public release image pulls require internet. Containers execute by
the actual registry digest resolved from the official release tag.

Pinned release selection: OpenTelemetry Collector Contrib
[v0.167.0](https://github.com/open-telemetry/opentelemetry-collector-releases/releases/tag/v0.167.0)
and OpenObserve OSS [v1.3.0](https://github.com/openobserve/openobserve/releases/tag/v1.3.0),
the latest official release as of 26 December 2026. The run prints exact
registry digests. The fixture uses standard OTLP HTTP from Python, Collector
allowlists and bounded memory queue, OpenObserve SQL search and stream API.

It reconciles event IDs and logical/attempt grouping after deliberate replay,
validates exact log/trace/metric lookup, verifies high-cardinality IDs are
absent from metric labels and fictional raw/baggage markers are absent from
backend records and schema, checks rejected unauthenticated query, tests
retention setting readback and brief backend outage/recovery. A tiny in-memory
SQLite uniqueness comparison is a correctness control, not a comparative
database benchmark. Latency/resource measurements describe this local modest
load only. No requirement claims exactly-once delivery, durable crash recovery,
actual retention expiry, production throughput or a general privacy proof.
OpenObserve OSS is an admin-only backend candidate here; scoped agent query
authorization is a separate service and must not be inferred from stream names.
No real telemetry may be connected merely because the fixture passes.
