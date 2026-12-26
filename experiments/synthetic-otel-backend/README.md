# Disposable OpenTelemetry / OpenObserve OSS qualification

This experiment is designed for a disposable public hosted runner and runs
synthetic fictional tool facts only. It mints unique resource names, tracks
only successfully created Docker IDs, and cleans up only those owned IDs
(including their anonymous volumes). No real tool payload, user identities, device identifiers, repository
credentials, or existing telemetry endpoint is read. It creates a temporary
internal Docker network with no published ports; the host verifies the exact
private bridge address and network membership before connecting. The backend's
telemetry and MMDB downloads are disabled. The root password is generated in
process and passed by environment variable, not saved to source or printed.
Only public release image pulls require internet. Containers execute by
the actual immutable registry digests resolved from the official release tags:

- OpenObserve: `openobserve/openobserve@sha256:8a7a4e2ea1b7e5ca8b38291e16921ac6c141c2f7370ce45b00e0eb8225c048b9`
- Collector: `ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib@sha256:f563e1c93442c64c14b6922c9ec92ef611b74af509987e17014e685d64f2b8d0`

Pinned release selection: OpenTelemetry Collector Contrib
[v0.167.0](https://github.com/open-telemetry/opentelemetry-collector-releases/releases/tag/v0.167.0)
and OpenObserve OSS [v1.3.0](https://github.com/openobserve/openobserve/releases/tag/v1.3.0),
the latest official release as of 26 December 2026. The run prints exact
registry digests. The fixture uses standard OTLP HTTP from Python, Collector
allowlists and bounded memory queue, OpenObserve SQL search and stream API.

The events illustrate a typed logical/attempt OTLP mapping, not a production
SDK serializer: synthetic event_id is an extra replay/dedup test identifier.
The tool label and enum values are limited to the generated fixture; physical
attempts omit logical cache/attempt-count fields. It reconciles event IDs and
logical/attempt grouping after deliberate replay,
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
