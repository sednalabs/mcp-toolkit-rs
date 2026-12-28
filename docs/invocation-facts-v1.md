# Invocation facts v1: additive observability contract

This source slice provides a transport-independent, payload-free observation
API and bounded metric adapter in `mcp-toolkit-observability::invocation_facts`.
No new dependencies, network destination, default exporter, identity
subsystem, or automatic server middleware are introduced. The existing
`emit_tool_call_terminal` and legacy metrics APIs are unchanged.

## Integration boundaries

* Construct one immutable `ToolLabelRegistry` per trusted configuration from
  explicitly registered names. It bounds distinct names at 256, each at 48
  bytes, rejects invalid or reserved names, and resolves all unknown request
  strings to `_OTHER` without storing them. This is not a global bound across
  dynamically created registries/processes; consumers must bound their
  configuration cardinality. Names must not encode credentials or identities.
* Mint request and nested parent correlations at the trusted lifecycle owner;
  the existing `RequestCorrelationId` checks syntax only. Correlations are not
  metric labels, authentication, device identity, session identifiers, or
  authorization. No raw input/output, claim, URL, error text, or baggage field
  exists in either fact.
* Open one `Invocation` for each logical observed operation. Call
  `start_attempt` only at each real physical attempt, including retries. Finish
  the attempt token and then the logical invocation, explicitly supplying
  measured durations and closed outcomes. Accepted work or input-required
  responses are not completed tool success. Cache hit is a separate
  observation; do not fabricate a backend attempt for cached execution. A
  dropped token is not a synthetic cancellation or completion. Borrowed
  attempt facts prevent finishing an invocation while they are in use.
* Each terminal token is consumed to construct its one fact; this does **not**
  ensure callers construct one token per operation, export delivery, event
  deduplication, or distributed exactly-once. The consumer is responsible for
  actual lifecycle edges and bounded asynchronous sink/drop accounting. It can
  inspect the fact through typed accessors before consuming it to record
  metrics. Metrics are no-op without the feature or recorder.
* Logical and physical metrics are separate families and should not be added,
  nor added to the legacy metrics as if those count independent calls.
  Registry/operation/role/transport/outcome/cache are the only new dimensions.
  No correlations, attempt ordinals, arbitrary strings, or identity labels.
* Completed logical and physical facts may carry one closed
  `InvocationFailureReason` and an optional validated downstream
  `HttpFailureStatus` (400–599). The private OTLP log uses `failure_reason` and
  `failure_http_status`; these fields are omitted when no failure is attached
  and never become metric dimensions. Failure reasons are bounded categories,
  not a place for provider messages or other request-specific detail.
* `DescriptorObservation` accepts measured numeric counts by canonical, wire,
  or model-presented stage; the owner decides appropriate scope. These stages
  can overlap, and bytes are not provider-reported tokens. No estimate or
  automatic descriptor export is supplied.

## Upstream compatibility

MCP stable revision 2026-07-28 reserves the W3C context carriers in `_meta`
([SEP-414](https://modelcontextprotocol.io/seps/414-request-meta)).
The standalone [OpenTelemetry GenAI semantic conventions v0.1.0](https://github.com/open-telemetry/semantic-conventions-genai/tree/v0.1.0)
MCP conventions are development-stage. This internal versioned fact contract
does not claim conformance with their evolving wire/export mapping. A later
export adapter can translate closed fields into a pinned semantic version.
The consuming server remains responsible for lifecycle wiring and private
collector policy.
