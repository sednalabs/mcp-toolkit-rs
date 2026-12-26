# Synthetic-only mTLS and persistent queue qualification

Separate disposable hosted-runner experiment, reusing the independently
reviewed fictional backend fixture. No private VM configuration, real
credentials, source identities, or private telemetry. Both OCI image digests
are the prior successful exact qualified public versions. Generate ephemeral
test CA/server/client and incorrect-CA certificates in an owned temporary
directory; only server key/cert and admitted synthetic CA mounted in Collector.
Requires default local Docker Unix socket, no DOCKER_HOST/DOCKER_CONTEXT
overrides, no published ports, internal bridge only. Host connects only to inspected
private addresses, no proxy redirects; external runtime egress denied.

This tests the generic collector config shape for TLS receiver, explicit
persistent file_storage queue with fsync, bounded logical byte queue and
per-file size, fail-fast overflow and bounded retries. It is not an actual
SDK event serializer or private host configuration. Native results must
distinguish receiver/queue acceptance from final backend observation, compare
unique IDs after abrupt collector restart and backend outage, and deliberately
exercise tiny-queue overflow/retry-exhaustion and reconcile missing IDs in a
finite query window with actual counters (not permanent loss proof). No
exactly-once, all-host power-loss durability, general privacy, or production
throughput claims. Source data is entirely generated synthetic fixture values.
