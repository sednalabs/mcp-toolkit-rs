# Version-preserving DuckDB migration candidate

This private implementation experiment keeps the production scratchpad backend
unchanged while qualifying a direct C API adapter. The native engine is pinned
to the existing workspace's libduckdb-sys version and checksum. The isolated
manifest intentionally has no Rust Arrow or high-level duckdb dependency.
The workflow seeds resolution with the workspace lock and requires the
resulting isolated lock to contain no Chrono or Rust Arrow.

The adapter owns database, connection, prepared statements, results and chunks;
binds values without interpolation; projects bounded native scalar, decimal,
temporal, binary and nested values; and supports interruption. It is not a
SQL admission boundary. The existing scratchpad policy and containment must
remain the only entry point in a subsequent integration.

This draft is not a production switch. Before integration: compile and fix
candidate diagnostics; differential-test the full existing type/column
projection (including huge integer metadata, timestamp units, UUID, union,
TIME_TZ, nonfinite values, map/enum, null, empty and duplicate columns);
validate all current scratchpad bootstrap settings, prepare semantics,
resource bounds, cancellation/recovery, storage interoperability with the
legacy wrapper, cross-platform builds, and full existing toolkit tests.
Then migrate toolkit and consumers, remove the high-level DuckDB and Arrow
dependencies, and verify their actual lockfiles and security scans. No
exceptions or production activation are authorized by this experiment.
