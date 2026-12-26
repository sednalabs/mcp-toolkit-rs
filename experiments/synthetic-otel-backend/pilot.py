#!/usr/bin/env python3
"""Disposable synthetic OTLP backend qualification; requires Docker, no SDK or data."""
import base64
from collections import Counter
import json
import ipaddress
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

N = 800
LOG_STREAM = "synthetic_tool_events"
TRACE_STREAM = "synthetic_tool_traces"
METRIC_STREAM = "synthetic_tool_attempts"
CANARY = "FICTIONAL_RAW_MARKER_NOT_FOR_EXPORT"
EMAIL = "pilot@example.com"
PASSWORD = "Aa1!" + secrets.token_urlsafe(32)
AUTH = "Basic " + base64.b64encode(f"{EMAIL}:{PASSWORD}".encode()).decode()
SUFFIX = secrets.token_hex(8)
NETWORK = "synthetic-otel-pilot-" + SUFFIX
BACKEND = "synthetic-openobserve-" + SUFFIX
COLLECTOR = "synthetic-otel-collector-" + SUFFIX
OWNED_NETWORK = None
OWNED_CONTAINERS = {}
BASE = ""
OTLP = ""
HERE = Path(__file__).resolve().parent
START_US = time.time_ns() // 1000 - 60_000_000
METRIC_LABELS = ("role", "transport", "operation", "tool", "outcome")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def safe(text):
    return text.replace(AUTH, "[redacted]").replace(
        AUTH.removeprefix("Basic "), "[redacted]"
    ).replace(PASSWORD, "[redacted]")


def docker(*args, env=None, check=True):
    result = subprocess.run(
        ["docker", *args], env=env, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=180,
    )
    if check and result.returncode:
        raise RuntimeError(f"Docker {args[0]} failed: {safe(result.stderr)[-1000:]}")
    return result.stdout.strip()


def require(value, message):
    if not value:
        raise AssertionError(message)


def pinned_image(digest):
    require(bool(re.fullmatch(r"[^@]+@sha256:[0-9a-f]{64}", digest)), "bad image digest")
    docker("pull", "--platform", "linux/amd64", digest)
    refs = json.loads(docker("image", "inspect", "--format", "{{json .RepoDigests}}", digest))
    require(digest in refs, "registry digest mismatch")
    print(f"Verified immutable image: {digest}", flush=True)
    return digest


def create_owned_container(name, *args, env=None):
    container_id = docker("create", "--name", name, *args, env=env)
    require(bool(re.fullmatch(r"[0-9a-f]{64}", container_id)), "invalid newly created container ID")
    OWNED_CONTAINERS[name] = container_id
    docker("start", container_id)
    return container_id


def internal_address(name, port):
    require(docker("network", "inspect", "--format", "{{.Internal}}", OWNED_NETWORK) == "true",
            "network not internal")
    networks = json.loads(docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", OWNED_CONTAINERS[name]))
    require(set(networks) == {NETWORK}, "unexpected container network")
    published = json.loads(docker("inspect", "--format", "{{json .NetworkSettings.Ports}}", OWNED_CONTAINERS[name]))
    require(not any((published or {}).values()), "published container port")
    addr = ipaddress.IPv4Address(networks[NETWORK]["IPAddress"])
    configs = json.loads(docker("network", "inspect", "--format", "{{json .IPAM.Config}}", OWNED_NETWORK))
    require(any(addr in ipaddress.ip_network(c["Subnet"]) for c in configs if c.get("Subnet")),
            "address outside isolated network")
    require(any(addr in ipaddress.ip_network(cidr) for cidr in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")), "address not private")
    print(f"{name}: internal bridge only; no published ports; private host-reachable address verified",
          flush=True)
    return f"http://{addr}:{port}"


def req(url, method="GET", data=None, auth=True, timeout=10):
    require(url.startswith(BASE + "/") or url.startswith(OTLP + "/"), "non-pilot destination")
    headers = {"Content-Type": "application/json"}
    if auth and url.startswith(BASE + "/"):
        headers["Authorization"] = AUTH
    body = None if data is None else json.dumps(data, separators=(",", ":")).encode()
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with HTTP.open(request, timeout=timeout) as response:
            payload = response.read(8 * 1024 * 1024)
            try:
                decoded = json.loads(payload) if payload else {}
            except ValueError:
                decoded = {}
            return response.status, decoded
    except urllib.error.HTTPError as error:
        # Do not print response bodies: backend diagnostics may contain secrets.
        return error.code, {}


def wait_until(fn, label, seconds=75):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = fn()
            if result:
                return result
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            pass
        time.sleep(0.5)
    raise AssertionError(f"timeout: {label}")


def attrs(values):
    return [{"key": key, "value": {"intValue": str(val)} if isinstance(val, int)
             else {"stringValue": val}} for key, val in values.items()]


def fid(n):
    return str(uuid.UUID(int=n, version=4))


def resource():
    return {"attributes": attrs({"service.name": "synthetic-pilot",
                                 "baggage": CANARY, "raw_payload": CANARY})}


def scope():
    return {"name": "synthetic-pilot", "version": "1", "attributes": attrs({"raw_payload": CANARY})}


def make_facts(first, count):
    events, spans, buckets = [], [], Counter()
    for n in range(first, first + count):
        tid = uuid.UUID(fid(n + 1)).hex
        common = {
            "request_id": fid(n + 1), "role": "server", "transport": "stdio" if n % 2 else "streamable_http",
            "operation": "tool_call", "tool": "pilot_alpha" if n % 2 else "pilot_beta",
        }
        attempts = 2 if n % 5 == 0 else 1
        root_sid = f"{n * 4 + 1:016x}"
        now = time.time_ns()
        for ordinal in range(attempts + 1):
            logical = ordinal == 0
            sid = f"{n * 4 + 1 + ordinal:016x}"
            outcome = "dependency_error" if not logical and ordinal < attempts else "success"
            fact = dict(common, event_id=fid(100000 + n * 4 + ordinal), fact_kind="logical" if logical else "attempt",
                        outcome=outcome, duration_ms=2 if logical else 1)
            fact["attempts_started" if logical else "attempt_ordinal"] = attempts if logical else ordinal
            if logical:
                fact["cache"] = "not_observed"
            # Fictional negative controls, never real payload/baggage.
            unsafe = dict(fact, raw_payload=CANARY, baggage=CANARY)
            events.append({"timeUnixNano": str(now), "observedTimeUnixNano": str(now),
                           "severityNumber": 9, "body": {"stringValue": CANARY},
                           "traceId": tid, "spanId": sid, "attributes": attrs(unsafe)})
            span = {"traceId": tid, "spanId": sid, "name": "logical" if logical else "attempt",
                    "kind": 2, "startTimeUnixNano": str(now - fact["duration_ms"] * 1_000_000),
                    "endTimeUnixNano": str(now), "attributes": attrs(unsafe),
                    "status": {"code": 1 if outcome == "success" else 2}}
            if not logical:
                span["parentSpanId"] = root_sid
                buckets[tuple(fact[k] for k in METRIC_LABELS)] += 1
            spans.append(span)
    return events, spans, buckets


def otlp(signal, records, key):
    payload = {"resource" + key: [{"resource": resource(), "scope" + key: [
        {"scope": scope(), {"logs": "logRecords", "traces": "spans", "metrics": "metrics"}[signal]: records}
    ]}]}
    t = time.monotonic()
    code, result = req(OTLP + "/v1/" + signal, "POST", payload, auth=False)
    require(code == 200, f"OTLP {signal} HTTP {code}")
    partial = result.get("partialSuccess", {})
    require(not any(int(partial.get(k, 0)) for k in ("rejectedLogRecords", "rejectedSpans", "rejectedDataPoints")),
            f"OTLP receiver rejected {signal}")
    return (time.monotonic() - t) * 1000


def search(stream, kind, sql=None, size=5000):
    body = {"query": {"sql": sql or f'SELECT * FROM "{stream}"',
                      "start_time": START_US, "end_time": time.time_ns() // 1000 + 60_000_000,
                      "from": 0, "size": size}, "search_type": "other", "timeout": 10}
    code, response = req(BASE + f"/api/default/_search?type={kind}&use_cache=false", "POST", body)
    if code != 200:
        return None
    require(not response.get("is_partial", False), f"partial {kind} query")
    return response


def rows(stream, kind, sql=None, size=5000):
    response = search(stream, kind, sql, size)
    return None if response is None else response.get("hits", [])


def all_events(expected, seconds=75):
    def read():
        hits = rows(LOG_STREAM, "logs")
        if hits is None:
            return False
        ids = {hit.get("event_id") for hit in hits}
        require(ids <= expected, "unexpected event IDs or missing event_id field")
        return hits if ids == expected else False
    return wait_until(read, f"all {len(expected)} unique event IDs", seconds)


def attr_value(event, name):
    return next(x["value"].get("stringValue", x["value"].get("intValue"))
                for x in event["attributes"] if x["key"] == name)


def assert_private(rows_, name):
    serial = json.dumps(rows_)
    require(CANARY not in serial, f"forbidden marker persisted in {name}")
    require(not any(key in serial for key in ('"raw_payload"', '"baggage"', '"scope_raw_payload"')),
            f"forbidden raw field persisted in {name}")


def schema(stream, kind):
    code, result = req(BASE + f"/api/default/streams/{stream}/schema?type={kind}")
    require(code == 200, f"schema read {kind} HTTP {code}")
    return result


def main():
    global BASE, OTLP, OWNED_NETWORK
    # Publisher registry digests resolved from the exact stable releases and
    # verified in the prior native pull. No private registry credentials.
    oo = pinned_image("openobserve/openobserve@sha256:8a7a4e2ea1b7e5ca8b38291e16921ac6c141c2f7370ce45b00e0eb8225c048b9")
    collector = pinned_image("ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib@sha256:f563e1c93442c64c14b6922c9ec92ef611b74af509987e17014e685d64f2b8d0")
    network_id = docker("network", "create", "--internal", NETWORK)
    require(bool(re.fullmatch(r"[0-9a-f]{64}", network_id)), "invalid newly created network ID")
    OWNED_NETWORK = network_id
    require(docker("network", "inspect", "--format", "{{.Internal}}", OWNED_NETWORK) == "true", "network not internal")
    env = dict(os.environ, ZO_ROOT_USER_EMAIL=EMAIL, ZO_ROOT_USER_PASSWORD=PASSWORD)
    create_owned_container(BACKEND, "--network", OWNED_NETWORK, "--network-alias", "openobserve",
           "--cpus", "2", "--memory", "3g",
           "-e", "ZO_ROOT_USER_EMAIL", "-e", "ZO_ROOT_USER_PASSWORD", "-e", "ZO_LOCAL_MODE=true",
           "-e", "ZO_DATA_DIR=/data", "-e", "ZO_TELEMETRY=false", "-e", "ZO_MMDB_DISABLE_DOWNLOAD=true",
           "-e", "ZO_USAGE_REPORTING_ENABLED=false", "-e", "ZO_RESULT_CACHE_ENABLED=false",
           oo, env=env)
    BASE = internal_address(BACKEND, 5080)
    wait_until(lambda: req(BASE + "/healthz", auth=False)[0] == 200, "backend health")
    e = dict(os.environ, PILOT_OTLP_AUTH=AUTH)
    create_owned_container(COLLECTOR, "--network", OWNED_NETWORK,
           "--cpus", "1", "--memory", "512m",
           "-e", "PILOT_OTLP_AUTH", "-v", f"{HERE / 'collector.yaml'}:/etc/otelcol-contrib/config.yaml:ro",
           collector, env=e)
    OTLP = internal_address(COLLECTOR, 4318)
    # Empty OTLP request establishes readiness without creating a data record.
    wait_until(lambda: req(OTLP + "/v1/logs", "POST", {"resourceLogs": []}, auth=False)[0] == 200,
               "collector health")
    events, spans, bucket_counts = make_facts(0, N)
    expected = {attr_value(event, "event_id") for event in events}
    require(len(expected) == len(events), "generator duplicate")
    timings = []
    sent = events + events[:10]  # replay ten identical facts; no hidden dedup claim.
    for i in range(0, len(sent), 100):
        timings.append(otlp("logs", sent[i:i+100], "Logs"))
    for i in range(0, len(spans), 100):
        otlp("traces", spans[i:i+100], "Spans")
    points = []
    for labels, total in bucket_counts.items():
        a = dict(zip(METRIC_LABELS, labels))
        a.update(request_id=fid(999999), raw_payload=CANARY, baggage=CANARY)
        points.append({"attributes": attrs(a), "timeUnixNano": str(time.time_ns()), "asInt": str(total)})
    otlp("metrics", [{"name": METRIC_STREAM, "description": "Synthetic aggregate attempt count",
                      "unit": "1", "gauge": {"dataPoints": points}}], "Metrics")
    hits = all_events(expected)
    assert_private(hits, "logs")
    require(all(h.get("body") == "synthetic_tool_fact" for h in hits), "unexpected log body")
    counts = Counter(h["event_id"] for h in hits)
    require(all(v >= 1 for v in counts.values()), "lost event")
    actual_dups = sum(v - 1 for v in counts.values())
    # Exact SQL equality and aggregation, not client-only inference.
    first_id = attr_value(events[0], "event_id")
    q = f'SELECT * FROM "{LOG_STREAM}" WHERE event_id = \'{first_id}\''
    t = time.monotonic()
    exact = rows(LOG_STREAM, "logs", q, 100)
    lookup_ms = (time.monotonic() - t) * 1000
    require(exact and all(h["event_id"] == first_id for h in exact), "exact ID lookup failed")
    q = f'SELECT fact_kind, count(DISTINCT event_id) AS n FROM "{LOG_STREAM}" GROUP BY fact_kind'
    grouped = rows(LOG_STREAM, "logs", q, 100)
    require(grouped is not None and {h["fact_kind"]: int(h["n"]) for h in grouped} ==
            {"logical": N, "attempt": len(events) - N}, "logical/attempt aggregation mismatch")
    q = f'SELECT count(DISTINCT request_id) AS n FROM "{LOG_STREAM}"'
    require(int(rows(LOG_STREAM, "logs", q, 100)[0]["n"]) == N, "request grouping mismatch")
    # Query and correlate the first trace exactly.
    tid = events[0]["traceId"]
    q = f'SELECT * FROM "{TRACE_STREAM}" WHERE trace_id = \'{tid}\''
    trace = wait_until(lambda: (h if (h := rows(TRACE_STREAM, "traces", q, 100)) and len(h) == 3 else False),
                       "first trace with logical and two attempt spans")
    require(all(x["trace_id"] == tid for x in trace), "trace correlation mismatch")
    assert_private(trace, "traces")
    # Metric labels are finite enums/registry names, never logical/attempt IDs.
    metric = wait_until(lambda: (h if (h := rows(METRIC_STREAM, "metrics")) and len(h) == len(bucket_counts) else False),
                        "aggregate metric series")
    assert_private(metric, "metrics")
    actual = {tuple(h[k] for k in METRIC_LABELS): int(h["value"]) for h in metric}
    require(actual == dict(bucket_counts), "aggregate metric values differ")
    require(not any(k in h for h in metric for k in ("request_id", "event_id", "attempt_ordinal")), "high-cardinality metric labels retained")
    for stream, kind in [(LOG_STREAM, "logs"), (TRACE_STREAM, "traces"), (METRIC_STREAM, "metrics")]:
        fields = {f["name"] for f in schema(stream, kind)["schema"]}
        require(not any("raw_payload" in f or "baggage" in f for f in fields), f"{kind} forbidden schema field")
    # Admin-only backend boundary: unauthenticated query must not yield data.
    denied, _ = req(BASE + f"/api/default/_search?type=logs", "POST",
                    {"query": {"sql": f'SELECT * FROM "{LOG_STREAM}"',
                               "start_time": START_US, "end_time": time.time_ns() // 1000,
                               "from": 0, "size": 1}}, auth=False)
    require(denied in (401, 403), f"unauthenticated query HTTP {denied}")
    # Read-back of retention setting, not a claim of physically observed aging.
    code, _ = req(BASE + f"/api/default/streams/{LOG_STREAM}/settings?type=logs", "PUT",
                  {"data_retention": 7, "store_original_data": False})
    require(code == 200, f"retention update HTTP {code}")
    settings = schema(LOG_STREAM, "logs")["settings"]
    require(settings.get("data_retention") == 7 and settings.get("store_original_data", False) is False,
            "retention/original-data settings not applied")
    # Brief backend outage after initial reconciliation. Receiver acceptance is
    # distinguished from durable backend observation, with bounded retry queue.
    later, _, _ = make_facts(N, 12)
    late_expected = {attr_value(event, "event_id") for event in later}
    docker("pause", OWNED_CONTAINERS[BACKEND])
    try:
        otlp("logs", later, "Logs")
        time.sleep(3)
    finally:
        docker("unpause", OWNED_CONTAINERS[BACKEND])
    recovered = all_events(expected | late_expected)
    assert_private(recovered, "recovered logs")
    # Tiny relational correctness baseline (SQLite only; not a PostgreSQL or
    # ClickHouse performance benchmark).
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE receipt(event_id TEXT PRIMARY KEY, request_id TEXT, fact_kind TEXT)")
    t = time.monotonic()
    db.executemany("INSERT OR IGNORE INTO receipt VALUES (?, ?, ?)",
                   [(attr_value(x,"event_id"), attr_value(x,"request_id"), attr_value(x,"fact_kind")) for x in sent])
    db.commit()
    distinct = db.execute("SELECT count(*) FROM receipt").fetchone()[0]
    sql_ms = (time.monotonic() - t) * 1000
    require(distinct == len(expected), "relational replay baseline mismatch")
    print(json.dumps({"scope": "synthetic single-run pilot", "logical_requests": N,
                      "unique_events": len(expected), "receiver_records": len(sent),
                      "observed_rows": len(hits), "observed_duplicate_rows": actual_dups,
                      "metric_series": len(metric), "exact_trace_spans": len(trace),
                      "outage_unique_events_accepted": len(late_expected),
                      "outage_unique_events_recovered": len({r["event_id"] for r in recovered} & late_expected),
                      "unobserved_event_ids": len((expected | late_expected) - {r["event_id"] for r in recovered}),
                      "retention_config_days": 7, "unauthenticated_query_status": denied,
                      "log_batch_receiver_median_ms": sorted(timings)[len(timings)//2],
                      "log_batch_receiver_max_ms": max(timings), "exact_backend_lookup_ms": lookup_ms,
                      "sqlite_in_memory_insert_distinct_ms": sql_ms}, sort_keys=True), flush=True)
    print(docker("stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}} {{.CPUPerc}}", OWNED_CONTAINERS[BACKEND], OWNED_CONTAINERS[COLLECTOR]), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(safe(f"Pilot failed: {error}"), file=sys.stderr)
        # No raw backend dump. Only sanitized last diagnostic lines.
        for container_id in OWNED_CONTAINERS.values():
            print(safe(docker("logs", "--tail", "12", container_id, check=False)), file=sys.stderr)
        raise SystemExit(1)
    finally:
        if BACKEND in OWNED_CONTAINERS:
            docker("unpause", OWNED_CONTAINERS[BACKEND], check=False)
        for container_id in reversed(list(OWNED_CONTAINERS.values())):
            docker("rm", "-f", "-v", container_id, check=False)
        if OWNED_NETWORK is not None:
            docker("network", "rm", OWNED_NETWORK, check=False)
