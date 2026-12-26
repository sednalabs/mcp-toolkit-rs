#!/usr/bin/env python3
"""Synthetic-only mTLS and persistent queue qualification on disposable Docker."""
import collections
import base64
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "pilot", HERE.parent / "synthetic-otel-backend" / "pilot.py")
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)
OO = "openobserve/openobserve@sha256:8a7a4e2ea1b7e5ca8b38291e16921ac6c141c2f7370ce45b00e0eb8225c048b9"
OTEL = "ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib@sha256:f563e1c93442c64c14b6922c9ec92ef611b74af509987e17014e685d64f2b8d0"
require = pilot.require
docker = pilot.docker
TMP = None


def command(*args):
    r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=30)
    require(r.returncode == 0, f"{args[0]} failed")
    return r.stdout.strip()


def owner(path, uid, gid):
    # Only paths created below our random temporary directory.
    require(path.resolve().is_relative_to(TMP.resolve()), "not pilot-owned path")
    command("sudo", "chown", "-hR", f"{uid}:{gid}", str(path))


def image_uid(image):
    user = docker("image", "inspect", "--format", "{{.Config.User}}", image)
    if not user:
        return 0, 0
    match = re.fullmatch(r"(\d+)(?::(\d+))?", user)
    require(match is not None, "unexpected image user; do not infer permissions")
    uid = int(match.group(1))
    return uid, int(match.group(2) or uid)


def ca(folder, stem):
    command("openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
            "-days", "1", "-subj", f"/CN=Fictional {stem} CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
            "-keyout", str(folder / f"{stem}.key"),
            "-out", str(folder / f"{stem}.crt"))
    (folder / f"{stem}.key").chmod(0o600)


def certificate(folder, stem, issuer, purpose, ips=()):
    key = folder / f"{stem}.key"
    csr = folder / f"{stem}.csr"
    ext = folder / f"{stem}.ext"
    ext.write_text("basicConstraints=critical,CA:FALSE\n"
                   "keyUsage=critical,digitalSignature,keyEncipherment\n"
                   "subjectKeyIdentifier=hash\n"
                   "authorityKeyIdentifier=keyid:always\n"
                   f"extendedKeyUsage={purpose}\n" +
                   ("subjectAltName=" + ",".join(f"IP:{ip}" for ip in ips) + "\n" if ips else ""))
    command("openssl", "req", "-new", "-nodes", "-newkey", "rsa:2048",
            "-subj", f"/CN=Fictional {stem}", "-keyout", str(key), "-out", str(csr))
    command("openssl", "x509", "-req", "-in", str(csr),
            "-CA", str(folder / f"{issuer}.crt"), "-CAkey", str(folder / f"{issuer}.key"),
            "-CAcreateserial", "-days", "1", "-extfile", str(ext),
            "-out", str(folder / f"{stem}.crt"))
    key.chmod(0o600)


def opener(folder, trust="good", client=None):
    ctx = ssl.create_default_context(cafile=str(folder / f"{trust}.crt"))
    if client:
        ctx.load_cert_chain(str(folder / f"{client}.crt"), str(folder / f"{client}.key"))
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), pilot.NoRedirect(),
                                      urllib.request.HTTPSHandler(context=ctx))


def cert_negative(url, op, label):
    request = urllib.request.Request(url + "/v1/logs", data=b'{"resourceLogs":[]}',
                                    headers={"Content-Type": "application/json"}, method="POST")
    try:
        with op.open(request, timeout=5) as response:
            raise AssertionError(f"{label}: unexpectedly accepted HTTP {response.status}")
    except urllib.error.HTTPError as error:
        require(error.code in (401, 403), f"{label}: unexpected HTTP error {error.code}")
    except (urllib.error.URLError, ssl.SSLError, ConnectionResetError, BrokenPipeError):
        pass
    print(f"mTLS negative control rejected: {label}", flush=True)


def add_schema(events, spans):
    for rec in [*events, *spans]:
        rec["attributes"].append({"key":"schema_version", "value":{"intValue":"1"}})


def ids(events):
    return {pilot.attr_value(event, "event_id") for event in events}


def metrics(addr):
    # This is the verified host-only internal bridge address, no published port.
    http = urllib.request.build_opener(urllib.request.ProxyHandler({}), pilot.NoRedirect())
    with http.open(addr + "/metrics", timeout=5) as response:
        s = response.read(4 * 1024 * 1024).decode()
    values = collections.defaultdict(float)
    for line in s.splitlines():
        if not line.startswith("otelcol_exporter_") or line.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9_]+)(?:\{.*\})?\s+([0-9.eE+-]+)(?:\s|$)", line)
        if m:
            values[m.group(1)] += float(m.group(2))
    return dict(values)


def sum_metric(data, fragment):
    return sum(value for key, value in data.items() if fragment in key)


def ready(cid, maddr):
    # Verify actual receiver TLS and expose the bounded status on failure.
    last = "not tried"
    def check():
        nonlocal last
        try:
            metrics(maddr)
            code, _ = pilot.req(pilot.OTLP + "/v1/logs", "POST",
                                {"resourceLogs":[]}, auth=False)
            last = f"HTTP {code}"
            return code == 200
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
            last = f"{type(error).__name__}: {pilot.safe(str(error))[:200]}"
            return False
    try:
        return pilot.wait_until(check, "mTLS collector ready", 40)
    except AssertionError:
        state = docker("inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", cid)
        print(f"Collector readiness diagnostic: {state}; last={last}", flush=True)
        # docker logs writes Collector startup errors to stderr. Only inspect
        # the already validated owned container ID, redact and bound the result.
        out = subprocess.run(["docker", "logs", "--tail", "12", cid],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, timeout=20)
        print(pilot.safe(out.stdout)[-2000:], flush=True)
        raise


def backend_ready():
    return pilot.wait_until(lambda: pilot.req(pilot.BASE + "/healthz", auth=False)[0] == 200,
                            "backend ready", 60)


def reconcile(expected, possible_extra=frozenset(), timeout=60, require_all=True):
    deadline = time.monotonic() + timeout
    observed = []
    while time.monotonic() < deadline:
        try:
            rows = pilot.rows(pilot.LOG_STREAM, "logs")
            if rows is not None:
                observed = rows
                actual = {r.get("event_id") for r in rows}
                require(actual <= expected | possible_extra, "unexpected backend IDs")
                if expected <= actual and require_all:
                    break
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            pass
        time.sleep(0.5)
    actual = {r.get("event_id") for r in observed}
    missing = expected - actual
    print(json.dumps({"reconcile_expected":len(expected), "observed_expected":len(expected & actual),
                      "missing":len(missing), "physical_rows":len(observed)}, sort_keys=True), flush=True)
    if require_all:
        require(not missing, "accepted persistent-queue IDs missing")
    return observed


def start_collector(name, config, queue, tls_dir, ip, collector_image):
    q = queue / name
    q.mkdir(mode=0o700)
    uid, gid = image_uid(collector_image)
    owner(q, uid, gid)
    cfg = queue / f"{name}.yaml"
    cfg.write_text(config)
    cfg.chmod(0o644)
    env = dict(os.environ, TELEMETRY_BACKEND_AUTH=pilot.AUTH,
               TELEMETRY_ADMITTED_SERVICE="synthetic-pilot", GOMEMLIMIT="350MiB")
    cid = pilot.create_owned_container(name, "--network", pilot.OWNED_NETWORK, "--ip", str(ip),
        "--cpus", "1", "--memory", "512m", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true", "--read-only", "--tmpfs", "/tmp:size=32m",
        "-e", "TELEMETRY_BACKEND_AUTH", "-e", "TELEMETRY_ADMITTED_SERVICE", "-e", "GOMEMLIMIT",
        "-v", f"{cfg}:/etc/otelcol-contrib/config.yaml:ro",
        "-v", f"{tls_dir}:/run/telemetry-tls:ro",
        "-v", f"{q}:/var/lib/otelcol/queue", collector_image, env=env)
    addr = pilot.internal_address(name, 4318)
    require(urllib.parse.urlparse(addr).hostname == str(ip), "collector IP mismatch")
    pilot.OTLP = addr.replace("http:", "https:", 1)
    return cid, pilot.internal_address(name, 8888), q


def batch_payload(records):
    return {"resourceLogs":[{"resource":pilot.resource(),
                            "scopeLogs":[{"scope":pilot.scope(),"logRecords":records}]}]}


def require_local_daemon():
    # No client override; private bridge addresses and bind mounts are only
    # meaningful on this disposable host. Reject before any Docker operation.
    require(not os.environ.get("DOCKER_HOST") and not os.environ.get("DOCKER_CONTEXT"),
            "Docker endpoint overrides are not admitted")
    require(docker("context", "show") == "default", "default local Docker context required")
    endpoint = docker("context", "inspect", "default", "--format", "{{.Endpoints.docker.Host}}")
    require(endpoint == "unix:///var/run/docker.sock", "local Docker Unix socket required")


def main():
    global TMP
    require_local_daemon()
    TMP = Path(tempfile.mkdtemp(prefix="synthetic-durable-")).resolve()
    TMP.chmod(0o700)
    backend_image = pilot.pinned_image(OO)
    collector_image = pilot.pinned_image(OTEL)
    # Docker requires explicit IPAM for fixed addresses used in the test TLS SANs.
    # Avoid overlap with all existing IPv4 routes and Docker networks.
    used = []
    for route in json.loads(command("ip", "-j", "-4", "route", "show")):
        dst = route.get("dst")
        if dst and dst != "default":
            used.append(ipaddress.ip_network(dst, strict=False))
    for existing in docker("network", "ls", "-q").splitlines():
        for cfg in json.loads(docker("network", "inspect", "--format",
                                     "{{json .IPAM.Config}}", existing)) or []:
            if cfg.get("Subnet") and ":" not in cfg["Subnet"]:
                used.append(ipaddress.ip_network(cfg["Subnet"], strict=False))
    selected = next((candidate for candidate in
                     (ipaddress.ip_network(f"172.{a}.{b}.0/24")
                      for a in range(28, 32) for b in range(32, 256))
                     if not any(candidate.overlaps(u) for u in used)), None)
    require(selected is not None, "no unused synthetic private subnet")
    network_id = docker("network", "create", "--internal", "--subnet",
                        str(selected), pilot.NETWORK)
    require(bool(re.fullmatch(r"[0-9a-f]{64}", network_id)), "invalid pilot-created network ID")
    pilot.OWNED_NETWORK = network_id
    configs = json.loads(docker("network", "inspect", "--format", "{{json .IPAM.Config}}", network_id))
    subnet = next(ipaddress.ip_network(c["Subnet"]) for c in configs if "Subnet" in c and ":" not in c["Subnet"])
    require(subnet == selected, "unexpected private subnet")
    ip1, ip2 = subnet.network_address + 10, subnet.network_address + 11
    ca_dir, tls_dir, queue, data = [TMP / p for p in ("host-certs","collector-tls","queue","backend")]
    for p in (ca_dir, tls_dir, queue, data):
        p.mkdir(mode=0o700)
    ca(ca_dir,"good")
    ca(ca_dir,"wrong")
    certificate(ca_dir,"server","good","serverAuth",(ip1,ip2))
    certificate(ca_dir,"client","good","clientAuth")
    certificate(ca_dir,"badclient","wrong","clientAuth")
    shutil.copyfile(ca_dir / "server.crt", tls_dir / "server.crt")
    shutil.copyfile(ca_dir / "server.key", tls_dir / "server.key")
    shutil.copyfile(ca_dir / "good.crt", tls_dir / "admitted-producer-ca.crt")
    (tls_dir / "server.crt").chmod(0o644)
    (tls_dir / "server.key").chmod(0o600)
    (tls_dir / "admitted-producer-ca.crt").chmod(0o644)
    # Chown only dedicated test directories; parent traversal needed by
    # bind mounts but host client/CA keys remain in their separate 0700 folder.
    owner(tls_dir, *image_uid(collector_image))
    owner(data, *image_uid(backend_image))
    env = dict(os.environ, ZO_ROOT_USER_EMAIL=pilot.EMAIL, ZO_ROOT_USER_PASSWORD=pilot.PASSWORD)
    bid = pilot.create_owned_container(pilot.BACKEND, "--network", network_id, "--network-alias", "openobserve",
        "--cpus","2","--memory","3g","--cap-drop","ALL","--security-opt","no-new-privileges:true",
        "-e","ZO_ROOT_USER_EMAIL","-e","ZO_ROOT_USER_PASSWORD","-e","ZO_LOCAL_MODE=true",
        "-e","ZO_DATA_DIR=/data","-e","ZO_TELEMETRY=false","-e","ZO_MMDB_DISABLE_DOWNLOAD=true",
        "-e","ZO_USAGE_REPORTING_ENABLED=false","-e","ZO_RESULT_CACHE_ENABLED=false",
        "-e","ZO_COMPACT_DATA_RETENTION_DAYS=7","-e","ZO_INGEST_ALLOWED_UPTO=5",
        "-e","ZO_INGEST_ALLOWED_IN_FUTURE=1","-e","ZO_WAL_FSYNC_DISABLED=false",
        "-v", f"{data}:/data", backend_image, env=env)
    pilot.BASE = pilot.internal_address(pilot.BACKEND,5080)
    backend_ready()
    # Backend direct reads require auth; invalid credentials must not work.
    code,_=pilot.req(pilot.BASE+"/api/default/streams?type=logs",auth=False)
    require(code in (401,403),"unauthenticated backend query accepted")
    original_auth=pilot.AUTH
    try:
        pilot.AUTH="Basic "+base64.b64encode(b"fictional-invalid@example.com:wrong").decode()
        code,_=pilot.req(pilot.BASE+"/api/default/streams?type=logs")
        require(code in (401,403),"invalid backend credential accepted")
    finally:
        pilot.AUTH=original_auth
    config = (HERE / "collector.yaml").read_text()
    require("__" not in config, "unexpected unresolved render placeholder")
    cid, maddr, qdir = start_collector(pilot.COLLECTOR, config, queue, tls_dir, ip1, collector_image)
    pilot.HTTP = opener(ca_dir, client="client")
    ready(cid, maddr)
    cert_negative(pilot.OTLP, opener(ca_dir), "missing client certificate")
    cert_negative(pilot.OTLP, opener(ca_dir, client="badclient"), "untrusted client CA")
    cert_negative(pilot.OTLP, opener(ca_dir, trust="wrong", client="client"), "untrusted server CA")
    # All three signals with the private-style mTLS/filter/fsync config.
    events, spans, buckets = pilot.make_facts(0, 40)
    add_schema(events, spans)
    for i in range(0,len(events),15):
        pilot.otlp("logs",events[i:i+15],"Logs")
    for i in range(0,len(spans),15):
        pilot.otlp("traces",spans[i:i+15],"Spans")
    points = []
    for key,total in buckets.items():
        a=dict(zip(pilot.METRIC_LABELS,key))
        a.update(request_id=pilot.fid(999999), raw_payload=pilot.CANARY, baggage=pilot.CANARY)
        points.append({"attributes":pilot.attrs(a),"timeUnixNano":str(time.time_ns()),"asInt":str(total)})
    pilot.otlp("metrics",[{"name":pilot.METRIC_STREAM,"unit":"1","gauge":{"dataPoints":points}}],"Metrics")
    first = ids(events)
    initial = reconcile(first)
    pilot.assert_private(initial,"mTLS logs")
    tid = events[0]["traceId"]
    query = f'SELECT * FROM "{pilot.TRACE_STREAM}" WHERE trace_id = \'{tid}\''
    trace = pilot.wait_until(lambda: (h if (h:=pilot.rows(pilot.TRACE_STREAM,"traces",query,100)) and len(h)==3 else False),
                             "mTLS correlated trace")
    metric = pilot.wait_until(lambda: (h if (h:=pilot.rows(pilot.METRIC_STREAM,"metrics")) and len(h)==len(buckets) else False),
                              "mTLS aggregate metrics")
    pilot.assert_private(trace,"mTLS traces")
    pilot.assert_private(metric,"mTLS metrics")
    require({tuple(h[k] for k in pilot.METRIC_LABELS):int(h["value"]) for h in metric}==dict(buckets),
            "metric values changed")
    # Fail-closed invalid enum canary: source-like record with wrong role.
    bad, _unused, _counts=pilot.make_facts(999,1)
    add_schema(bad,[])
    for attr in bad[0]["attributes"]:
        if attr["key"]=="role":
            attr["value"]={"stringValue":"invalid_role"}
    pilot.otlp("logs",bad[:1],"Logs")  # filter may acknowledge a dropped fact.
    time.sleep(1)
    query=f'SELECT * FROM "{pilot.LOG_STREAM}" WHERE event_id = \'{pilot.attr_value(bad[0],"event_id")}\''
    require(pilot.rows(pilot.LOG_STREAM,"logs",query,100)==[], "invalid enum persisted")
    # Durable queue proof: stop backend, enqueue enough batches to leave
    # waiting items, kill collector abruptly, start same queue mount/component IDs.
    docker("stop","--time","3",bid)
    queued, _s, _b = pilot.make_facts(1000,120)
    add_schema(queued,[])
    for i in range(0,len(queued),8):
        pilot.otlp("logs",queued[i:i+8],"Logs")
    before=pilot.wait_until(lambda: (m if sum_metric((m:=metrics(maddr)),"queue_size")>0 else False),
                           "persistent queue nonzero",20)
    print(json.dumps({"queue_before_kill":before},sort_keys=True),flush=True)
    require(int(command("sudo","du","-s",str(qdir)).split()[0])>0,"queue storage absent")
    docker("kill","--signal","KILL",cid)
    docker("start",cid)
    ready(cid, maddr)
    after=metrics(maddr)
    print(json.dumps({"queue_after_restart":after},sort_keys=True),flush=True)
    docker("start",bid)
    pilot.BASE=pilot.internal_address(pilot.BACKEND,5080)
    backend_ready()
    accepted=first|ids(queued)
    recovered=reconcile(accepted,timeout=90)
    pilot.assert_private(recovered,"restarted persistent logs")
    # Overflow/loss test uses a different owned collector and queue, after
    # the normal queue is reconciled. Small logical limit, never fill host disk.
    docker("stop","--time","3",cid)
    tiny=config.replace("queue_size: 134217728","queue_size: 8192",1).replace(
        "num_consumers: 2","num_consumers: 1",1).replace(
        "max_interval: 30s","max_interval: 2s",1).replace(
        "max_elapsed_time: 30m","max_elapsed_time: 4s",1).replace(
        "timeout: 5s\n    sending_queue:","timeout: 1s\n    sending_queue:",1)
    cid2,maddr2,_q=start_collector(pilot.COLLECTOR+"-overflow",tiny,queue,tls_dir,ip2,collector_image)
    ready(cid2, maddr2)
    docker("pause",bid)
    over,_s,_b=pilot.make_facts(2000,80)
    add_schema(over,[])
    accepted_over=set()
    rejected_over=set()
    statuses=collections.Counter()
    try:
        for i in range(0,len(over),8):
            batch=over[i:i+8]
            code,result=pilot.req(pilot.OTLP+"/v1/logs","POST",batch_payload(batch),auth=False)
            statuses[code]+=1
            if code==200:
                require(int(result.get("partialSuccess",{}).get("rejectedLogRecords",0))==0,
                        "partial receiver response cannot identify individual IDs")
                accepted_over |= ids(batch)
            else:
                require(code in (429,500,503), f"unexpected overflow response {code}")
                rejected_over |= ids(batch)
        require(bool(accepted_over) and bool(rejected_over),"overflow did not exercise both acceptance and rejection")
        # Bounded retry expiry while backend remains paused.
        time.sleep(13)
        failure_metrics=metrics(maddr2)
        print(json.dumps({"overflow_statuses":dict(statuses),"overflow_exporter_metrics":failure_metrics},sort_keys=True),flush=True)
        require(sum_metric(failure_metrics,"enqueue_failed")>0,"queue overflow not observable")
        require(sum_metric(failure_metrics,"send_failed")>0,"retry expiry not observable")
    finally:
        docker("unpause",bid)
    # Allow retries/flushes to settle. Record accepted IDs missing within the
    # bounded reconciliation window, not an unlimited future-delivery claim.
    time.sleep(5)
    final=reconcile(accepted, possible_extra=ids(over), timeout=5, require_all=False)
    actual={r["event_id"] for r in final}
    require(accepted<=actual,"normal persistent proof lost prior accepted IDs")
    require(not(actual & rejected_over),"rejected overflow IDs unexpectedly persisted")
    missing_over=accepted_over-actual
    require(bool(missing_over),"retry-expiry control did not expose accepted-but-missing IDs")
    pilot.assert_private(final,"overflow/recovery")
    print(json.dumps({"scope":"synthetic mTLS and persistent queue qualification",
                      "initial_unique":len(first),"durable_outage_accepted":len(ids(queued)),
                      "durable_outage_recovered":len(ids(queued)&actual),
                      "durable_missing":len(accepted-actual),
                      "overflow_accepted":len(accepted_over),"overflow_rejected":len(rejected_over),
                      "overflow_accepted_missing":len(missing_over),
                      "overflow_observed":len(accepted_over&actual),
                      "mTLS_negative_controls":3,"backend_auth_negative_controls":2,"invalid_enum_dropped":True},sort_keys=True),flush=True)


if __name__=="__main__":
    try:
        main()
    except Exception as error:
        print(pilot.safe(f"Durable pilot failed: {error}"),file=sys.stderr)
        for cid in pilot.OWNED_CONTAINERS.values():
            # Sanitized bounded diagnostic only; ephemeral key material not printed.
            print(pilot.safe(docker("logs","--tail","12",cid,check=False)),file=sys.stderr)
        raise SystemExit(1)
    finally:
        if pilot.BACKEND in pilot.OWNED_CONTAINERS:
            docker("unpause",pilot.OWNED_CONTAINERS[pilot.BACKEND],check=False)
        for cid in reversed(list(pilot.OWNED_CONTAINERS.values())):
            docker("rm","-f","-v",cid,check=False)
        if pilot.OWNED_NETWORK is not None:
            docker("network","rm",pilot.OWNED_NETWORK,check=False)
        if TMP is not None:
            owner(TMP,os.getuid(),os.getgid())
            shutil.rmtree(TMP)
