#!/usr/bin/env python3
"""Local synthetic CLI qualification; no real endpoint, credential or data."""
import http.client
import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time


def openssl(*args):
    subprocess.run(
        ["openssl", *map(str, args)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
        timeout=20,
    )


def make_pki(root):
    ca_key, ca = root / "ca.key", root / "ca.pem"
    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=Disposable Synthetic Fixture CA", "-keyout", ca_key,
        "-out", ca, "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash",
    )
    for name, usage, san in [
        ("server", "serverAuth", "IP:127.0.0.1"),
        ("client", "clientAuth", "DNS:synthetic-client.invalid"),
    ]:
        key, csr, cert = (root / f"{name}.{ext}" for ext in ("key", "csr", "pem"))
        extensions = root / f"{name}.ext"
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            f"extendedKeyUsage={usage}\nsubjectAltName={san}\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n",
            encoding="ascii",
        )
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj",
                f"/CN=Disposable Synthetic {name}", "-keyout", key, "-out", csr)
        openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
                "-CAcreateserial", "-days", "1", "-extfile", extensions, "-out", cert)
    identity = root / "identity.pem"
    identity.write_bytes((root / "client.pem").read_bytes() + (root / "client.key").read_bytes())
    identity.chmod(0o600)
    return ca, identity


class Fixture(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, root, ca):
        self.receipts = []
        self.fallback_receipts = []
        self.log_record_receipts = []
        self.fallback_log_record_receipts = []
        self.raw_fallback_leak = False
        self.rejected = False
        self.delay_logs_seconds = 0.0
        self.lock = threading.Lock()
        super().__init__(("127.0.0.1", 0), Handler)
        # Python >=3.10 uses a secure server minimum with no fixed maximum.
        # An explicit CA prevents implicit default trust for this fixture.
        tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=str(ca))
        # Secure minimum only; the same fixture negotiates both supported versions.
        tls.minimum_version = ssl.TLSVersion.TLSv1_2  # DevSkim: ignore DS440001 - reviewed minimum, no maximum
        tls.load_cert_chain(root / "server.pem", root / "server.key")
        tls.verify_mode = ssl.CERT_REQUIRED
        self.socket = tls.wrap_socket(self.socket, server_side=True)

    def handle_error(self, request, client_address):
        # No raw request, endpoint or credential text in fixture output.
        self.receipts.append(("fixture_error", False))


def _read_varint(data, offset):
    value = 0
    shift = 0
    while offset < len(data) and shift < 70:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7f) << shift
        if byte < 0x80:
            return value, offset
        shift += 7
    raise ValueError("invalid protobuf varint")


def _protobuf_fields(data):
    offset = 0
    while offset < len(data):
        key, offset = _read_varint(data, offset)
        number, wire = key >> 3, key & 7
        if number == 0:
            raise ValueError("invalid protobuf field number")
        if wire == 0:
            value, offset = _read_varint(data, offset)
        elif wire == 1:
            end = offset + 8
            if end > len(data):
                raise ValueError("truncated protobuf fixed64")
            value, offset = data[offset:end], end
        elif wire == 2:
            size, offset = _read_varint(data, offset)
            end = offset + size
            if end > len(data):
                raise ValueError("truncated protobuf field")
            value, offset = data[offset:end], end
        elif wire == 5:
            end = offset + 4
            if end > len(data):
                raise ValueError("truncated protobuf fixed32")
            value, offset = data[offset:end], end
        else:
            raise ValueError("unsupported protobuf wire type")
        yield number, wire, value


def log_record_count(data):
    count = 0
    for number, wire, resource in _protobuf_fields(data):
        if number != 1 or wire != 2:
            continue
        for scope_number, scope_wire, scope in _protobuf_fields(resource):
            if scope_number != 2 or scope_wire != 2:
                continue
            count += sum(
                1
                for record_number, record_wire, _ in _protobuf_fields(scope)
                if record_number == 2 and record_wire == 2
            )
    return count


def exported_records(receipts, rejected=False):
    return sum(count for was_rejected, count in receipts if was_rejected is rejected)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 5

    def log_message(self, *_):
        pass

    def do_POST(self):
        if self.path not in ("/v1/logs", "/v1/metrics"):
            self.send_error(404)
            return
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400)
            return
        if not 0 < n <= 1024 * 1024 or self.headers.get("Content-Type") != "application/x-protobuf":
            self.send_error(400)
            return
        body = self.rfile.read(n)
        if len(body) != n:
            self.send_error(400)
            return
        records = log_record_count(body) if self.path == "/v1/logs" else 0
        with self.server.lock:
            rejected = self.server.rejected
            delay = self.server.delay_logs_seconds if self.path == "/v1/logs" else 0.0
            self.server.receipts.append((self.path, rejected))
            if self.path == "/v1/logs":
                self.server.log_record_receipts.append((rejected, records))
            if b"_OTHER" in body:
                self.server.fallback_receipts.append((self.path, rejected))
                if self.path == "/v1/logs":
                    self.server.fallback_log_record_receipts.append((rejected, records))
            if b"synthetic.unregistered" in body:
                self.server.raw_fallback_leak = True
        if delay:
            time.sleep(delay)
        self.send_response(503 if rejected else 200)
        self.send_header("Content-Type", "application/x-protobuf")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()


def cli(binary, mode, prefix, count, config=None, expect=0, tool="synthetic.fixture", cadence="paced", receipt=False):
    args = [str(binary), mode, prefix, str(count), tool, cadence]
    if config is not None:
        args.append(str(config))
    # Explicit fictional fixture only; do not inherit ambient OTLP settings.
    environment = {k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ}
    result = subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, text=True,
        env=environment, timeout=40, check=False,
    )
    assert result.returncode == expect, "synthetic CLI returned unexpected exit status"
    if expect == 0 or receipt:
        assert not result.stderr, "synthetic CLI emitted an unexpected diagnostic"
        report = json.loads(result.stdout)
        assert report["fixture"] == "synthetic_otlp_acceptance_v2"
        assert report["mode"] == mode and report["calls"] == count
        assert report["cadence"] == cadence and report["cadence_ms"] == {"paced": 750, "burst": 15}[cadence]
        assert report["queue_capacity"] == 8
        assert report["backend_reconciliation"] == "not_performed"
        assert len(report["fictional_receipts"]) == count
        assert len({item["request_id"] for item in report["fictional_receipts"]}) == count
        timing = report["call_ns"]
        assert 0 <= timing["min"] <= timing["p50"] <= timing["p95"] <= timing["p99"] <= timing["max"]
        assert not any(field in report for field in ("origin", "ca_pem_path", "identity_pem_path", "service_name"))
        return report
    assert not result.stdout, "invalid CLI input unexpectedly produced a receipt"
    return None


def main():
    if sys.version_info < (3, 10):
        raise SystemExit("Python >=3.10 is required for secure fixture defaults")
    # create_default_context can otherwise enable TLS key logging from the
    # ambient environment. Refuse presence without inspecting its value.
    if "SSLKEYLOGFILE" in os.environ:
        raise SystemExit("ambient TLS key logging refused")
    if len(sys.argv) != 2:
        raise SystemExit("usage: qualify_synthetic_otlp_cli.py debug|release")
    repo = Path(__file__).resolve().parents[1]
    if sys.argv[1] == "debug":
        binary = repo / "target/debug/examples/synthetic_otlp_acceptance"
    elif sys.argv[1] == "release":
        binary = repo / "target/release/examples/synthetic_otlp_acceptance"
    else:
        raise SystemExit("invalid fixture build profile")
    if not binary.is_file():
        raise SystemExit("known fixture build missing")
    # The only network receiver is the explicit ephemeral local TLS fixture.
    with tempfile.TemporaryDirectory(prefix="synthetic-otel-cli-") as tmp:
        root = Path(tmp)
        ca, identity = make_pki(root)
        server = Fixture(root, ca)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            config = root / "fixture.json"
            values = {
                "origin": f"https://127.0.0.1:{server.server_port}",
                "ca_pem_path": str(ca),
                "identity_pem_path": str(identity),
                "service_name": "synthetic-fixture",
            }
            config.write_text(json.dumps(values), encoding="utf8")
            config.chmod(0o600)

            # Each client-only fixture forces one supported version. The
            # server retains its minimum-only policy and requires mTLS.
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):  # DevSkim: ignore DS440001 - intentional two-version fixture
                client_tls = ssl.create_default_context(cafile=str(ca))
                client_tls.minimum_version = version
                client_tls.maximum_version = version
                client_tls.load_cert_chain(str(identity))
                invalid_length = http.client.HTTPSConnection(
                    "127.0.0.1", server.server_port, context=client_tls, timeout=5
                )
                try:
                    invalid_length.connect()
                    assert invalid_length.sock is not None
                    assert invalid_length.sock.version() == version.name.replace("_", ".")
                    invalid_length.request(
                        "POST", "/v1/logs", body=b"{}",
                        headers={"Content-Length": "invalid", "Content-Type": "application/x-protobuf"},
                    )
                    response = invalid_length.getresponse()
                    assert response.status == 400
                    response.read()
                finally:
                    invalid_length.close()
                assert server.receipts == []
                print(f"Synthetic mTLS {version.name} negotiation and malformed length rejection PASS.")

            off = cli(binary, "off", "000000000001", 4)
            assert off["local_success"] and off["local_stats"] is None
            assert all(entry["attempt_queue"] == "disabled" and entry["logical_queue"] == "disabled"
                       for entry in off["fictional_receipts"])
            assert server.receipts == []
            cli(binary, "off", "000000000001", 65, expect=1)
            cli(binary, "off", "000000000001", 1, expect=1, cadence="fast")
            cli(binary, "off", "000000000001", 1, config, expect=1)
            bad = root / "bad.json"
            bad.write_text(json.dumps({**values, "extra": "fictional-ignored"}), encoding="utf8")
            cli(binary, "on", "000000000002", 1, bad, expect=1)
            assert server.receipts == []

            on = cli(binary, "on", "000000000003", 4, config)
            assert on["local_success"]
            stats = on["local_stats"]
            assert stats["submitted"] == stats["queued"] == stats["logs_export_ok"] == 8
            assert stats["logs_export_error"] == stats["dropped_full"] == stats["dropped_closed"] == 0
            assert stats["metric_export_ok"] >= 1 and stats["metric_export_error"] == 0
            with server.lock:
                assert 1 <= server.receipts.count(("/v1/logs", False)) <= 8
                assert exported_records(server.log_record_receipts) == stats["logs_export_ok"]
                assert server.receipts.count(("/v1/metrics", False)) >= 1
                assert all(path in ("/v1/logs", "/v1/metrics") and not rejected
                           for path, rejected in server.receipts)
                assert not server.fallback_receipts and not server.raw_fallback_leak

            fallback_off = cli(binary, "off", "000000000004", 8, tool="_OTHER")
            assert fallback_off["local_success"] and fallback_off["local_stats"] is None
            fallback_on = cli(binary, "on", "000000000005", 8, config, tool="_OTHER")
            assert fallback_on["local_success"] and fallback_on["local_stats"]["logs_export_ok"] == 16
            with server.lock:
                assert 1 <= server.fallback_receipts.count(("/v1/logs", False)) <= 16
                assert exported_records(server.fallback_log_record_receipts) == 16
                assert server.fallback_receipts.count(("/v1/metrics", False)) >= 1
                assert not server.raw_fallback_leak
                server.delay_logs_seconds = 0.8
                before = exported_records(server.log_record_receipts)

            # Separate rapid overload observation; deliberately slow the local
            # fictional receiver, keep the same queue capacity and preserve
            # nonzero exit/local_success=false for a dropped fact.
            burst = cli(binary, "on", "000000000007", 8, config, expect=1,
                        tool="_OTHER", cadence="burst", receipt=True)
            stats = burst["local_stats"]
            dispositions = [entry[key] for entry in burst["fictional_receipts"]
                            for key in ("attempt_queue", "logical_queue")]
            assert not burst["local_success"] and stats["submitted"] == 16
            assert stats["dropped_full"] > 0 and stats["dropped_closed"] == 0
            assert dispositions.count("full") == stats["dropped_full"]
            assert dispositions.count("accepted") == stats["queued"] == stats["logs_export_ok"]
            assert stats["queued"] + stats["dropped_full"] == 16
            assert stats["logs_export_error"] == 0
            with server.lock:
                assert exported_records(server.log_record_receipts) - before == stats["queued"]
                server.delay_logs_seconds = 0.0
                before_rejected = exported_records(server.log_record_receipts, rejected=True)
                server.rejected = True

            # A deliberately rejecting TLS receiver, not a durable backend outage.
            outage = cli(binary, "outage", "000000000006", 8, config, tool="_OTHER")
            stats = outage["local_stats"]
            assert not outage["local_success"] and stats["submitted"] == 16
            assert stats["logs_export_ok"] == 0 and stats["logs_export_error"] > 0
            assert stats["metric_export_ok"] == 0 and stats["metric_export_error"] > 0
            with server.lock:
                rejected_delta = exported_records(server.log_record_receipts, rejected=True) - before_rejected
                assert rejected_delta > 0
                assert any(path == "/v1/logs" and rejected for path, rejected in server.receipts)
                assert any(path == "/v1/metrics" and rejected for path, rejected in server.receipts)
                assert not any(path == "fixture_error" for path, _ in server.receipts)
                assert not server.raw_fallback_leak
                server.rejected = False
                before_recovery = exported_records(server.log_record_receipts)
            assert stats["logs_export_error"] == rejected_delta
            recovery = cli(binary, "on", "000000000008", 8, config, tool="_OTHER")
            assert recovery["local_success"] and recovery["local_stats"]["logs_export_ok"] == 16
            with server.lock:
                assert exported_records(server.log_record_receipts) - before_recovery == 16
            print("Synthetic CLI paced off/on/typed fallback, bounded burst drops, receiver rejection and recovery PASS; no durable receipt claim.")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
            assert not thread.is_alive(), "synthetic TLS fixture did not stop"


if __name__ == "__main__":
    main()
