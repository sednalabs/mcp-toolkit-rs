#!/usr/bin/env python3
"""Bounded local/stdin-out canonical → origin → installed-config readback."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import tomllib


META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": {"name": "release-readback", "version": "0.1"},
    "io.modelcontextprotocol/clientCapabilities": {},
}
FIELDS = ("name", "description", "inputSchema", "outputSchema")
HERE = Path(__file__).resolve().parent
STARTER = HERE.parents[1] / "templates/curated-stdio-intent-server"


def schema(tools):
    if not isinstance(tools, list):
        raise ValueError("tools list missing")
    projected = sorted(
        [{key: item[key] for key in FIELDS if key in item} for item in tools],
        key=lambda item: item["name"],
    )
    if len({item["name"] for item in projected}) != len(projected):
        raise ValueError("duplicate tool name")
    if any(not isinstance(item.get("inputSchema"), dict) for item in projected):
        raise ValueError("tool input schema missing")
    return projected


def digest(tools):
    return hashlib.sha256(json.dumps(tools, sort_keys=True, separators=(",", ":"))
                          .encode()).hexdigest()


def request(i, method, params):
    return dict(jsonrpc="2.0", id=i, method=method, params={**params, "_meta": META})


def exchange(argv, env, requests, timeout):
    # Keep stdin open until each response arrives. A server may end the
    # transport as soon as it sees EOF, before processing queued requests.
    with subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={**{k: os.environ[k] for k in ("PATH", "SystemRoot") if k in os.environ},
             "RUST_LOG": "off", **env},
    ) as child:
        replies, failures = [], []

        def transact():
            try:
                for req in requests:
                    child.stdin.write((json.dumps(req) + "\n").encode())
                    child.stdin.flush()
                    line = child.stdout.readline(1_048_577)
                    if not line.endswith(b"\n") or len(line) > 1_048_576:
                        raise ValueError("missing or over-limit response")
                    reply = json.loads(line)
                    if (reply.get("jsonrpc") != "2.0" or reply.get("id") != req["id"]
                            or "error" in reply or not isinstance(reply.get("result"), dict)):
                        raise ValueError("MCP request failed")
                    replies.append(reply)
            except Exception as exc:
                failures.append(exc)

        worker = threading.Thread(target=transact, daemon=True)
        worker.start()
        worker.join(timeout)
        if worker.is_alive():
            child.kill()
            worker.join(1)
            raise ValueError("MCP readback deadline")
        child.stdin.close()
        try:
            if child.wait(timeout=1) != 0:
                raise ValueError("MCP process failed")
        except subprocess.TimeoutExpired:
            child.kill()
            raise ValueError("MCP process did not close") from None
        if failures:
            raise ValueError("MCP exchange failed") from None
    return [reply["result"] for reply in replies]


def read_tools(result):
    if result.get("nextCursor"):
        raise ValueError("paginated output outside small fixture scope")
    return schema(result["tools"])


def check(snapshot, origin, config, name, *, timeout=10):
    canonical = schema(snapshot["tools"])
    entry = time.monotonic()
    list_tools = request(1, "tools/list", {})
    origin_read, = exchange(origin, {"EXAMPLE_MCP_TOOL_PROFILE": "read_only"},
                            [list_tools], timeout)
    if read_tools(origin_read) != canonical:
        raise ValueError("canonical/origin schema mismatch")
    origin_ms = round((time.monotonic() - entry) * 1000, 2)

    if set(config) - {"command", "args", "env"}:
        raise ValueError("unsupported installed config key")
    executable, args, env = config["command"], config.get("args", []), config.get("env", {})
    if not (isinstance(executable, str) and Path(executable).is_absolute()
            and isinstance(args, list) and all(isinstance(a, str) for a in args)
            and isinstance(env, dict) and all(isinstance(v, str) for v in env.values())):
        raise ValueError("installed entry requires a trusted absolute stdio command")
    probe = "release-" + secrets.token_hex(8)
    installed_read, called = exchange(
        [executable, *args], env,
        [list_tools, request(2, "tools/call", {"name": "brief_target",
                                             "arguments": {"target": probe}})], timeout)
    if read_tools(installed_read) != canonical:
        raise ValueError("canonical/installed schema mismatch")
    expected = f"{name} brief for {probe}: no backend configured in the starter template"
    if called.get("isError") or called.get("content") != [{"type": "text", "text": expected}]:
        raise ValueError("installed roundtrip failed")
    return {"evidence_scope": "local_staged_stdio", "live_verified": False,
            "entry_to_origin_ms": origin_ms,
            "entry_to_installed_readback_ms": round((time.monotonic() - entry) * 1000, 2),
            "canonical_origin_installed_schema_sha256": digest(canonical),
            "compared_fields": list(FIELDS), "tool_count": len(canonical),
            "installed_tool_called": "brief_target"}


def demo_server(stage):
    fixture = json.loads((STARTER / "spec/tool_schema_snapshot.v1.json").read_text())
    for line in sys.stdin:
        req = json.loads(line)
        if req["params"].get("_meta") != META:
            raise SystemExit(2)
        if req["method"] == "tools/list":
            tools = fixture["tools"]
            if stage == "stale":
                tools = tools[:-1]
            result = {"tools": tools}
        elif req["method"] == "tools/call" and stage in ("installed", "stale", "wrong-answer"):
            probe = req["params"]["arguments"]["target"]
            result = {"content": [{"type": "text",
                                   "text": f"curated-stdio-intent-server brief for {probe}: "
                                           "no backend configured in the starter template"
                                   if stage != "wrong-answer" else "old fixture"}]}
        else:
            raise SystemExit(2)
        print(json.dumps(dict(jsonrpc="2.0", id=req["id"], result=result)), flush=True)


def demo(snapshot):
    exe = str(Path(sys.executable).absolute())
    script = str(Path(__file__).resolve())
    # Separate processes; the client reads its entry from a staged TOML file.
    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory) / "installed.toml"
        reports = []
        for stage, reject in (("installed", None), ("stale", "schema mismatch"),
                              ("wrong-answer", "roundtrip failed")):
            config.write_text('[mcp_servers.demo]\ncommand = ' + json.dumps(exe)
                              + '\nargs = ' + json.dumps([script, "--demo-server", stage]) + '\n')
            try:
                report = check(snapshot, [exe, script, "--demo-server", "origin"],
                               tomllib.loads(config.read_text())["mcp_servers"]["demo"],
                               "curated-stdio-intent-server")
            except ValueError as exc:
                if not reject or reject not in str(exc):
                    raise
                reports.append(stage)
            else:
                if reject:
                    raise ValueError("negative control unexpectedly passed")
                receipt = report
    return {**receipt, "rejected_controls": reports, "demo_only": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--demo-server", choices=["origin", "installed", "stale", "wrong-answer"],
                        help=argparse.SUPPRESS)
    parser.add_argument("--snapshot", type=Path, default=STARTER / "spec/tool_schema_snapshot.v1.json")
    parser.add_argument("--origin", type=Path, help="trusted absolute path to staged starter binary")
    parser.add_argument("--installed-config", type=Path, help="trusted local client TOML")
    parser.add_argument("--server", default="curated-stdio-intent-server")
    args = parser.parse_args()
    if args.demo_server:
        demo_server(args.demo_server)
        return
    snapshot = json.loads(args.snapshot.read_text())
    if args.demo:
        result = demo(snapshot)
    else:
        if not args.origin or not args.origin.is_absolute() or not args.installed_config:
            parser.error("use --demo or supply --origin and --installed-config")
        with args.installed_config.open("rb") as fh:
            config = tomllib.load(fh)["mcp_servers"][args.server]
        result = check(snapshot, [str(args.origin)], config, args.server)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError):
        sys.exit("local release readback failed (no live verification)")
