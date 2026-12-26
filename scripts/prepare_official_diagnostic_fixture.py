#!/usr/bin/env python3
"""Generate an isolated public SDK diagnostic fixture using the toolkit router."""

import argparse
import hashlib
import json
import tomllib
import re
from pathlib import Path

from official_conformance_paths import pinned_sha256, read_checked, write_new


# Reviewed plain data identities, not credentials.
SDK_REV, SDK_VERSION = read_checked(
    Path(__file__).with_name("official-conformance-sdk-source.txt")
).decode("ascii").strip().split("  ")
if not re.fullmatch("[0-9a-f]{40}", SDK_REV) or not re.fullmatch(r"\d+\.\d+\.\d+", SDK_VERSION):
    raise ValueError("Invalid diagnostic SDK source identity")
SDK_SOURCE = f"git+https://github.com/sednalabs/rust-sdk?rev={SDK_REV}#{SDK_REV}"
GENERATED = Path("crates/mcp-toolkit-server/examples/official_diagnostic_server.rs")

OLD_TRANSPORT = """    transport::{
        StreamableHttpServerConfig, StreamableHttpService,
        streamable_http_server::session::local::LocalSessionManager,
    },
"""
NEW_TRANSPORT = "    transport::StreamableHttpServerConfig,\n"
# The entire upstream source is verified by SHA256 before selecting these
# unique structural boundaries. No additional source region is rewritten.
OLD_MAIN_START = "#[tokio::main]\nasync fn main() -> anyhow::Result<()> {"
OLD_MAIN_END = "#[cfg(test)]\nmod tests {"
NEW_MAIN = '''#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let bind_addr = "127.0.0.1:38472";
    let server = ConformanceServer::new();
    // Synthetic referee transport is fixed to the loopback-only HTTP scheme.
    let origin = format!("{}://{bind_addr}", axum::http::uri::Scheme::HTTP);
    let config = StreamableHttpServerConfig::default()
        .with_allowed_origins([origin])
        .enforce_origin_validation();
    let router = mcp_toolkit_server::http::LocalMcpHttpServerBuilder::new()
        .server_config(config)
        .allowed_hosts(["127.0.0.1", "localhost"])
        .build(move || Ok(server.clone()));

    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    axum::serve(listener, router).await
}

'''


def replace_once(source: str, old: str, new: str) -> str:
    if source.count(old) != 1:
        raise ValueError("Pinned source replacement must match exactly once")
    return source.replace(old, new, 1)


def lock_packages(path: Path) -> list[dict]:
    return tomllib.loads(read_checked(path).decode("utf-8"))["package"]


def require_sdk(packages: list[dict]) -> None:
    for name in ("rmcp", "rmcp-macros"):
        entries = [p for p in packages if p["name"] == name]
        if len(entries) != 1:
            raise ValueError(f"Expected one {name} package")
        p = entries[0]
        if p["version"] != SDK_VERSION or p.get("source") != SDK_SOURCE:
            raise ValueError(f"{name} must match the pinned diagnostic SDK source")


def generate() -> str:
    # The workflow enters a dedicated disposable toolkit archive and copies
    # the pinned public source under this fixed filename.
    require_sdk(lock_packages(Path("Cargo.lock")))
    raw = read_checked(Path("upstream-diagnostic-server.rs"))
    if hashlib.sha256(raw).hexdigest() != pinned_sha256("sdk-diagnostic-server.rs"):
        raise ValueError("Unexpected upstream diagnostic server SHA256")
    original = raw.decode("utf-8")
    source = replace_once(original, OLD_TRANSPORT, NEW_TRANSPORT)
    source = replace_once(source, "use tracing_subscriber::EnvFilter;\n", "")
    if source.count(OLD_MAIN_START) != 1 or source.count(OLD_MAIN_END) != 1:
        raise ValueError("Unexpected pinned diagnostic startup boundaries")
    start = source.index(OLD_MAIN_START)
    end = source.index(OLD_MAIN_END, start)
    source = source[:start] + NEW_MAIN + source[end:]
    # The only changed regions are the unused transport/logging imports and
    # startup composition. Every diagnostic handler and test is unchanged.
    write_new(GENERATED, source.encode("utf-8"))
    digest = hashlib.sha256(read_checked(GENERATED)).hexdigest()
    print(f"Generated pinned fixture; sha256={digest}")
    return digest


def verify_lock() -> None:
    original = Path("original-Cargo.lock")
    resolved = Path("resolved-Cargo.lock")
    before = lock_packages(original)
    after = lock_packages(resolved)
    require_sdk(before)
    require_sdk(after)

    def identity(p: dict) -> tuple:
        return p["name"], p["version"], p.get("source"), p.get("checksum")

    # Features may add edges among already locked packages. The disposable
    # build must neither introduce packages nor change any resolved identity.
    old = {identity(p): p for p in before}
    new = {identity(p): p for p in after}
    if old.keys() != new.keys():
        raise ValueError("Diagnostic feature resolution changed package identities")
    changed = []
    for key in old:
        if old[key] != new[key]:
            if key[0] != "rmcp":
                raise ValueError(f"Unexpected dependency change: {key[0]}")
            a = old[key]
            b = new[key]
            if {k: v for k, v in a.items() if k != "dependencies"} != {
                k: v for k, v in b.items() if k != "dependencies"
            }:
                raise ValueError("RMCP package metadata changed")
            added = set(b.get("dependencies", ())) - set(a.get("dependencies", ()))
            removed = set(a.get("dependencies", ())) - set(b.get("dependencies", ()))
            if removed or any(dep.split()[0] not in {"hmac", "zeroize", "url"} for dep in added):
                raise ValueError("Unexpected RMCP feature dependency edges")
            changed.append({"package": key[0], "added": sorted(added)})
    print(json.dumps({"package_identities": len(old), "feature_edges": changed}))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("generate")
    modes.add_parser("verify-lock")
    args = parser.parse_args()
    if args.mode == "generate":
        generate()
    else:
        verify_lock()


if __name__ == "__main__":
    main()
