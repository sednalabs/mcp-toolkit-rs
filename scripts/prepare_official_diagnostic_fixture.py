#!/usr/bin/env python3
"""Generate an isolated public SDK diagnostic fixture using the toolkit router."""

import argparse
import hashlib
import json
import tomllib
from pathlib import Path


# Immutable public source identities, not application credentials.
SDK_REV = "2ba02e79829d90f08fa7b6588f6b94a2eb85d0a7"
SDK_BLOB = "6ceddfedfd6cc73cca2a115ad33cb4bc86551d24"
SDK_VERSION = "3.9.0"
SDK_SOURCE = f"git+https://github.com/sednalabs/rust-sdk?rev={SDK_REV}#{SDK_REV}"
GENERATED = Path("crates/mcp-toolkit-server/examples/official_diagnostic_server.rs")

OLD_TRANSPORT = """    transport::{
        StreamableHttpServerConfig, StreamableHttpService,
        streamable_http_server::session::local::LocalSessionManager,
    },
"""
NEW_TRANSPORT = "    transport::StreamableHttpServerConfig,\n"
OLD_MAIN = '''#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive(tracing::Level::INFO.into()))
        .init();

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8001);

    let bind_addr = format!("127.0.0.1:{}", port);
    tracing::info!("Starting conformance server on {}", bind_addr);

    let server = ConformanceServer::new();
    let config = StreamableHttpServerConfig::default()
        .with_allowed_origins([format!("http://{bind_addr}")])
        .enforce_origin_validation();
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        LocalSessionManager::default().into(),
        config,
    );

    let router = axum::Router::new().nest_service("/mcp", service);

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    tracing::info!("Conformance server listening on http://{}/mcp", bind_addr);
    axum::serve(listener, router).await?;

    Ok(())
}

'''
NEW_MAIN = '''#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let bind_addr = "127.0.0.1:38472";
    let server = ConformanceServer::new();
    let config = StreamableHttpServerConfig::default()
        .with_allowed_origins([format!("http://{bind_addr}")])
        .enforce_origin_validation();
    let router = mcp_toolkit_server::http::LocalMcpHttpServerBuilder::new()
        .server_config(config)
        .allowed_hosts(["127.0.0.1", "localhost"])
        .build(move || Ok(server.clone()));

    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    axum::serve(listener, router).await
}

'''


def git_blob(data: bytes) -> str:
    return hashlib.sha1(
        f"blob {len(data)}\0".encode("ascii") + data, usedforsecurity=False
    ).hexdigest()


def replace_once(source: str, old: str, new: str) -> str:
    if source.count(old) != 1:
        raise ValueError("Pinned source replacement must match exactly once")
    return source.replace(old, new, 1)


def lock_packages(path: Path) -> list[dict]:
    with path.open("rb") as handle:
        return tomllib.load(handle)["package"]


def require_sdk(packages: list[dict]) -> None:
    for name in ("rmcp", "rmcp-macros"):
        entries = [p for p in packages if p["name"] == name]
        if len(entries) != 1:
            raise ValueError(f"Expected one {name} package")
        p = entries[0]
        if p["version"] != SDK_VERSION or p.get("source") != SDK_SOURCE:
            raise ValueError(f"{name} must match the pinned diagnostic SDK source")


def generate(workspace: Path, upstream: Path) -> str:
    require_sdk(lock_packages(workspace / "Cargo.lock"))
    raw = upstream.read_bytes()
    if git_blob(raw) != SDK_BLOB:
        raise ValueError("Unexpected upstream diagnostic server blob")
    original = raw.decode("utf-8")
    source = replace_once(original, OLD_TRANSPORT, NEW_TRANSPORT)
    source = replace_once(source, "use tracing_subscriber::EnvFilter;\n", "")
    source = replace_once(source, OLD_MAIN, NEW_MAIN)
    # The only changed regions are the unused transport/logging imports and
    # startup composition. Every diagnostic handler and test is unchanged.
    path = workspace / GENERATED
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(source)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    print(f"Generated fixture from {SDK_REV}/{SDK_BLOB}; sha256={digest}")
    return digest


def verify_lock(original: Path, resolved: Path) -> None:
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
    create = modes.add_parser("generate")
    create.add_argument("workspace", type=Path)
    create.add_argument("upstream", type=Path)
    lock = modes.add_parser("verify-lock")
    lock.add_argument("original", type=Path)
    lock.add_argument("resolved", type=Path)
    args = parser.parse_args()
    if args.mode == "generate":
        generate(args.workspace, args.upstream)
    else:
        verify_lock(args.original, args.resolved)


if __name__ == "__main__":
    main()
