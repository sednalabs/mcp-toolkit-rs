//! Fictional off/on/outage benchmark. Never pass live request or user data.
//! The operator controls the explicit synthetic fixture and backend receipt query.

use mcp_toolkit_observability::guarded_otlp::{GuardedOtlpExporters, GuardedOtlpLimits};
use mcp_toolkit_observability::invocation_facts::{
    CacheDisposition, Invocation, InvocationContext, InvocationOutcome, InvocationRole,
    ToolLabelRegistry,
};
use mcp_toolkit_observability::private_otel_sink::{
    PrivateOtelConfig, PrivateOtelRuntime, QueueDisposition,
};
use mcp_toolkit_observability::{RequestCorrelationId, TransportMode};
use opentelemetry_sdk::metrics::Temporality;
use serde_json::{json, Value};
use std::fs::File;
use std::hint::black_box;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

const MAX_CONFIG_BYTES: usize = 8192;
const MAX_PEM_BYTES: usize = 256 * 1024;
const MAX_CALLS: usize = 64;
const QUEUE_CAPACITY: usize = 8;
const PACED_MS: u64 = 750;
const BURST_MS: u64 = 15;
const FALLBACK_FIXTURE_NAME: &str = "synthetic.unregistered";

fn bounded_file(path: &Path, max: usize) -> Result<Vec<u8>, &'static str> {
    // Caller-owned private regular fixture files, not hostile filesystem paths.
    if !std::fs::metadata(path)
        .map_err(|_| "fixture input unavailable")?
        .is_file()
    {
        return Err("fixture input must be a regular file");
    }
    let file = File::open(path).map_err(|_| "fixture input unavailable")?;
    if !file
        .metadata()
        .map_err(|_| "fixture input unavailable")?
        .is_file()
    {
        return Err("fixture input must be a regular file");
    }
    let mut bytes = Vec::new();
    file.take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "fixture input unavailable")?;
    if bytes.is_empty() || bytes.len() > max {
        return Err("fixture input size invalid");
    }
    Ok(bytes)
}

fn synthetic_label(label: &str) -> bool {
    label.starts_with("synthetic")
        && label.len() <= 48
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn fixture_runtime(path: &Path) -> Result<PrivateOtelRuntime, &'static str> {
    let bytes = bounded_file(path, MAX_CONFIG_BYTES)?;
    let config: Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid fixture configuration")?;
    let object = config.as_object().ok_or("invalid fixture configuration")?;
    let expected = ["origin", "ca_pem_path", "identity_pem_path", "service_name"];
    if object.len() != expected.len() || expected.iter().any(|k| !object.contains_key(*k)) {
        return Err("invalid fixture configuration");
    }
    let get = |key: &str| {
        object
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or("invalid fixture configuration")
    };
    let service = get("service_name")?;
    if !synthetic_label(service) {
        return Err("fixture labels must be synthetic");
    }
    let ca = bounded_file(Path::new(get("ca_pem_path")?), MAX_PEM_BYTES)?;
    let identity = bounded_file(Path::new(get("identity_pem_path")?), MAX_PEM_BYTES)?;
    let exporters = GuardedOtlpExporters::new(
        get("origin")?,
        &ca,
        &identity,
        GuardedOtlpLimits {
            connect_timeout: Duration::from_secs(1),
            total_timeout: Duration::from_secs(2),
            ..Default::default()
        },
        Temporality::Cumulative,
    )
    .map_err(|_| "guarded fixture exporter startup failed")?;
    let runtime = PrivateOtelRuntime::new(
        service,
        PrivateOtelConfig {
            queue_capacity: QUEUE_CAPACITY,
            metric_interval: Duration::from_secs(3600),
        },
        exporters.logs,
        exporters.metrics,
    )
    .map_err(|_| "typed fixture runtime startup failed")?;
    Ok(runtime)
}

fn request_id(prefix: u64, index: usize) -> String {
    format!(
        "{:08x}-{:04x}-4abc-8def-{:012x}",
        prefix >> 16,
        prefix & 0xffff,
        index
    )
}

fn disposition(value: QueueDisposition) -> &'static str {
    match value {
        QueueDisposition::Accepted => "accepted",
        QueueDisposition::Full => "full",
        QueueDisposition::Closed => "closed",
    }
}

fn percentile(sorted: &[u128], p: usize) -> u128 {
    // Non-empty sorted sample, nearest-rank percentile.
    sorted[(p.clamp(1, 100) * sorted.len()).div_ceil(100) - 1]
}

fn benchmark(args: &[String]) -> Result<(Value, bool), &'static str> {
    if args.len() < 5 || args.len() > 6 {
        return Err("usage: synthetic_otlp_acceptance off|on|outage HEX12 COUNT SYNTHETIC_TOOL paced|burst [fixture-config.json]");
    }
    let mode = args[0].as_str();
    let networked = matches!(mode, "on" | "outage");
    if !(mode == "off" && args.len() == 5 || networked && args.len() == 6) {
        return Err("invalid fixture mode or argument count");
    }
    let prefix = &args[1];
    if prefix.len() != 12 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("fixture run prefix must be 12 hexadecimal digits");
    }
    let prefix = u64::from_str_radix(prefix, 16).map_err(|_| "invalid fixture prefix")?;
    let count: usize = args[2].parse().map_err(|_| "invalid fixture call count")?;
    if !(1..=MAX_CALLS).contains(&count) {
        return Err("invalid fixture call count");
    }

    let tool = &args[3];
    let fallback = tool == "_OTHER";
    if !fallback && !synthetic_label(tool) {
        return Err("fixture tool label must be synthetic or the generic fallback");
    }
    let cadence = args[4].as_str();
    let cadence_ms = match cadence {
        "paced" => PACED_MS,
        "burst" => BURST_MS,
        _ => return Err("invalid fixture cadence"),
    };
    let runtime = if networked {
        Some(fixture_runtime(Path::new(&args[5]))?)
    } else {
        // Off does not read any endpoint/TLS config or initialize an exporter.
        None
    };
    // The generic fallback is exercised by a fixed fictional unregistered
    // name, never by registering the output bucket or accepting raw input.
    let registry = if fallback {
        ToolLabelRegistry::default()
    } else {
        ToolLabelRegistry::new([tool.as_str()])
            .map_err(|_| "invalid synthetic tool registration")?
    };
    let requested = if fallback {
        FALLBACK_FIXTURE_NAME
    } else {
        tool
    };
    let mut timings = Vec::with_capacity(count);
    let mut receipts = Vec::with_capacity(count);
    let wall = Instant::now();
    for index in 0..count {
        let id = request_id(prefix, index);
        let start = Instant::now();
        let context = InvocationContext::new(
            RequestCorrelationId::parse(&id).map_err(|_| "fictional ID construction failed")?,
            InvocationRole::Server,
            TransportMode::Stdio,
        );
        let invocation = Invocation::tool_call(context, &registry, requested);
        let attempt = invocation
            .start_attempt()
            .ok_or("fictional attempt construction failed")?
            .finish(InvocationOutcome::Success, Duration::from_millis(1));
        let attempt_queue = match &runtime {
            Some(runtime) => disposition(runtime.record_attempt(attempt)),
            None => {
                let _ = black_box(attempt);
                "disabled"
            }
        };
        let logical = invocation.finish(
            InvocationOutcome::Success,
            CacheDisposition::NotObserved,
            Duration::from_millis(2),
        );
        let logical_queue = match &runtime {
            Some(runtime) => disposition(runtime.record_invocation(logical)),
            None => {
                let _ = black_box(logical);
                "disabled"
            }
        };
        timings.push(start.elapsed().as_nanos());
        receipts.push(json!({
            "request_id": id,
            "attempt_queue": attempt_queue,
            "logical_queue": logical_queue,
        }));
        // Equal pacing for all modes; not part of per-call timing.
        thread::sleep(Duration::from_millis(cadence_ms));
    }
    let workload_ms = wall.elapsed().as_millis();
    timings.sort_unstable();
    let shutdown_start = Instant::now();
    let report = runtime.map(PrivateOtelRuntime::shutdown);
    let shutdown_ms = shutdown_start.elapsed().as_millis();
    let local_ok = report.as_ref().is_none_or(|r| {
        r.log_worker_ok
            && r.metric_shutdown_ok
            && r.stats.submitted == (2 * count) as u64
            && r.stats.queued == (2 * count) as u64
            && r.stats.dropped_full == 0
            && r.stats.dropped_closed == 0
            && r.stats.logs_export_ok == (2 * count) as u64
            && r.stats.logs_export_error == 0
            && r.stats.metric_export_ok > 0
            && r.stats.metric_export_error == 0
    });
    let stats = report.map(|r| {
        json!({
            "submitted": r.stats.submitted,
            "queued": r.stats.queued,
            "dropped_full": r.stats.dropped_full,
            "dropped_closed": r.stats.dropped_closed,
            "logs_export_ok": r.stats.logs_export_ok,
            "logs_export_error": r.stats.logs_export_error,
            "metric_export_ok": r.stats.metric_export_ok,
            "metric_export_error": r.stats.metric_export_error,
            "log_worker_ok": r.log_worker_ok,
            "metric_shutdown_ok": r.metric_shutdown_ok,
        })
    });
    // No endpoint, paths, credentials, payload, service/labels or remote text
    // appear in the receipt. The operator separately queries fictional IDs.
    let result = json!({
        "fixture": "synthetic_otlp_acceptance_v2",
        "cadence": cadence,
        "cadence_ms": cadence_ms,
        "queue_capacity": QUEUE_CAPACITY,
        "mode": mode,
        "calls": count,
        "local_success": local_ok,
        "backend_reconciliation": "not_performed",
        "workload_ms": workload_ms,
        "shutdown_ms": shutdown_ms,
        "call_ns": {
            "min": timings[0],
            "p50": percentile(&timings, 50),
            "p95": percentile(&timings, 95),
            "p99": percentile(&timings, 99),
            "max": timings[timings.len() - 1],
        },
        "local_stats": stats,
        "fictional_receipts": receipts,
    });
    // Outage is an observation mode; successful local protocol acceptance
    // does not prove durable delivery and failure does not prove zero delivery.
    Ok((result, mode != "on" || local_ok))
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match benchmark(&args) {
        Ok((report, success)) => {
            println!("{report}");
            if success {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(closed) => {
            eprintln!("{closed}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fictional_ids_and_percentiles() {
        let id = request_id(0x0123_4567_89ab, 42);
        assert_eq!(id, "01234567-89ab-4abc-8def-00000000002a");
        assert!(RequestCorrelationId::parse(&id).is_ok());
        assert_eq!(percentile(&[1, 2, 3, 4], 0), 1);
        assert_eq!(percentile(&[1, 2, 3, 4], 50), 2);
        assert_eq!(percentile(&[1, 2, 3, 4], 101), 4);
        assert_eq!(percentile(&[1, 2, 3, 4], 95), 4);
        assert_eq!(
            ToolLabelRegistry::default()
                .resolve(FALLBACK_FIXTURE_NAME)
                .as_str(),
            "_OTHER"
        );
    }

    #[test]
    fn off_is_config_free_and_count_bounded() {
        let args = ["off", "0123456789ab", "2", "synthetic.fixture", "burst"].map(str::to_owned);
        let (report, success) = benchmark(&args).unwrap();
        assert!(success);
        assert!(report["local_stats"].is_null());
        assert_eq!(report["cadence"], "burst");
        assert_eq!(report["cadence_ms"], BURST_MS);
        assert_eq!(report["queue_capacity"], QUEUE_CAPACITY);
        assert_eq!(report["fictional_receipts"].as_array().unwrap().len(), 2);
        assert_eq!(report["fictional_receipts"][0]["attempt_queue"], "disabled");
        let fallback_args = ["off", "0123456789ac", "1", "_OTHER", "burst"].map(str::to_owned);
        assert!(benchmark(&fallback_args).unwrap().1);
        let invalid = ["off", "0123456789ab", "1", "synthetic.fixture", "fast"].map(str::to_owned);
        assert!(benchmark(&invalid).is_err());
        assert!(benchmark(
            &["off", "0123456789ab", "65", "synthetic.fixture", "burst"].map(str::to_owned)
        )
        .is_err());
        assert!(benchmark(
            &[
                "off",
                "0123456789ab",
                "1",
                "synthetic.fixture",
                "burst",
                "ignored"
            ]
            .map(str::to_owned)
        )
        .is_err());
    }
}
