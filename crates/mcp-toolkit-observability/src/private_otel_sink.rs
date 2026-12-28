//! Explicit native OpenTelemetry metrics plus a bounded private usage-log sink.
//!
//! This is an opt-in alternative to recording invocation fact facade metrics.
//! The application supplies already configured exporters. No endpoint, proxy,
//! header, global recorder, or credentials are selected by this module.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TryRecvError, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use opentelemetry::logs::{LogRecord, Logger, LoggerProvider, Severity};
use opentelemetry::metrics::{Counter, Histogram, MeterProvider};
use opentelemetry::{Context, InstrumentationScope, KeyValue};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::{OTelSdkError, OTelSdkResult};
use opentelemetry_sdk::logs::{LogBatch, LogExporter, SdkLogRecord, SdkLoggerProvider};
use opentelemetry_sdk::metrics::data::ResourceMetrics;
use opentelemetry_sdk::metrics::exporter::PushMetricExporter;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider, Temporality};

use crate::invocation_facts::{
    AttemptFact, INVOCATION_FACT_VERSION, InvocationContext, InvocationFact, InvocationOperation,
    InvocationOutcome, RegisteredToolLabel,
};

const MAX_QUEUE_CAPACITY: usize = 4096;
const MAX_LOG_BATCH_SIZE: usize = 64;
const LOG_EXPORT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const METRIC_SCOPE: &str = "mcp-toolkit.invocation-facts";
const LOG_EVENT: &str = "mcp_toolkit_invocation_fact_v1";

/// Bounded configuration for the caller-owned native SDK providers.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct PrivateOtelConfig {
    /// Maximum facts waiting in the queue. The worker also holds at most one
    /// coalesced batch of `min(queue_capacity, 64)` facts while exporting it.
    pub queue_capacity: usize,
    /// Metric SDK collection interval.
    pub metric_interval: Duration,
}

/// Without valid bounds, no runtime is started.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum PrivateOtelInitError {
    InvalidConfig,
    WorkerUnavailable,
}

impl fmt::Display for PrivateOtelInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => f.write_str("invalid private telemetry configuration"),
            Self::WorkerUnavailable => f.write_str("private telemetry log worker unavailable"),
        }
    }
}

impl std::error::Error for PrivateOtelInitError {}

/// Acknowledges only local queue admission, never durable backend delivery.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum QueueDisposition {
    Accepted,
    Full,
    Closed,
}

/// Process-local cumulative health counters.
///
/// During concurrent submission counters are not an atomic snapshot. The
/// final shutdown report reconciles quiescent submissions and export results.
/// OTel success means the exporter returned success, not durable ingestion.
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq)]
pub struct PrivateOtelStats {
    pub submitted: u64,
    pub queued: u64,
    pub dropped_full: u64,
    pub dropped_closed: u64,
    pub logs_export_ok: u64,
    pub logs_export_error: u64,
    pub metric_export_ok: u64,
    pub metric_export_error: u64,
}

#[derive(Default)]
struct Counters {
    submitted: AtomicU64,
    queued: AtomicU64,
    dropped_full: AtomicU64,
    dropped_closed: AtomicU64,
    logs_export_ok: AtomicU64,
    logs_export_error: AtomicU64,
    metric_export_ok: AtomicU64,
    metric_export_error: AtomicU64,
}

fn increment(value: &AtomicU64, amount: u64) {
    let _ = value.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        Some(n.saturating_add(amount))
    });
}

impl Counters {
    fn snapshot(&self) -> PrivateOtelStats {
        PrivateOtelStats {
            submitted: self.submitted.load(Ordering::Relaxed),
            queued: self.queued.load(Ordering::Relaxed),
            dropped_full: self.dropped_full.load(Ordering::Relaxed),
            dropped_closed: self.dropped_closed.load(Ordering::Relaxed),
            logs_export_ok: self.logs_export_ok.load(Ordering::Relaxed),
            logs_export_error: self.logs_export_error.load(Ordering::Relaxed),
            metric_export_ok: self.metric_export_ok.load(Ordering::Relaxed),
            metric_export_error: self.metric_export_error.load(Ordering::Relaxed),
        }
    }
}

/// Final local drain and provider shutdown result. A healthy result still
/// requires backend receipt reconciliation for any stronger accounting claim.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct PrivateOtelShutdown {
    pub stats: PrivateOtelStats,
    pub log_worker_ok: bool,
    pub metric_shutdown_ok: bool,
}

// Never put an exporter error's arbitrary message into SDK processor logs.
fn closed_export_error() -> OTelSdkError {
    OTelSdkError::InternalFailure("private telemetry exporter failed".into())
}

struct CountedMetrics<E> {
    inner: E,
    counters: Arc<Counters>,
}

impl<E: PushMetricExporter> PushMetricExporter for CountedMetrics<E> {
    async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
        if self.inner.export(metrics).await.is_ok() {
            increment(&self.counters.metric_export_ok, 1);
            Ok(())
        } else {
            increment(&self.counters.metric_export_error, 1);
            Err(closed_export_error())
        }
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush().map_err(|_| closed_export_error())
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner
            .shutdown_with_timeout(timeout)
            .map_err(|_| closed_export_error())
    }

    fn temporality(&self) -> Temporality {
        self.inner.temporality()
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Logical { cache: &'static str, attempts: u32 },
    Attempt { ordinal: u32 },
}

// Private owned snapshot containing only facts from the typed contract.
// Deliberately no Debug, arbitrary attribute injection, or public construction.
struct OwnedFact {
    request_id: String,
    parent_id: Option<String>,
    role: &'static str,
    transport: &'static str,
    operation: &'static str,
    tool: String,
    outcome: &'static str,
    failure_reason: Option<&'static str>,
    failure_http_status: Option<i64>,
    duration: Duration,
    observed_at: SystemTime,
    kind: Kind,
}

impl OwnedFact {
    fn new(
        context: &InvocationContext,
        operation: InvocationOperation,
        tool: &RegisteredToolLabel,
        outcome: InvocationOutcome,
        failure: Option<(
            crate::invocation_facts::InvocationFailureReason,
            Option<crate::invocation_facts::HttpFailureStatus>,
        )>,
        duration: Duration,
        kind: Kind,
    ) -> Self {
        Self {
            request_id: context.request_id().as_str().to_owned(),
            parent_id: context.parent_id().map(|id| id.as_str().to_owned()),
            role: context.role().as_str(),
            transport: context.transport().as_str(),
            operation: operation.as_str(),
            tool: tool.as_str().to_owned(),
            outcome: outcome.as_str(),
            failure_reason: failure.map(|(reason, _)| reason.as_str()),
            failure_http_status: failure
                .and_then(|(_, status)| status)
                .map(|status| i64::from(status.get())),
            duration,
            observed_at: SystemTime::now(),
            kind,
        }
    }

    fn logical(fact: InvocationFact) -> Self {
        Self::new(
            fact.context(),
            fact.operation(),
            fact.tool(),
            fact.outcome(),
            fact.failure(),
            fact.duration(),
            Kind::Logical {
                cache: fact.cache().as_str(),
                attempts: fact.attempts_started(),
            },
        )
    }

    fn attempt(fact: AttemptFact<'_>) -> Self {
        Self::new(
            fact.context(),
            fact.operation(),
            fact.tool(),
            fact.outcome(),
            fact.failure(),
            fact.duration(),
            Kind::Attempt {
                ordinal: fact.ordinal(),
            },
        )
    }

    fn into_record<L: Logger>(self, logger: &L) -> L::LogRecord {
        let mut record = logger.create_log_record();
        record.set_event_name(LOG_EVENT);
        record.set_timestamp(self.observed_at);
        record.set_observed_timestamp(SystemTime::now());
        record.set_severity_number(Severity::Info);
        record.set_body(LOG_EVENT.into());
        record.add_attribute("schema_version", i64::from(INVOCATION_FACT_VERSION));
        // Service/issuer scope is part of reconciliation, not global authority.
        let (event_id, fact_kind) = match self.kind {
            Kind::Logical { cache, attempts } => {
                record.add_attribute("cache", cache);
                record.add_attribute("attempts_started", i64::from(attempts));
                (format!("{}:logical", self.request_id), "logical")
            }
            Kind::Attempt { ordinal } => {
                record.add_attribute("attempt_ordinal", i64::from(ordinal));
                (format!("{}:attempt:{ordinal}", self.request_id), "attempt")
            }
        };
        record.add_attribute("event_id", event_id);
        record.add_attribute("fact_kind", fact_kind);
        record.add_attribute("request_id", self.request_id);
        if let Some(parent) = self.parent_id {
            record.add_attribute("parent_id", parent);
        }
        record.add_attribute("role", self.role);
        record.add_attribute("transport", self.transport);
        record.add_attribute("operation", self.operation);
        record.add_attribute("tool", self.tool);
        record.add_attribute("outcome", self.outcome);
        if let Some(reason) = self.failure_reason {
            record.add_attribute("failure_reason", reason);
        }
        if let Some(status) = self.failure_http_status {
            record.add_attribute("failure_http_status", status);
        }
        // Fractional milliseconds retain sub-ms duration; never wall-clock subtraction.
        record.add_attribute("duration_ms", self.duration.as_secs_f64() * 1000.0);
        record
    }

    fn metric_attributes(&self) -> Vec<KeyValue> {
        let mut attributes = vec![
            KeyValue::new("role", self.role),
            KeyValue::new("transport", self.transport),
            KeyValue::new("operation", self.operation),
            KeyValue::new("tool", self.tool.clone()),
            KeyValue::new("outcome", self.outcome),
        ];
        if let Kind::Logical { cache, .. } = self.kind {
            attributes.push(KeyValue::new("cache", cache));
        }
        attributes
    }
}

/// Controls the dimensions of duration histograms only. Counters and private
/// log records retain their original outcome and cache information.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DurationLabels {
    /// Keep the same dimensions as the corresponding counter.
    Detailed,
    /// Aggregate durations by role, transport, operation and registered tool.
    PerTool,
}

struct NativeMetrics {
    duration_labels: DurationLabels,
    logical_count: Counter<u64>,
    logical_duration: Histogram<f64>,
    attempt_count: Counter<u64>,
    attempt_duration: Histogram<f64>,
}

fn export_log_batch<E: LogExporter>(
    exporter: &E,
    runtime: &tokio::runtime::Runtime,
    logger: &impl Logger<LogRecord = SdkLogRecord>,
    scope: &InstrumentationScope,
    facts: Vec<OwnedFact>,
    counters: &Counters,
) -> bool {
    let records = facts
        .into_iter()
        .map(|fact| fact.into_record(logger))
        .collect::<Vec<_>>();
    let batch_data = records
        .iter()
        .map(|record| (record, scope))
        .collect::<Vec<_>>();
    let count = u64::try_from(records.len()).unwrap_or(u64::MAX);
    if runtime
        .block_on(exporter.export(LogBatch::new(&batch_data)))
        .is_ok()
    {
        increment(&counters.logs_export_ok, count);
        true
    } else {
        increment(&counters.logs_export_error, count);
        false
    }
}

impl NativeMetrics {
    fn new(provider: &SdkMeterProvider, duration_labels: DurationLabels) -> Self {
        let meter = provider.meter(METRIC_SCOPE);
        Self {
            duration_labels,
            logical_count: meter.u64_counter("mcp.toolkit.invocations").build(),
            logical_duration: meter
                .f64_histogram("mcp.toolkit.invocation.duration")
                .with_unit("s")
                .build(),
            attempt_count: meter.u64_counter("mcp.toolkit.invocation.attempts").build(),
            attempt_duration: meter
                .f64_histogram("mcp.toolkit.invocation.attempt.duration")
                .with_unit("s")
                .build(),
        }
    }

    fn record(&self, fact: &OwnedFact) {
        // Do not inherit an ambient trace/baggage context into metric exemplars.
        let _context = Context::new().attach();
        let mut attributes = fact.metric_attributes();
        let (count, duration) = match fact.kind {
            Kind::Logical { .. } => (&self.logical_count, &self.logical_duration),
            Kind::Attempt { .. } => (&self.attempt_count, &self.attempt_duration),
        };
        count.add(1, &attributes);
        if self.duration_labels == DurationLabels::PerTool {
            attributes.retain(|attr| {
                matches!(
                    attr.key.as_str(),
                    "role" | "transport" | "operation" | "tool"
                )
            });
        }
        duration.record(fact.duration.as_secs_f64(), &attributes);
    }
}

/// Explicit opt-in native SDK integration. No global provider or recorder.
///
/// Exporters must be compatible with SDK-owned blocking worker threads and
/// enforce their own finite timeout. The caller configures destinations,
/// transport, credentials, TLS, privacy policy, and service identity outside
/// this module. No production identity is inferred from correlation values.
pub struct PrivateOtelRuntime {
    sender: SyncSender<OwnedFact>,
    worker: JoinHandle<bool>,
    provider: SdkMeterProvider,
    metrics: NativeMetrics,
    counters: Arc<Counters>,
}

impl PrivateOtelRuntime {
    /// Explicitly starts native meter collection and a bounded log worker.
    ///
    /// `service_name` is a trusted non-secret configured service label.
    /// Use this **instead of** the fact's facade `record_metrics` method.
    /// Both exporters are caller-owned and neither an endpoint nor an
    /// ambient header is read or configured by this module.
    ///
    /// # Errors
    /// Returns a closed configuration/startup error without exporter details.
    pub fn new<L, M>(
        service_name: &str,
        config: PrivateOtelConfig,
        log_exporter: L,
        metric_exporter: M,
    ) -> Result<Self, PrivateOtelInitError>
    where
        L: LogExporter + 'static,
        M: PushMetricExporter,
    {
        Self::new_with_duration_labels(
            service_name,
            config,
            log_exporter,
            metric_exporter,
            DurationLabels::Detailed,
        )
    }

    /// Starts the private sink with an explicit latency aggregation policy.
    ///
    /// Use [`DurationLabels::PerTool`] when outcome and cache breakdowns on
    /// counters suffice and the full histogram matrix exceeds the wire budget.
    /// Apply the same service and exporter trust requirements as [`Self::new`].
    ///
    /// # Errors
    /// Returns a closed configuration/startup error without exporter details.
    pub fn new_with_duration_labels<L, M>(
        service_name: &str,
        config: PrivateOtelConfig,
        mut log_exporter: L,
        metric_exporter: M,
        duration_labels: DurationLabels,
    ) -> Result<Self, PrivateOtelInitError>
    where
        L: LogExporter + 'static,
        M: PushMetricExporter,
    {
        if service_name.is_empty()
            || service_name.len() > 64
            || !service_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            || !(1..=MAX_QUEUE_CAPACITY).contains(&config.queue_capacity)
            || config.metric_interval < Duration::from_secs(1)
            || config.metric_interval > Duration::from_secs(3600)
        {
            return Err(PrivateOtelInitError::InvalidConfig);
        }

        let resource = Resource::builder_empty()
            .with_service_name(service_name.to_owned())
            .build();
        let counters = Arc::new(Counters::default());
        log_exporter.set_resource(&resource);
        let logger_provider = SdkLoggerProvider::builder()
            .with_resource(resource.clone())
            .build();
        let (sender, receiver) = mpsc::sync_channel::<OwnedFact>(config.queue_capacity);
        let batch_size = config.queue_capacity.min(MAX_LOG_BATCH_SIZE);
        let log_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| PrivateOtelInitError::WorkerUnavailable)?;
        let worker_counters = counters.clone();
        let worker = thread::Builder::new()
            .name("mcp-private-otel-logs".to_owned())
            .spawn(move || {
                let logger = logger_provider.logger(METRIC_SCOPE);
                let scope = InstrumentationScope::builder(METRIC_SCOPE).build();
                let mut worker_ok = true;
                while let Ok(first) = receiver.recv() {
                    let mut batch = Vec::with_capacity(batch_size);
                    batch.push(first);
                    while batch.len() < batch_size {
                        match receiver.try_recv() {
                            Ok(fact) => batch.push(fact),
                            Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
                        }
                    }
                    worker_ok &= export_log_batch(
                        &log_exporter,
                        &log_runtime,
                        &logger,
                        &scope,
                        batch,
                        &worker_counters,
                    );
                }
                let shutdown_ok = log_exporter
                    .shutdown_with_timeout(LOG_EXPORT_SHUTDOWN_TIMEOUT)
                    .is_ok();
                worker_ok && shutdown_ok
            })
            .map_err(|_| PrivateOtelInitError::WorkerUnavailable)?;

        let reader = PeriodicReader::builder(CountedMetrics {
            inner: metric_exporter,
            counters: counters.clone(),
        })
        .with_interval(config.metric_interval)
        .build();
        let provider = SdkMeterProvider::builder()
            .with_resource(resource)
            .with_reader(reader)
            .build();
        let metrics = NativeMetrics::new(&provider, duration_labels);

        Ok(Self {
            sender,
            worker,
            provider,
            metrics,
            counters,
        })
    }

    /// Records unsampled native metrics and offers one logical fact to the
    /// bounded private log queue. Queue saturation never blocks the caller.
    pub fn record_invocation(&self, fact: InvocationFact) -> QueueDisposition {
        self.submit(OwnedFact::logical(fact))
    }

    /// Records unsampled native metrics and offers one physical attempt fact.
    pub fn record_attempt(&self, fact: AttemptFact<'_>) -> QueueDisposition {
        self.submit(OwnedFact::attempt(fact))
    }

    fn submit(&self, fact: OwnedFact) -> QueueDisposition {
        increment(&self.counters.submitted, 1);
        self.metrics.record(&fact);
        match self.sender.try_send(fact) {
            Ok(()) => {
                increment(&self.counters.queued, 1);
                QueueDisposition::Accepted
            }
            Err(TrySendError::Full(_)) => {
                increment(&self.counters.dropped_full, 1);
                QueueDisposition::Full
            }
            Err(TrySendError::Disconnected(_)) => {
                increment(&self.counters.dropped_closed, 1);
                QueueDisposition::Closed
            }
        }
    }

    /// Returns local queue/export result counters, not backend receipt counts.
    pub fn stats(&self) -> PrivateOtelStats {
        self.counters.snapshot()
    }

    /// Closes the log queue, drains accepted work, then shuts down metrics.
    /// This is an explicit blocking lifecycle operation, not a request-path
    /// operation; its duration depends on the caller's exporter timeouts.
    pub fn shutdown(self) -> PrivateOtelShutdown {
        let Self {
            sender,
            worker,
            provider,
            metrics,
            counters,
        } = self;
        drop(sender);
        let log_worker_ok = worker.join().unwrap_or(false);
        let metric_shutdown_ok = provider.shutdown().is_ok();
        drop(metrics);
        PrivateOtelShutdown {
            stats: counters.snapshot(),
            log_worker_ok,
            metric_shutdown_ok,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::invocation_facts::{
        CacheDisposition, HttpFailureStatus, Invocation, InvocationFailureReason, InvocationRole,
        ToolLabelRegistry,
    };
    use crate::{RequestCorrelationId, TransportMode};
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    use std::sync::{Condvar, Mutex};

    fn invocation() -> Invocation {
        let context = InvocationContext::new(
            RequestCorrelationId::parse("12345678-1234-4123-8123-123456789abc").unwrap(),
            InvocationRole::Server,
            TransportMode::Stdio,
        );
        Invocation::tool_call(
            context,
            &ToolLabelRegistry::default(),
            "unregistered-secret",
        )
    }

    fn config() -> PrivateOtelConfig {
        PrivateOtelConfig {
            queue_capacity: 1,
            metric_interval: Duration::from_secs(3600),
        }
    }

    #[test]
    fn exports_closed_failure_fields_only_on_private_log_records() {
        let log = Arc::new(FakeLogState::default());
        let metrics = Arc::new(FakeMetricState::default());
        let runtime = PrivateOtelRuntime::new(
            "synthetic-service",
            PrivateOtelConfig {
                queue_capacity: 4,
                ..config()
            },
            FakeLogs {
                state: log.clone(),
                block: false,
                fail: false,
            },
            FakeMetrics(metrics.clone()),
        )
        .unwrap();

        let failed = invocation()
            .finish(
                InvocationOutcome::DependencyError,
                CacheDisposition::NotObserved,
                Duration::ZERO,
            )
            .with_failure(
                InvocationFailureReason::Unknown,
                Some(HttpFailureStatus::new(599).unwrap()),
            );
        assert_eq!(
            runtime.record_invocation(failed),
            QueueDisposition::Accepted
        );

        let attempt = invocation();
        let failed_attempt = attempt
            .start_attempt()
            .unwrap()
            .finish(InvocationOutcome::Denied, Duration::ZERO)
            .with_failure(
                InvocationFailureReason::CurrentOwnerRequired,
                Some(HttpFailureStatus::new(400).unwrap()),
            );
        assert_eq!(
            runtime.record_attempt(failed_attempt),
            QueueDisposition::Accepted
        );
        assert_eq!(
            runtime.record_invocation(
                attempt
                    .finish(
                        InvocationOutcome::Success,
                        CacheDisposition::Miss,
                        Duration::ZERO,
                    )
                    .with_failure(InvocationFailureReason::Unknown, None)
            ),
            QueueDisposition::Accepted
        );

        let report = runtime.shutdown();
        assert!(report.log_worker_ok);
        let entries = log.entries.lock().unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries[0].contains("failure_reason"));
        assert!(entries[0].contains("unknown"));
        assert!(entries[0].contains("failure_http_status"));
        assert!(entries[0].contains("599"));
        assert!(entries[1].contains("current_owner_required"));
        assert!(entries[1].contains("400"));
        assert!(!entries[2].contains("failure_reason"));
        assert!(!entries[2].contains("failure_http_status"));
        assert_eq!(metrics.forbidden_labels.load(Ordering::Relaxed), 0);
    }

    #[derive(Default)]
    struct FakeMetricState {
        counts: Mutex<(u64, u64)>,
        forbidden_labels: AtomicU64,
        durations: Mutex<Vec<(u64, Vec<String>)>>,
        counter_points: AtomicU64,
    }

    struct FakeMetrics(Arc<FakeMetricState>);

    impl PushMetricExporter for FakeMetrics {
        async fn export(&self, batch: &ResourceMetrics) -> OTelSdkResult {
            let mut counts = self.0.counts.lock().unwrap();
            *counts = (0, 0);
            let mut durations = self.0.durations.lock().unwrap();
            durations.clear();
            self.0.counter_points.store(0, Ordering::Relaxed);
            for scope in batch.scope_metrics() {
                for metric in scope.metrics() {
                    if let AggregatedMetrics::F64(MetricData::Histogram(series)) = metric.data() {
                        for point in series.data_points() {
                            let mut keys = point
                                .attributes()
                                .map(|attr| attr.key.as_str().to_owned())
                                .collect::<Vec<_>>();
                            keys.sort_unstable();
                            durations.push((point.count(), keys));
                        }
                    }
                    if let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data() {
                        for point in sum.data_points() {
                            increment(&self.0.counter_points, 1);
                            for attribute in point.attributes() {
                                if !matches!(
                                    attribute.key.as_str(),
                                    "role"
                                        | "transport"
                                        | "operation"
                                        | "tool"
                                        | "outcome"
                                        | "cache"
                                ) {
                                    increment(&self.0.forbidden_labels, 1);
                                }
                            }
                            match metric.name() {
                                "mcp.toolkit.invocations" => counts.0 += point.value(),
                                "mcp.toolkit.invocation.attempts" => counts.1 += point.value(),
                                _ => {}
                            }
                        }
                    }
                }
            }
            Ok(())
        }

        fn force_flush(&self) -> OTelSdkResult {
            Ok(())
        }

        fn shutdown_with_timeout(&self, _: Duration) -> OTelSdkResult {
            Ok(())
        }

        fn temporality(&self) -> Temporality {
            Temporality::Cumulative
        }
    }

    #[derive(Debug, Default)]
    struct FakeLogState {
        entries: Mutex<Vec<String>>,
        batches: Mutex<Vec<usize>>,
        started: Mutex<bool>,
        started_signal: Condvar,
        released: Mutex<bool>,
        release_signal: Condvar,
    }

    #[derive(Debug)]
    struct FakeLogs {
        state: Arc<FakeLogState>,
        block: bool,
        fail: bool,
    }

    impl LogExporter for FakeLogs {
        async fn export(&self, records: LogBatch<'_>) -> OTelSdkResult {
            let batch_size = records.iter().count();
            self.state.batches.lock().unwrap().push(batch_size);
            if self.block {
                *self.state.started.lock().unwrap() = true;
                self.state.started_signal.notify_all();
                let _released = self
                    .state
                    .release_signal
                    .wait_while(self.state.released.lock().unwrap(), |ready| !*ready)
                    .unwrap();
            }
            for (record, _) in records.iter() {
                let attributes: Vec<_> = record.attributes_iter().collect();
                self.state
                    .entries
                    .lock()
                    .unwrap()
                    .push(format!("{attributes:?}"));
            }
            if self.fail {
                Err(OTelSdkError::InternalFailure(
                    "synthetic exporter details".into(),
                ))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn per_tool_latency_keeps_all_samples_and_detailed_outcome_counts() {
        for policy in [DurationLabels::Detailed, DurationLabels::PerTool] {
            let metrics = Arc::new(FakeMetricState::default());
            let runtime = PrivateOtelRuntime::new_with_duration_labels(
                "synthetic-service",
                config(),
                FakeLogs {
                    state: Arc::default(),
                    block: false,
                    fail: false,
                },
                FakeMetrics(metrics.clone()),
                policy,
            )
            .unwrap();
            for (outcome, cache) in [
                (InvocationOutcome::Success, CacheDisposition::Miss),
                (InvocationOutcome::Success, CacheDisposition::Hit),
                (InvocationOutcome::ToolError, CacheDisposition::Miss),
            ] {
                let call = invocation();
                let duration = Duration::from_millis(20);
                runtime.record_attempt(call.start_attempt().unwrap().finish(outcome, duration));
                runtime.record_invocation(call.finish(outcome, cache, duration));
            }
            assert!(runtime.shutdown().metric_shutdown_ok);
            assert_eq!(*metrics.counts.lock().unwrap(), (3, 3));
            assert_eq!(metrics.counter_points.load(Ordering::Relaxed), 5);
            let points = metrics.durations.lock().unwrap();
            assert_eq!(points.iter().map(|p| p.0).sum::<u64>(), 6);
            if policy == DurationLabels::PerTool {
                let keys = ["operation", "role", "tool", "transport"]
                    .map(String::from)
                    .to_vec();
                assert_eq!(*points, [(3, keys.clone()), (3, keys)]);
            } else {
                assert_eq!(points.len(), 5);
            }
        }
    }

    #[test]
    fn native_metrics_are_independent_of_bounded_log_saturation() {
        let log = Arc::new(FakeLogState::default());
        let metrics = Arc::new(FakeMetricState::default());
        let runtime = PrivateOtelRuntime::new(
            "synthetic-service",
            config(),
            FakeLogs {
                state: log.clone(),
                block: true,
                fail: false,
            },
            FakeMetrics(metrics.clone()),
        )
        .unwrap();

        let invocation = invocation();
        // First physical attempt occupies the single worker.
        let accepted = runtime.record_attempt(
            invocation
                .start_attempt()
                .unwrap()
                .finish(InvocationOutcome::Success, Duration::from_millis(1)),
        );
        let (started, _) = log
            .started_signal
            .wait_timeout_while(
                log.started.lock().unwrap(),
                Duration::from_secs(10),
                |ready| !*ready,
            )
            .unwrap();
        let worker_started = *started;
        drop(started);

        // The second attempt fills the one-slot queue; the logical completion
        // must be locally counted even if its private log is dropped.
        let queued = runtime.record_attempt(
            invocation
                .start_attempt()
                .unwrap()
                .finish(InvocationOutcome::Success, Duration::from_millis(1)),
        );
        let full = runtime.record_invocation(invocation.finish(
            InvocationOutcome::Success,
            CacheDisposition::NotObserved,
            Duration::from_millis(2),
        ));
        *log.released.lock().unwrap() = true;
        log.release_signal.notify_all();
        let report = runtime.shutdown();

        assert!(worker_started);
        assert_eq!(accepted, QueueDisposition::Accepted);
        assert_eq!(queued, QueueDisposition::Accepted);
        assert_eq!(full, QueueDisposition::Full);
        assert!(report.log_worker_ok);
        assert!(report.metric_shutdown_ok);
        assert_eq!(report.stats.submitted, 3);
        assert_eq!(report.stats.queued, 2);
        assert_eq!(report.stats.dropped_full, 1);
        assert_eq!(report.stats.logs_export_ok, 2);
        assert_eq!(report.stats.logs_export_error, 0);
        assert_eq!(*metrics.counts.lock().unwrap(), (1, 2));
        assert_eq!(metrics.forbidden_labels.load(Ordering::Relaxed), 0);
        let entries = log.entries.lock().unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|row| row.contains("_OTHER")));
        assert!(
            entries
                .iter()
                .all(|row| !row.contains("unregistered-secret"))
        );
        assert!(entries.iter().all(|row| !row.contains("cache")));
        assert!(entries.iter().any(|row| row.contains(":attempt:1")));
        assert!(entries.iter().any(|row| row.contains(":attempt:2")));
    }

    #[test]
    fn burst_is_coalesced_and_shutdown_drains_bounded_batches() {
        let log = Arc::new(FakeLogState::default());
        let metrics = Arc::new(FakeMetricState::default());
        let runtime = PrivateOtelRuntime::new(
            "synthetic-service",
            PrivateOtelConfig {
                queue_capacity: MAX_LOG_BATCH_SIZE,
                metric_interval: Duration::from_secs(3600),
            },
            FakeLogs {
                state: log.clone(),
                block: true,
                fail: false,
            },
            FakeMetrics(metrics.clone()),
        )
        .unwrap();

        let first = invocation();
        assert_eq!(
            runtime.record_invocation(first.finish(
                InvocationOutcome::Success,
                CacheDisposition::Miss,
                Duration::from_millis(1),
            )),
            QueueDisposition::Accepted
        );
        let (started, _) = log
            .started_signal
            .wait_timeout_while(
                log.started.lock().unwrap(),
                Duration::from_secs(10),
                |ready| !*ready,
            )
            .unwrap();
        assert!(*started);
        drop(started);

        for _ in 0..MAX_LOG_BATCH_SIZE {
            let call = invocation();
            assert_eq!(
                runtime.record_invocation(call.finish(
                    InvocationOutcome::Success,
                    CacheDisposition::Miss,
                    Duration::from_millis(1),
                )),
                QueueDisposition::Accepted
            );
        }
        *log.released.lock().unwrap() = true;
        log.release_signal.notify_all();
        let report = runtime.shutdown();

        assert!(report.log_worker_ok);
        assert!(report.metric_shutdown_ok);
        assert_eq!(report.stats.submitted, (MAX_LOG_BATCH_SIZE + 1) as u64);
        assert_eq!(report.stats.queued, (MAX_LOG_BATCH_SIZE + 1) as u64);
        assert_eq!(report.stats.logs_export_ok, (MAX_LOG_BATCH_SIZE + 1) as u64);
        assert_eq!(*log.batches.lock().unwrap(), [1, MAX_LOG_BATCH_SIZE]);
        assert_eq!(log.entries.lock().unwrap().len(), MAX_LOG_BATCH_SIZE + 1);
        assert_eq!(
            *metrics.counts.lock().unwrap(),
            ((MAX_LOG_BATCH_SIZE + 1) as u64, 0)
        );
    }

    #[test]
    fn exporter_failure_is_counted_separately_from_local_admission() {
        let log = Arc::new(FakeLogState::default());
        let metrics = Arc::new(FakeMetricState::default());
        let mut config = config();
        config.queue_capacity = MAX_LOG_BATCH_SIZE;
        let runtime = PrivateOtelRuntime::new(
            "synthetic-service",
            config,
            FakeLogs {
                state: log.clone(),
                block: true,
                fail: true,
            },
            FakeMetrics(metrics.clone()),
        )
        .unwrap();

        assert_eq!(
            runtime.record_invocation(invocation().finish(
                InvocationOutcome::Denied,
                CacheDisposition::NotObserved,
                Duration::ZERO,
            )),
            QueueDisposition::Accepted
        );
        let (started, _) = log
            .started_signal
            .wait_timeout_while(
                log.started.lock().unwrap(),
                Duration::from_secs(10),
                |ready| !*ready,
            )
            .unwrap();
        assert!(*started);
        drop(started);
        for _ in 0..2 {
            assert_eq!(
                runtime.record_invocation(invocation().finish(
                    InvocationOutcome::Denied,
                    CacheDisposition::NotObserved,
                    Duration::ZERO,
                )),
                QueueDisposition::Accepted
            );
        }
        *log.released.lock().unwrap() = true;
        log.release_signal.notify_all();
        let report = runtime.shutdown();
        assert!(!report.log_worker_ok);
        assert_eq!(report.stats.queued, 3);
        assert_eq!(report.stats.logs_export_ok, 0);
        assert_eq!(report.stats.logs_export_error, 3);
        let entries = log.entries.lock().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(*log.batches.lock().unwrap(), [1, 2]);
        assert!(entries[0].contains(":logical"));
        assert!(entries[0].contains("denied"));
        assert!(entries[0].contains("cache"));
        assert!(!entries[0].contains("unregistered-secret"));
        assert_eq!(*metrics.counts.lock().unwrap(), (3, 0));
    }
}
