//! Explicit, guarded OTLP/HTTP protobuf exporters for caller-owned SDK providers.
//!
//! No environment-selected endpoint, credentials, headers, compression, proxy,
//! redirect, retry, or global exporter. Only the two standard signal paths are
//! constructed, using the official SDK-to-protobuf transformations. A local
//! successful response is not a durable backend receipt.

use std::fmt;
use std::io::Read;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use opentelemetry_proto::tonic::collector::metrics::v1::{
    ExportMetricsServiceRequest, ExportMetricsServiceResponse,
};
use opentelemetry_proto::transform::common::tonic::ResourceAttributesWithSchema;
use opentelemetry_proto::transform::logs::tonic::group_logs_by_resource_and_scope;
use opentelemetry_sdk::error::{OTelSdkError, OTelSdkResult};
use opentelemetry_sdk::logs::{LogBatch, LogExporter};
use opentelemetry_sdk::metrics::data::ResourceMetrics;
use opentelemetry_sdk::metrics::exporter::PushMetricExporter;
use opentelemetry_sdk::metrics::Temporality;
use opentelemetry_sdk::Resource;
use prost::Message;
use reqwest::blocking::{Client, Response};
use reqwest::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use reqwest::{Certificate, Identity, Url};

const PROTOBUF_CONTENT: &str = "application/x-protobuf";
const MAX_PEM_BYTES: usize = 256 * 1024;
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_TIMEOUT: Duration = Duration::from_secs(60);
const AMBIENT_KEYS: &[&str] = &[
    "OTEL_EXPORTER_OTLP_HEADERS",
    "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
    "OTEL_EXPORTER_OTLP_METRICS_HEADERS",
    "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
    "OTEL_EXPORTER_OTLP_COMPRESSION",
    "OTEL_EXPORTER_OTLP_LOGS_COMPRESSION",
    "OTEL_EXPORTER_OTLP_METRICS_COMPRESSION",
    "OTEL_EXPORTER_OTLP_TRACES_COMPRESSION",
    "SSLKEYLOGFILE",
];

/// Explicit, bounded per-signal HTTP limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardedOtlpLimits {
    pub connect_timeout: Duration,
    pub total_timeout: Duration,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
}

impl Default for GuardedOtlpLimits {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(2),
            total_timeout: Duration::from_secs(5),
            max_request_bytes: 1024 * 1024,
            max_response_bytes: 64 * 1024,
        }
    }
}

impl GuardedOtlpLimits {
    fn validate(self) -> Result<Self, GuardedOtlpError> {
        if self.connect_timeout.is_zero()
            || self.total_timeout.is_zero()
            || self.connect_timeout > self.total_timeout
            || self.total_timeout > MAX_TIMEOUT
            || !(1..=MAX_REQUEST_BYTES).contains(&self.max_request_bytes)
            || !(1..=MAX_RESPONSE_BYTES).contains(&self.max_response_bytes)
        {
            return Err(GuardedOtlpError::InvalidConfiguration);
        }
        Ok(self)
    }
}

/// Closed local errors. No endpoint, credential, headers, body, remote error
/// message, dependency error, or response bytes are exposed through Debug or
/// Display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GuardedOtlpError {
    InvalidConfiguration,
    AmbientConfiguration,
    InvalidCredentials,
    WorkerUnavailable,
    Busy,
    Closed,
    Timeout,
    RequestTooLarge,
    TransportFailure,
    InvalidResponse,
    Rejected,
}

impl fmt::Display for GuardedOtlpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidConfiguration => "invalid guarded OTLP configuration",
            Self::AmbientConfiguration => "ambient guarded OTLP configuration refused",
            Self::InvalidCredentials => "invalid guarded OTLP credentials",
            Self::WorkerUnavailable => "guarded OTLP worker unavailable",
            Self::Busy => "guarded OTLP worker busy",
            Self::Closed => "guarded OTLP worker closed",
            Self::Timeout => "guarded OTLP deadline exceeded",
            Self::RequestTooLarge => "guarded OTLP request too large",
            Self::TransportFailure => "guarded OTLP transport failed",
            Self::InvalidResponse => "invalid guarded OTLP response",
            Self::Rejected => "guarded OTLP receiver rejected export",
        })
    }
}

impl std::error::Error for GuardedOtlpError {}

fn ambient_check() -> Result<(), GuardedOtlpError> {
    // Presence only: never inspect, interpret, or report ambient values.
    if AMBIENT_KEYS
        .iter()
        .any(|name| std::env::var_os(name).is_some())
    {
        return Err(GuardedOtlpError::AmbientConfiguration);
    }
    Ok(())
}

fn origin_url(origin: &str) -> Result<Url, GuardedOtlpError> {
    let authority = origin
        .strip_prefix("https://")
        .ok_or(GuardedOtlpError::InvalidConfiguration)?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty()
        || !authority.bytes().all(|b| b.is_ascii_graphic())
        || authority.ends_with(':')
        || authority.contains(['/', '\\', '@', '?', '#', '%'])
    {
        return Err(GuardedOtlpError::InvalidConfiguration);
    }
    let url = Url::parse(origin).map_err(|_| GuardedOtlpError::InvalidConfiguration)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || url.port() == Some(0)
    {
        return Err(GuardedOtlpError::InvalidConfiguration);
    }
    // WHATWG URLs normalize short, octal and hexadecimal IPv4 spellings.
    // Do not silently redirect explicit authority to that numerical alias.
    // Ordinary DNS case and valid bracketed IPv6 representations remain valid.
    if url.host_str().is_some_and(|host| {
        host.parse::<std::net::Ipv4Addr>().is_ok() && authority.split(':').next() != Some(host)
    }) {
        return Err(GuardedOtlpError::InvalidConfiguration);
    }
    Ok(url)
}

#[derive(Clone, Copy)]
enum Signal {
    Logs,
    Metrics,
}

impl Signal {
    fn path(self) -> &'static str {
        match self {
            Self::Logs => "/v1/logs",
            Self::Metrics => "/v1/metrics",
        }
    }

    fn validate_response(self, bytes: &[u8]) -> Result<(), GuardedOtlpError> {
        let rejected = match self {
            Self::Logs => ExportLogsServiceResponse::decode(bytes)
                .map_err(|_| GuardedOtlpError::InvalidResponse)?
                .partial_success
                .is_some_and(|p| p.rejected_log_records != 0 || !p.error_message.is_empty()),
            Self::Metrics => ExportMetricsServiceResponse::decode(bytes)
                .map_err(|_| GuardedOtlpError::InvalidResponse)?
                .partial_success
                .is_some_and(|p| p.rejected_data_points != 0 || !p.error_message.is_empty()),
        };
        if rejected {
            Err(GuardedOtlpError::Rejected)
        } else {
            Ok(())
        }
    }
}

type TransportResult = Result<(), GuardedOtlpError>;

fn build_client(
    ca: Certificate,
    identity: Identity,
    limits: GuardedOtlpLimits,
) -> Result<Client, GuardedOtlpError> {
    Client::builder()
        .tls_backend_rustls()
        .tls_certs_only([ca])
        .identity(identity)
        // reqwest v0.13.5 src/async_impl/client.rs filters rustls ALL_VERSIONS
        // by >= min; rustls 0.23.46 versions.rs permits both supported versions.
        .tls_version_min(reqwest::tls::Version::TLS_1_2) // DevSkim: ignore DS440000 minimum only; no maximum
        .tls_sslkeylogfile(false)
        .https_only(true)
        .http1_only()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .referer(false)
        .no_gzip()
        .no_brotli()
        .no_zstd()
        .no_deflate()
        .connect_timeout(limits.connect_timeout)
        .timeout(limits.total_timeout)
        .build()
        .map_err(|_| GuardedOtlpError::InvalidConfiguration)
}

fn response_bytes(response: Response, max_bytes: usize) -> Result<Vec<u8>, GuardedOtlpError> {
    if response.status() != reqwest::StatusCode::OK {
        return Err(GuardedOtlpError::Rejected);
    }
    let headers = response.headers();
    let mut types = headers.get_all(CONTENT_TYPE).iter();
    if !types
        .next()
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| h.eq_ignore_ascii_case(PROTOBUF_CONTENT))
        || types.next().is_some()
    {
        return Err(GuardedOtlpError::InvalidResponse);
    }
    let mut encodings = headers.get_all(CONTENT_ENCODING).iter();
    if let Some(encoding) = encodings.next() {
        if !encoding
            .to_str()
            .is_ok_and(|v| v.eq_ignore_ascii_case("identity"))
            || encodings.next().is_some()
        {
            return Err(GuardedOtlpError::InvalidResponse);
        }
    }
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    if let Some(length) = lengths.next() {
        let n = length
            .to_str()
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or(GuardedOtlpError::InvalidResponse)?;
        if n > max_bytes as u64 || lengths.next().is_some() {
            return Err(GuardedOtlpError::InvalidResponse);
        }
    }
    if response
        .content_length()
        .is_some_and(|n| n > max_bytes as u64)
    {
        return Err(GuardedOtlpError::InvalidResponse);
    }
    let mut bytes = Vec::new();
    response
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| GuardedOtlpError::TransportFailure)?;
    if bytes.len() > max_bytes {
        return Err(GuardedOtlpError::InvalidResponse);
    }
    Ok(bytes)
}

fn send_once(
    client: &Client,
    endpoint: &Url,
    signal: Signal,
    payload: Vec<u8>,
    deadline: Instant,
    limits: GuardedOtlpLimits,
) -> TransportResult {
    ambient_check()?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(GuardedOtlpError::Timeout);
    }
    if payload.len() > limits.max_request_bytes {
        return Err(GuardedOtlpError::RequestTooLarge);
    }
    let response = client
        .post(endpoint.clone())
        .header(CONTENT_TYPE, PROTOBUF_CONTENT)
        .header(reqwest::header::ACCEPT, PROTOBUF_CONTENT)
        .timeout(remaining)
        .body(payload)
        .send()
        .map_err(|e| {
            if e.is_timeout() {
                GuardedOtlpError::Timeout
            } else {
                GuardedOtlpError::TransportFailure
            }
        })?;
    let bytes = response_bytes(response, limits.max_response_bytes)?;
    if Instant::now() >= deadline {
        return Err(GuardedOtlpError::Timeout);
    }
    signal.validate_response(&bytes)
}

struct Job {
    // None is a flush barrier; never sent over HTTP.
    payload: Option<Vec<u8>>,
    deadline: Instant,
    response: SyncSender<TransportResult>,
}

struct Transport {
    sender: Mutex<Option<SyncSender<Job>>>,
    done: Mutex<Receiver<()>>,
    limits: GuardedOtlpLimits,
}

impl Transport {
    fn new(
        origin: &Url,
        signal: Signal,
        ca: Certificate,
        identity: Identity,
        limits: GuardedOtlpLimits,
    ) -> Result<Self, GuardedOtlpError> {
        let endpoint = origin
            .join(signal.path())
            .map_err(|_| GuardedOtlpError::InvalidConfiguration)?;
        let (sender, receiver) = mpsc::sync_channel::<Job>(1);
        let (init_tx, init_rx) = mpsc::sync_channel(1);
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        // The blocking HTTP client's construction, use and destruction are
        // confined to its own non-runtime worker. No caller-owned runtime or
        // global SDK state is needed. Exactly one queued job plus one in flight.
        thread::Builder::new()
            .name("mcp-guarded-otlp".into())
            .spawn(move || {
                match build_client(ca, identity, limits) {
                    Ok(client) => {
                        if init_tx.send(Ok(())).is_ok() {
                            loop {
                                let received = receiver.recv();
                                let Ok(job) = received else { break };
                                let result = match job.payload {
                                    Some(payload) => send_once(
                                        &client,
                                        &endpoint,
                                        signal,
                                        payload,
                                        job.deadline,
                                        limits,
                                    ),
                                    None if Instant::now() < job.deadline => Ok(()),
                                    None => Err(GuardedOtlpError::Timeout),
                                };
                                let _ = job.response.send(result);
                            }
                        }
                        drop(client);
                    }
                    Err(error) => {
                        let _ = init_tx.send(Err(error));
                    }
                }
                let _ = done_tx.send(());
            })
            .map_err(|_| GuardedOtlpError::WorkerUnavailable)?;
        init_rx
            .recv_timeout(limits.total_timeout)
            .map_err(|_| GuardedOtlpError::WorkerUnavailable)??;
        Ok(Self {
            sender: Mutex::new(Some(sender)),
            done: Mutex::new(done_rx),
            limits,
        })
    }

    fn submit(&self, payload: Option<Vec<u8>>) -> TransportResult {
        ambient_check()?;
        if payload
            .as_ref()
            .is_some_and(|body| body.len() > self.limits.max_request_bytes)
        {
            return Err(GuardedOtlpError::RequestTooLarge);
        }
        let deadline = Instant::now()
            .checked_add(self.limits.total_timeout)
            .ok_or(GuardedOtlpError::InvalidConfiguration)?;
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let guard = self
                .sender
                .lock()
                .map_err(|_| GuardedOtlpError::WorkerUnavailable)?;
            let sender = guard.as_ref().ok_or(GuardedOtlpError::Closed)?;
            sender
                .try_send(Job {
                    payload,
                    deadline,
                    response: tx,
                })
                .map_err(|error| match error {
                    TrySendError::Full(_) => GuardedOtlpError::Busy,
                    TrySendError::Disconnected(_) => GuardedOtlpError::Closed,
                })?;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(GuardedOtlpError::Timeout);
        }
        rx.recv_timeout(remaining).map_err(|error| match error {
            mpsc::RecvTimeoutError::Timeout => GuardedOtlpError::Timeout,
            mpsc::RecvTimeoutError::Disconnected => GuardedOtlpError::WorkerUnavailable,
        })?
    }

    fn export(&self, message: impl Message) -> OTelSdkResult {
        if message.encoded_len() > self.limits.max_request_bytes {
            return Err(self.sdk_error(GuardedOtlpError::RequestTooLarge));
        }
        self.submit(Some(message.encode_to_vec()))
            .map_err(|error| self.sdk_error(error))
    }

    fn sdk_error(&self, error: GuardedOtlpError) -> OTelSdkError {
        match error {
            GuardedOtlpError::Closed => OTelSdkError::AlreadyShutdown,
            GuardedOtlpError::Timeout => OTelSdkError::Timeout(self.limits.total_timeout),
            _ => OTelSdkError::InternalFailure(error.to_string()),
        }
    }

    fn shutdown(&self, timeout: Duration) -> OTelSdkResult {
        {
            let mut guard = self
                .sender
                .lock()
                .map_err(|_| self.sdk_error(GuardedOtlpError::WorkerUnavailable))?;
            if guard.take().is_none() {
                return Err(OTelSdkError::AlreadyShutdown);
            }
        }
        // Closing the only sender drains bounded already-admitted jobs. On
        // timeout, report uncertainty; do not retry or claim a durable result.
        let timeout = timeout.min(MAX_TIMEOUT.saturating_mul(2));
        let done = self
            .done
            .lock()
            .map_err(|_| self.sdk_error(GuardedOtlpError::WorkerUnavailable))?;
        done.recv_timeout(timeout).map_err(|error| match error {
            mpsc::RecvTimeoutError::Timeout => OTelSdkError::Timeout(timeout),
            mpsc::RecvTimeoutError::Disconnected => {
                self.sdk_error(GuardedOtlpError::WorkerUnavailable)
            }
        })
    }
}

/// A log exporter bound to the configured origin's exact `/v1/logs` path.
/// Intended for the private typed invocation sink's off-request-path worker.
pub struct GuardedLogExporter {
    transport: Transport,
    resource: ResourceAttributesWithSchema,
}

impl fmt::Debug for GuardedLogExporter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuardedLogExporter(<explicit guarded transport>)")
    }
}

impl LogExporter for GuardedLogExporter {
    async fn export(&self, batch: LogBatch<'_>) -> OTelSdkResult {
        let request = ExportLogsServiceRequest {
            resource_logs: group_logs_by_resource_and_scope(&batch, &self.resource),
        };
        self.transport.export(request)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.resource = resource.into();
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.transport.shutdown(timeout)
    }
}

/// A metric exporter bound to the configured origin's exact `/v1/metrics` path.
pub struct GuardedMetricExporter {
    transport: Transport,
    temporality: Temporality,
}

impl fmt::Debug for GuardedMetricExporter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuardedMetricExporter(<explicit guarded transport>)")
    }
}

impl PushMetricExporter for GuardedMetricExporter {
    async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
        let request: ExportMetricsServiceRequest = metrics.into();
        self.transport.export(request)
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.transport
            .submit(None)
            .map_err(|error| self.transport.sdk_error(error))
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.transport.shutdown(timeout)
    }

    fn temporality(&self) -> Temporality {
        self.temporality
    }
}

/// Explicit caller-owned native SDK exporters. No global SDK registration.
pub struct GuardedOtlpExporters {
    pub logs: GuardedLogExporter,
    pub metrics: GuardedMetricExporter,
}

impl fmt::Debug for GuardedOtlpExporters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuardedOtlpExporters(<explicit guarded transports>)")
    }
}

impl GuardedOtlpExporters {
    /// Build using only an explicitly approved HTTPS origin, one dedicated
    /// trust certificate, and caller-owned combined PEM client cert/key.
    /// No files or credentials are chosen by this API. No TLS verification
    /// settings are configurable. Construct and use off the request path;
    /// export/flush are bounded synchronous operations within SDK workers.
    ///
    /// The caller still owns producer identity enrollment, typed privacy
    /// admission, and durable receipt/deduplication semantics. SDK-to-proto
    /// conversion starts from caller-owned in-memory telemetry; the encoded
    /// request bound is not a general bound on that pre-existing model.
    pub fn new(
        https_origin: &str,
        trust_ca_pem: &[u8],
        client_identity_pem: &[u8],
        limits: GuardedOtlpLimits,
        temporality: Temporality,
    ) -> Result<Self, GuardedOtlpError> {
        ambient_check()?;
        let limits = limits.validate()?;
        let origin = origin_url(https_origin)?;
        if !matches!(temporality, Temporality::Cumulative | Temporality::Delta) {
            return Err(GuardedOtlpError::InvalidConfiguration);
        }
        if !(1..=MAX_PEM_BYTES).contains(&trust_ca_pem.len())
            || !(1..=MAX_PEM_BYTES).contains(&client_identity_pem.len())
        {
            return Err(GuardedOtlpError::InvalidCredentials);
        }
        let mut roots = Certificate::from_pem_bundle(trust_ca_pem)
            .map_err(|_| GuardedOtlpError::InvalidCredentials)?;
        if roots.len() != 1 {
            return Err(GuardedOtlpError::InvalidCredentials);
        }
        let ca = roots.pop().ok_or(GuardedOtlpError::InvalidCredentials)?;
        let identity = Identity::from_pem(client_identity_pem)
            .map_err(|_| GuardedOtlpError::InvalidCredentials)?;
        let logs = GuardedLogExporter {
            transport: Transport::new(&origin, Signal::Logs, ca.clone(), identity.clone(), limits)?,
            resource: ResourceAttributesWithSchema::default(),
        };
        let metrics = GuardedMetricExporter {
            transport: Transport::new(&origin, Signal::Metrics, ca, identity, limits)?,
            temporality,
        };
        Ok(Self { logs, metrics })
    }
}

#[cfg(test)]
mod tests;
