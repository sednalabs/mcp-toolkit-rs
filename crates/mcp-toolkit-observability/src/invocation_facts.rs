//! Versioned, payload-free invocation observations for application integration.
//!
//! This additive contract does not install a recorder, export network traffic,
//! infer identity, or replace the existing terminal tool-call diagnostic. The
//! caller owns the real logical and physical lifecycle boundaries.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use crate::{RequestCorrelationId, TransportMode};

/// Internal observation schema version (not an MCP protocol version).
pub const INVOCATION_FACT_VERSION: u8 = 1;
/// Maximum number of distinct configured tool metric labels per registry.
pub const MAX_REGISTERED_TOOL_LABELS: usize = 256;
const MAX_TOOL_LABEL_BYTES: usize = 48;
/// Label for every unregistered, invalid, or unclassified requested name.
pub const OTHER_TOOL_LABEL: &str = "_OTHER";

/// A trusted startup catalogue failed bounded label admission.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ToolLabelRegistryError {
    /// A name is empty, too long, reserved, or outside the identifier alphabet.
    InvalidName,
    /// The distinct-name cap would be exceeded.
    Capacity,
}

impl fmt::Display for ToolLabelRegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => f.write_str("invalid registered tool label"),
            Self::Capacity => f.write_str("registered tool label cap exceeded"),
        }
    }
}

impl std::error::Error for ToolLabelRegistryError {}

/// Immutable allowlist of registered tool metric labels.
///
/// Construct once from application-owned configuration, not request names.
/// The bound is per registry; applications own global catalogue lifetime and
/// server/registry cardinality. No unknown name is ever retained.
#[derive(Default)]
pub struct ToolLabelRegistry {
    names: BTreeSet<String>,
}

impl fmt::Debug for ToolLabelRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolLabelRegistry")
            .field("len", &self.names.len())
            .finish()
    }
}

impl ToolLabelRegistry {
    /// Admits exact registered names without normalization collisions.
    ///
    /// # Errors
    /// Returns a closed error if a configured name is invalid or the cap is exceeded.
    pub fn new<I, S>(names: I) -> Result<Self, ToolLabelRegistryError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut registry = Self::default();
        for name in names {
            let name = name.as_ref();
            if !valid_label(name) {
                return Err(ToolLabelRegistryError::InvalidName);
            }
            if registry.names.contains(name) {
                continue;
            }
            if registry.names.len() == MAX_REGISTERED_TOOL_LABELS {
                return Err(ToolLabelRegistryError::Capacity);
            }
            registry.names.insert(name.to_owned());
        }
        Ok(registry)
    }

    /// Resolves a requested name without retaining or returning unknown data.
    pub fn resolve(&self, requested: &str) -> RegisteredToolLabel {
        RegisteredToolLabel(
            self.names
                .get(requested)
                .cloned()
                .unwrap_or_else(|| OTHER_TOOL_LABEL.to_owned()),
        )
    }
}

fn valid_label(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_TOOL_LABEL_BYTES
        && name != OTHER_TOOL_LABEL
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
}

/// An admitted registered label or the single fallback bucket.
#[derive(Clone, Eq, PartialEq)]
pub struct RegisteredToolLabel(String);

impl RegisteredToolLabel {
    /// Returns the admitted telemetry label; never an unknown request value.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RegisteredToolLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RegisteredToolLabel")
            .field(&"<redacted>")
            .finish()
    }
}

/// Role observing this invocation, independent of the transport carrier.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum InvocationRole {
    Server,
    Client,
}

impl InvocationRole {
    /// Stable bounded role label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Client => "client",
        }
    }
}

/// Closed operation vocabulary. An unknown method is never copied.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum InvocationOperation {
    ToolCall,
    ToolsList,
    ToolsDiscover,
    CodeMode,
    Other,
}

impl InvocationOperation {
    /// Stable internal label, independent of draft semantic conventions.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ToolCall => "tool_call",
            Self::ToolsList => "tools_list",
            Self::ToolsDiscover => "tools_discover",
            Self::CodeMode => "code_mode",
            Self::Other => "other",
        }
    }
}

/// Observation outcome. Transport success is not necessarily tool success.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum InvocationOutcome {
    Success,
    ToolError,
    ProtocolError,
    Denied,
    TimedOut,
    Cancelled,
    DependencyError,
    InternalError,
    /// Response requests another input; not completed tool success.
    InputRequired,
    /// Work accepted for later completion; not completed tool success.
    Accepted,
}

/// Closed, bounded explanation for a failed invocation or physical attempt.
///
/// These values are safe for private log classification and are never metric
/// dimensions. Callers must not encode details in the reason.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum InvocationFailureReason {
    CurrentOwnerRequired,
    ProjectForbidden,
    InsufficientPrivilege,
    Unauthenticated,
    PermissionDenied,
    InvalidArguments,
    ClaimRejected,
    Throttled,
    DependencyUnavailable,
    InternalError,
    Unknown,
}

impl InvocationFailureReason {
    /// Returns a stable, bounded log label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CurrentOwnerRequired => "current_owner_required",
            Self::ProjectForbidden => "project_forbidden",
            Self::InsufficientPrivilege => "insufficient_privilege",
            Self::Unauthenticated => "unauthenticated",
            Self::PermissionDenied => "permission_denied",
            Self::InvalidArguments => "invalid_arguments",
            Self::ClaimRejected => "claim_rejected",
            Self::Throttled => "throttled",
            Self::DependencyUnavailable => "dependency_unavailable",
            Self::InternalError => "internal_error",
            Self::Unknown => "unknown",
        }
    }
}

/// A validated downstream HTTP failure code in the inclusive 400–599 range.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct HttpFailureStatus(u16);

/// Rejects HTTP codes outside the failure range accepted by invocation logs.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct InvalidHttpFailureStatus;

impl fmt::Display for InvalidHttpFailureStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HTTP failure status must be between 400 and 599")
    }
}

impl std::error::Error for InvalidHttpFailureStatus {}

impl HttpFailureStatus {
    /// Validates a downstream status before it can enter a fact.
    ///
    /// # Errors
    /// Returns `InvalidHttpFailureStatus` unless `status` is in 400..=599.
    pub const fn new(status: u16) -> Result<Self, InvalidHttpFailureStatus> {
        if status >= 400 && status <= 599 {
            Ok(Self(status))
        } else {
            Err(InvalidHttpFailureStatus)
        }
    }

    /// Returns the validated downstream HTTP status code.
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl InvocationOutcome {
    /// Stable bounded outcome label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::ToolError => "tool_error",
            Self::ProtocolError => "protocol_error",
            Self::Denied => "denied",
            Self::TimedOut => "timeout",
            Self::Cancelled => "cancelled",
            Self::DependencyError => "dependency_error",
            Self::InternalError => "internal_error",
            Self::InputRequired => "input_required",
            Self::Accepted => "accepted",
        }
    }
}

/// Cache observation is independent of the invocation outcome.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum CacheDisposition {
    NotObserved,
    Miss,
    Hit,
}

impl CacheDisposition {
    /// Stable bounded cache label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotObserved => "not_observed",
            Self::Miss => "miss",
            Self::Hit => "hit",
        }
    }
}

/// A caller-minted correlation context, not an identity or authority.
#[derive(Debug)]
pub struct InvocationContext {
    request_id: RequestCorrelationId,
    parent_id: Option<RequestCorrelationId>,
    role: InvocationRole,
    transport: TransportMode,
}

impl InvocationContext {
    /// Callers should mint the ID at their own trusted lifecycle boundary.
    /// Syntax validation of the ID alone does not authenticate its origin.
    pub fn new(
        request_id: RequestCorrelationId,
        role: InvocationRole,
        transport: TransportMode,
    ) -> Self {
        Self {
            request_id,
            parent_id: None,
            role,
            transport,
        }
    }

    /// Links a nested invocation to its caller-owned parent correlation.
    pub fn with_parent(mut self, parent_id: RequestCorrelationId) -> Self {
        self.parent_id = Some(parent_id);
        self
    }

    /// Returns the non-authoritative correlation ID (not a metric label).
    pub fn request_id(&self) -> &RequestCorrelationId {
        &self.request_id
    }

    /// Returns the optional parent correlation ID (not a metric label).
    pub fn parent_id(&self) -> Option<&RequestCorrelationId> {
        self.parent_id.as_ref()
    }

    /// Returns the observing role.
    pub const fn role(&self) -> InvocationRole {
        self.role
    }

    /// Returns the observed transport.
    pub const fn transport(&self) -> TransportMode {
        self.transport
    }
}

/// An open logical invocation. No event is emitted automatically on Drop.
#[derive(Debug)]
pub struct Invocation {
    context: InvocationContext,
    operation: InvocationOperation,
    tool: RegisteredToolLabel,
    attempts: AtomicU32,
}

impl Invocation {
    /// Starts a tool invocation using only a configured label or fallback.
    pub fn tool_call(
        context: InvocationContext,
        registry: &ToolLabelRegistry,
        requested_name: &str,
    ) -> Self {
        Self {
            context,
            operation: InvocationOperation::ToolCall,
            tool: registry.resolve(requested_name),
            attempts: AtomicU32::new(0),
        }
    }

    /// Starts an operation without a registered tool label.
    pub fn operation(context: InvocationContext, operation: InvocationOperation) -> Self {
        Self {
            context,
            operation,
            tool: RegisteredToolLabel(OTHER_TOOL_LABEL.to_owned()),
            attempts: AtomicU32::new(0),
        }
    }

    /// Starts one observed physical attempt, including retries. Concurrent
    /// attempts borrow the invocation; the logical token cannot be consumed
    /// while any attempt token or its borrowed fact is live.
    ///
    /// Returns None instead of wrapping the ordinal at saturation.
    pub fn start_attempt(&self) -> Option<InvocationAttempt<'_>> {
        let previous = self
            .attempts
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .ok()?;
        Some(InvocationAttempt {
            invocation: self,
            ordinal: previous + 1,
        })
    }

    /// Consumes the logical token to construct one fact. Explicit caller
    /// completion is required; dropped attempt tokens count only as started.
    pub fn finish(
        self,
        outcome: InvocationOutcome,
        cache: CacheDisposition,
        duration: Duration,
    ) -> InvocationFact {
        InvocationFact {
            context: self.context,
            operation: self.operation,
            tool: self.tool,
            attempts_started: self.attempts.into_inner(),
            outcome,
            cache,
            duration,
            failure: None,
        }
    }
}

/// Open physical attempt, borrowing the logical invocation.
#[derive(Debug)]
pub struct InvocationAttempt<'a> {
    invocation: &'a Invocation,
    ordinal: u32,
}

impl<'a> InvocationAttempt<'a> {
    /// Consumes this attempt token to construct its own terminal observation.
    pub fn finish(self, outcome: InvocationOutcome, duration: Duration) -> AttemptFact<'a> {
        AttemptFact {
            invocation: self.invocation,
            ordinal: self.ordinal,
            outcome,
            duration,
            failure: None,
        }
    }
}

/// Logical invocation fact. Not Clone: completion is explicit and consuming.
#[derive(Debug)]
pub struct InvocationFact {
    context: InvocationContext,
    operation: InvocationOperation,
    tool: RegisteredToolLabel,
    attempts_started: u32,
    outcome: InvocationOutcome,
    cache: CacheDisposition,
    duration: Duration,
    failure: Option<(InvocationFailureReason, Option<HttpFailureStatus>)>,
}

impl InvocationFact {
    /// Adds a failure classification and optional status to an unsuccessful outcome only.
    ///
    /// # Examples
    /// ```
    /// use std::time::Duration;
    /// use mcp_toolkit_observability::invocation_facts::{
    ///     CacheDisposition, HttpFailureStatus, Invocation, InvocationFailureReason,
    ///     InvocationOperation, InvocationOutcome,
    /// };
    /// # use mcp_toolkit_observability::invocation_facts::{InvocationContext, InvocationRole};
    /// # use mcp_toolkit_observability::{RequestCorrelationId, TransportMode};
    /// # let context = InvocationContext::new(RequestCorrelationId::parse("12345678-1234-4123-8123-123456789abc").unwrap(), InvocationRole::Client, TransportMode::StreamableHttp);
    /// let fact = Invocation::operation(context, InvocationOperation::Other)
    ///     .finish(InvocationOutcome::DependencyError, CacheDisposition::NotObserved, Duration::ZERO)
    ///     .with_failure(InvocationFailureReason::DependencyUnavailable, Some(HttpFailureStatus::new(503).unwrap()));
    /// assert_eq!(fact.outcome(), InvocationOutcome::DependencyError);
    /// ```
    pub fn with_failure(
        mut self,
        reason: InvocationFailureReason,
        http_status: Option<HttpFailureStatus>,
    ) -> Self {
        if !matches!(
            self.outcome,
            InvocationOutcome::Success
                | InvocationOutcome::Accepted
                | InvocationOutcome::InputRequired
        ) {
            self.failure = Some((reason, http_status));
        }
        self
    }

    /// Returns the optional closed failure classification and downstream status.
    pub const fn failure(&self) -> Option<(InvocationFailureReason, Option<HttpFailureStatus>)> {
        self.failure
    }
    /// Returns the correlation and role context.
    pub fn context(&self) -> &InvocationContext {
        &self.context
    }

    /// Returns the operation.
    pub const fn operation(&self) -> InvocationOperation {
        self.operation
    }

    /// Returns the bounded tool label.
    pub fn tool(&self) -> &RegisteredToolLabel {
        &self.tool
    }

    /// Returns the number of explicitly started attempts, not completions.
    pub const fn attempts_started(&self) -> u32 {
        self.attempts_started
    }

    /// Returns the outcome.
    pub const fn outcome(&self) -> InvocationOutcome {
        self.outcome
    }

    /// Returns the cache observation.
    pub const fn cache(&self) -> CacheDisposition {
        self.cache
    }

    /// Returns measured duration supplied by the lifecycle owner.
    pub const fn duration(&self) -> Duration {
        self.duration
    }

    /// Consumes the record and emits only bounded labels. No recorder is
    /// installed here. This is a different metric family from legacy helpers;
    /// do not add the families as if they were independent calls.
    pub fn record_metrics(self) {
        #[cfg(feature = "metrics-facade")]
        {
            let role = self.context.role.as_str();
            let transport = self.context.transport.as_str();
            let operation = self.operation.as_str();
            let outcome = self.outcome.as_str();
            let cache = self.cache.as_str();
            let tool = self.tool.0;
            metrics::counter!(
                "mcp_invocations_total",
                "role" => role, "transport" => transport, "operation" => operation,
                "tool" => tool.clone(), "outcome" => outcome, "cache" => cache
            )
            .increment(1);
            metrics::histogram!(
                "mcp_invocation_duration_seconds",
                "role" => role, "transport" => transport, "operation" => operation,
                "tool" => tool, "outcome" => outcome, "cache" => cache
            )
            .record(self.duration.as_secs_f64());
        }
        #[cfg(not(feature = "metrics-facade"))]
        let _ = self;
    }
}

/// Physical attempt fact, distinct from its logical invocation.
#[derive(Debug)]
pub struct AttemptFact<'a> {
    invocation: &'a Invocation,
    ordinal: u32,
    outcome: InvocationOutcome,
    duration: Duration,
    failure: Option<(InvocationFailureReason, Option<HttpFailureStatus>)>,
}

impl AttemptFact<'_> {
    /// Adds a failure classification and optional status to an unsuccessful outcome only.
    pub fn with_failure(
        mut self,
        reason: InvocationFailureReason,
        http_status: Option<HttpFailureStatus>,
    ) -> Self {
        if !matches!(
            self.outcome,
            InvocationOutcome::Success
                | InvocationOutcome::Accepted
                | InvocationOutcome::InputRequired
        ) {
            self.failure = Some((reason, http_status));
        }
        self
    }

    /// Returns the optional closed failure classification and downstream status.
    pub const fn failure(&self) -> Option<(InvocationFailureReason, Option<HttpFailureStatus>)> {
        self.failure
    }
    /// Returns the parent invocation context.
    pub fn context(&self) -> &InvocationContext {
        &self.invocation.context
    }

    /// Returns the operation.
    pub const fn operation(&self) -> InvocationOperation {
        self.invocation.operation
    }

    /// Returns the bounded tool label.
    pub fn tool(&self) -> &RegisteredToolLabel {
        &self.invocation.tool
    }

    /// Returns the one-based physical attempt ordinal (not a metric label).
    pub const fn ordinal(&self) -> u32 {
        self.ordinal
    }

    /// Returns the outcome.
    pub const fn outcome(&self) -> InvocationOutcome {
        self.outcome
    }

    /// Returns measured attempt duration.
    pub const fn duration(&self) -> Duration {
        self.duration
    }

    /// Consumes the record; emits only bounded labels, independent of logical
    /// invocation counts. With the metrics feature disabled this is a no-op.
    pub fn record_metrics(self) {
        #[cfg(feature = "metrics-facade")]
        {
            let role = self.context().role.as_str();
            let transport = self.context().transport.as_str();
            let operation = self.operation().as_str();
            let outcome = self.outcome.as_str();
            let tool = self.tool().0.clone();
            metrics::counter!(
                "mcp_invocation_attempts_total",
                "role" => role, "transport" => transport, "operation" => operation,
                "tool" => tool.clone(), "outcome" => outcome
            )
            .increment(1);
            metrics::histogram!(
                "mcp_invocation_attempt_duration_seconds",
                "role" => role, "transport" => transport, "operation" => operation,
                "tool" => tool, "outcome" => outcome
            )
            .record(self.duration.as_secs_f64());
        }
        #[cfg(not(feature = "metrics-facade"))]
        let _ = self;
    }
}

/// The actual measured stage of a descriptor byte count.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum DescriptorStage {
    /// UTF-8 bytes of the measured canonical representation.
    Canonical,
    /// Bytes in the measured transport representation.
    Wire,
    /// Bytes actually supplied by the model-side adapter.
    ModelPresented,
}

/// A numeric discovery observation; no schemas, content, or estimated tokens.
/// Separate stage observations must not be added as if independent traffic.
#[derive(Debug)]
pub struct DescriptorObservation {
    /// Actual stage measured by the caller.
    pub stage: DescriptorStage,
    /// Descriptor count in that stage.
    pub descriptors: u64,
    /// Byte count in that stage.
    pub bytes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> InvocationContext {
        InvocationContext::new(
            RequestCorrelationId::parse("12345678-1234-4123-8123-123456789abc").unwrap(),
            InvocationRole::Server,
            TransportMode::StreamableHttp,
        )
    }

    #[test]
    fn unregistered_names_never_escape_or_expand_the_catalogue() {
        let registry = ToolLabelRegistry::new(["registered/read", "registered/write"]).unwrap();
        for index in 0..10_000 {
            let input = format!("unknown-secret-{index}");
            let label = registry.resolve(&input);
            assert_eq!(label.as_str(), OTHER_TOOL_LABEL);
            assert!(!format!("{label:?}").contains(&input));
        }
        assert_eq!(registry.names.len(), 2);
        assert_eq!(
            registry.resolve("registered/read").as_str(),
            "registered/read"
        );
        assert_eq!(
            registry.resolve("registered/read\n").as_str(),
            OTHER_TOOL_LABEL
        );
        assert!(matches!(
            ToolLabelRegistry::new(["_OTHER"]),
            Err(ToolLabelRegistryError::InvalidName)
        ));
        assert!(matches!(
            ToolLabelRegistry::new((0..=MAX_REGISTERED_TOOL_LABELS).map(|i| format!("tool{i}"))),
            Err(ToolLabelRegistryError::Capacity)
        ));
    }

    #[test]
    fn failure_vocabulary_and_http_status_are_closed_and_bounded() {
        let reasons = [
            InvocationFailureReason::CurrentOwnerRequired,
            InvocationFailureReason::ProjectForbidden,
            InvocationFailureReason::InsufficientPrivilege,
            InvocationFailureReason::Unauthenticated,
            InvocationFailureReason::PermissionDenied,
            InvocationFailureReason::InvalidArguments,
            InvocationFailureReason::ClaimRejected,
            InvocationFailureReason::Throttled,
            InvocationFailureReason::DependencyUnavailable,
            InvocationFailureReason::InternalError,
            InvocationFailureReason::Unknown,
        ];
        assert_eq!(reasons[0].as_str(), "current_owner_required");
        assert_eq!(reasons[10].as_str(), "unknown");
        assert!(HttpFailureStatus::new(399).is_err());
        assert_eq!(HttpFailureStatus::new(400).unwrap().get(), 400);
        assert_eq!(HttpFailureStatus::new(599).unwrap().get(), 599);
        assert!(HttpFailureStatus::new(600).is_err());
    }

    #[test]
    fn retry_attempts_are_not_logical_invocations() {
        let registry = ToolLabelRegistry::new(["read"]).unwrap();
        let invocation = Invocation::tool_call(context(), &registry, "read");
        let one = invocation.start_attempt().unwrap();
        let two = invocation.start_attempt().unwrap();
        let one = one.finish(InvocationOutcome::DependencyError, Duration::from_millis(3));
        let two = two.finish(InvocationOutcome::Success, Duration::from_millis(4));
        assert_eq!((one.ordinal(), two.ordinal()), (1, 2));
        assert_eq!(one.outcome(), InvocationOutcome::DependencyError);
        assert_eq!(two.outcome(), InvocationOutcome::Success);
        one.record_metrics();
        two.record_metrics();
        let fact = invocation.finish(
            InvocationOutcome::Success,
            CacheDisposition::Miss,
            Duration::from_millis(9),
        );
        assert_eq!(fact.attempts_started(), 2);
        assert_eq!(fact.outcome(), InvocationOutcome::Success);
        assert_eq!(fact.cache(), CacheDisposition::Miss);
        fact.record_metrics();
    }

    #[test]
    fn cache_deny_cancel_are_explicit_not_implicit_backend_success() {
        let registry = ToolLabelRegistry::new(["read"]).unwrap();
        for (outcome, cache) in [
            (InvocationOutcome::Success, CacheDisposition::Hit),
            (InvocationOutcome::Denied, CacheDisposition::NotObserved),
            (InvocationOutcome::Cancelled, CacheDisposition::NotObserved),
            (
                InvocationOutcome::InputRequired,
                CacheDisposition::NotObserved,
            ),
            (InvocationOutcome::Accepted, CacheDisposition::NotObserved),
            (InvocationOutcome::ToolError, CacheDisposition::Miss),
        ] {
            let fact = Invocation::tool_call(context(), &registry, "read").finish(
                outcome,
                cache,
                Duration::ZERO,
            );
            assert_eq!(fact.attempts_started(), 0);
            assert_eq!(fact.outcome(), outcome);
            assert_eq!(fact.cache(), cache);
            fact.record_metrics();
        }
    }

    #[test]
    fn nested_correlation_is_not_an_identity_or_label() {
        let parent = RequestCorrelationId::parse("12345678-1234-4123-8123-123456789abc").unwrap();
        let child = RequestCorrelationId::parse("22345678-1234-4123-8123-123456789abc").unwrap();
        let context = InvocationContext::new(child, InvocationRole::Client, TransportMode::Stdio)
            .with_parent(parent);
        let fact = Invocation::operation(context, InvocationOperation::CodeMode).finish(
            InvocationOutcome::Success,
            CacheDisposition::NotObserved,
            Duration::ZERO,
        );
        assert_eq!(fact.context().role(), InvocationRole::Client);
        assert_eq!(
            fact.context().parent_id().unwrap().as_str(),
            "12345678-1234-4123-8123-123456789abc"
        );
        assert!(!format!("{fact:?}").contains("12345678"));
        assert_eq!(fact.tool().as_str(), OTHER_TOOL_LABEL);
        fact.record_metrics();
    }

    #[test]
    fn descriptor_observation_separates_byte_stages() {
        let canonical = DescriptorObservation {
            stage: DescriptorStage::Canonical,
            descriptors: 2,
            bytes: 100,
        };
        let model = DescriptorObservation {
            stage: DescriptorStage::ModelPresented,
            descriptors: 1,
            bytes: 40,
        };
        assert_ne!(canonical.stage, model.stage);
        assert_eq!(canonical.bytes, 100);
        assert_eq!(model.bytes, 40);
    }
    #[cfg(feature = "metrics-facade")]
    #[test]
    fn emitted_metric_keys_exclude_correlations_and_unknown_names() {
        use metrics::{
            Counter, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit,
        };
        use std::sync::Mutex;

        #[derive(Default)]
        struct Capture(Mutex<Vec<Key>>);

        impl Recorder for Capture {
            fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
            fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
            fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

            fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
                self.0.lock().unwrap().push(key.clone());
                Counter::noop()
            }

            fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
                Gauge::noop()
            }

            fn register_histogram(&self, key: &Key, _: &Metadata<'_>) -> Histogram {
                self.0.lock().unwrap().push(key.clone());
                Histogram::noop()
            }
        }

        let capture = Capture::default();
        let registry = ToolLabelRegistry::new(["known"]).unwrap();
        metrics::with_local_recorder(&capture, || {
            let invocation = Invocation::tool_call(context(), &registry, "known");
            for outcome in [
                InvocationOutcome::DependencyError,
                InvocationOutcome::Success,
            ] {
                invocation
                    .start_attempt()
                    .unwrap()
                    .finish(outcome, Duration::ZERO)
                    .record_metrics();
            }
            invocation
                .finish(
                    InvocationOutcome::Success,
                    CacheDisposition::Miss,
                    Duration::ZERO,
                )
                .record_metrics();

            for index in 0..32 {
                Invocation::tool_call(context(), &registry, &format!("unknown-secret-{index}"))
                    .finish(
                        InvocationOutcome::Denied,
                        CacheDisposition::NotObserved,
                        Duration::ZERO,
                    )
                    .record_metrics();
            }
        });
        let keys = capture.0.into_inner().unwrap();
        assert_eq!(
            keys.iter()
                .filter(|key| key.name() == "mcp_invocations_total")
                .count(),
            33
        );
        assert_eq!(
            keys.iter()
                .filter(|key| key.name() == "mcp_invocation_attempts_total")
                .count(),
            2
        );
        assert_eq!(keys.len(), 70);
        for key in &keys {
            for label in key.labels() {
                assert!(matches!(
                    label.key(),
                    "role" | "transport" | "operation" | "tool" | "outcome" | "cache"
                ));
                assert!(!label.value().contains("unknown-secret"));
                assert!(!label.value().contains("12345678"));
                if label.key() == "tool" {
                    assert!(matches!(label.value(), "known" | OTHER_TOOL_LABEL));
                }
            }
        }
    }
}
