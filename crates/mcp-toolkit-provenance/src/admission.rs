//! Startup proof policy validation, artifact handling, and evaluation.
//!
//! Evaluation results describe evidence checks and do not enforce caller startup behavior.

use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::provenance::{
    evaluate_stamp_freshness, is_unknown, system_time_to_unix_ms, CapturedRuntimeProvenance,
    RuntimeProvenance, StampFreshness, StampTimestamp,
};

pub const CODE_DISABLED: &str = "admission.disabled";
pub const CODE_OVERRIDE: &str = "admission.override.active";
pub const CODE_OVERRIDE_EXPIRED: &str = "admission.override.expired";
pub const CODE_MISSING: &str = "admission.gate.missing";
pub const CODE_EXPIRED: &str = "admission.gate.expired";
pub const CODE_STATUS_INVALID: &str = "admission.gate.status_invalid";
pub const CODE_COMPONENT_MISMATCH: &str = "admission.gate.component_mismatch";
pub const CODE_LEVEL_MISMATCH: &str = "admission.gate.level_mismatch";
pub const CODE_BUILD_MISMATCH: &str = "admission.gate.build_mismatch";
pub const CODE_SOURCE_MISMATCH: &str = "admission.gate.source_mismatch";
pub const CODE_MANIFEST_MISMATCH: &str = "admission.gate.manifest_mismatch";
pub const CODE_TIMESTAMP_INVALID: &str = "admission.gate.timestamp_invalid";
pub const CODE_PROVENANCE_UNAVAILABLE: &str = "admission.runtime.provenance_unavailable";
pub const CODE_EXPECTED_MANIFEST_UNAVAILABLE: &str = "admission.expected_manifest.unavailable";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Selects how an incomplete or invalid startup proof is handled.
pub enum StartupAdmissionMode {
    Off,
    Warn,
    Strict,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Names a supported test-gate strength.
pub enum TestGateLevel {
    Fast,
    Standard,
}

impl TestGateLevel {
    /// Returns the stable serialized name for this gate level.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Standard => "standard",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
/// Describes a time-bounded operator bypass.
pub struct AdmissionBypass {
    pub reason: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Holds startup gate policy and the trusted expected manifest digest.
pub struct StartupAdmissionPolicy {
    pub mode: StartupAdmissionMode,
    pub required_level: TestGateLevel,
    pub gate_path: PathBuf,
    pub production_mode: bool,
    pub allow_production_bypass: bool,
    pub bypass: Option<AdmissionBypass>,
    /// Digest supplied by trusted caller configuration, independently of the gate artifact.
    pub expected_command_manifest_digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Reports the evaluator's result without asserting caller startup behavior.
pub enum AdmissionOutcome {
    Disabled,
    Bypassed,
    Passed,
    Warning,
    Rejected,
}

impl AdmissionOutcome {
    /// Returns the stable serialized name for this outcome.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Bypassed => "bypassed",
            Self::Passed => "passed",
            Self::Warning => "warn",
            Self::Rejected => "rejected",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
/// Describes one startup-admission evaluation.
pub struct AdmissionEvaluation {
    pub outcome: AdmissionOutcome,
    pub required_level: TestGateLevel,
    pub gate_path: PathBuf,
    pub reason_code: Option<String>,
    pub detail: String,
    pub override_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
/// Represents a versioned passing test-gate proof artifact.
pub struct GateArtifactV1 {
    pub schema_version: u32,
    pub component: String,
    pub gate_level: String,
    pub status: String,
    pub build_identity: String,
    pub source_fingerprint: String,
    pub command_manifest_digest: String,
    pub expires_at: String,
}

impl GateArtifactV1 {
    /// Creates a passing artifact bound to the supplied running build and digest.
    pub fn passing(
        runtime: &RuntimeProvenance,
        level: TestGateLevel,
        command_manifest_digest: impl Into<String>,
        expires_at: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: 1,
            component: runtime.build.component.clone(),
            gate_level: level.as_str().to_string(),
            status: "pass".to_string(),
            build_identity: runtime.build.build_identity.clone(),
            source_fingerprint: runtime.build.source_fingerprint.clone(),
            command_manifest_digest: command_manifest_digest.into(),
            expires_at: expires_at.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Reports invalid local admission policy configuration.
pub enum AdmissionPolicyError {
    ProductionModeCannotDisableAdmission,
    BypassReasonRequired,
    BypassExpiryInvalid,
    ProductionBypassNotAllowed,
}

impl fmt::Display for AdmissionPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProductionModeCannotDisableAdmission => {
                write!(f, "startup admission cannot be disabled in production mode")
            }
            Self::BypassReasonRequired => write!(f, "startup admission bypass requires a reason"),
            Self::BypassExpiryInvalid => {
                write!(
                    f,
                    "startup admission bypass requires a valid RFC3339 expires_at"
                )
            }
            Self::ProductionBypassNotAllowed => {
                write!(
                    f,
                    "startup admission bypass is not allowed in production mode"
                )
            }
        }
    }
}

impl std::error::Error for AdmissionPolicyError {}

impl StartupAdmissionPolicy {
    /// Validates bypass and production policy constraints.
    ///
    /// # Errors
    /// Returns an error for empty bypass reasons, invalid expiries, or forbidden production settings.
    pub fn validate(&self) -> Result<(), AdmissionPolicyError> {
        if self.production_mode && matches!(self.mode, StartupAdmissionMode::Off) {
            return Err(AdmissionPolicyError::ProductionModeCannotDisableAdmission);
        }
        if let Some(bypass) = &self.bypass {
            if bypass.reason.trim().is_empty() {
                return Err(AdmissionPolicyError::BypassReasonRequired);
            }
            if OffsetDateTime::parse(&bypass.expires_at, &Rfc3339).is_err() {
                return Err(AdmissionPolicyError::BypassExpiryInvalid);
            }
            if self.production_mode && !self.allow_production_bypass {
                return Err(AdmissionPolicyError::ProductionBypassNotAllowed);
            }
        }
        Ok(())
    }
}

/// Evaluates proof evidence against policy and the independently supplied trusted digest.
///
/// # Errors
/// Returns an error when the policy itself is invalid. Evidence failures are returned as outcomes.
///
/// # Security
/// The artifact is not treated as the source of trust for the expected manifest digest.
/// Callers must restrict the gate path and file permissions to the deployment trust boundary.
///
/// A decoded or caller-built report cannot be supplied as loaded-image evidence:
///
/// ```compile_fail
/// use mcp_toolkit_provenance::{
///     evaluate_startup_admission, RuntimeProvenance, StartupAdmissionPolicy,
/// };
/// let policy: StartupAdmissionPolicy = todo!();
/// let report: RuntimeProvenance = todo!();
/// let _ = evaluate_startup_admission(&policy, &report);
/// ```
pub fn evaluate_startup_admission(
    policy: &StartupAdmissionPolicy,
    captured: &CapturedRuntimeProvenance,
) -> Result<AdmissionEvaluation, AdmissionPolicyError> {
    policy.validate()?;

    if matches!(policy.mode, StartupAdmissionMode::Off) {
        return Ok(AdmissionEvaluation {
            outcome: AdmissionOutcome::Disabled,
            required_level: policy.required_level,
            gate_path: policy.gate_path.clone(),
            reason_code: Some(CODE_DISABLED.to_string()),
            detail: "startup admission disabled by policy".to_string(),
            override_active: false,
        });
    }

    let now = OffsetDateTime::now_utc();
    let mut expired_bypass = false;
    if let Some(bypass) = &policy.bypass {
        let expires_at = OffsetDateTime::parse(&bypass.expires_at, &Rfc3339)
            .map_err(|_| AdmissionPolicyError::BypassExpiryInvalid)?;
        if now <= expires_at {
            return Ok(AdmissionEvaluation {
                outcome: AdmissionOutcome::Bypassed,
                required_level: policy.required_level,
                gate_path: policy.gate_path.clone(),
                reason_code: Some(CODE_OVERRIDE.to_string()),
                detail: format!(
                    "startup admission bypass active until {} (reason={})",
                    bypass.expires_at,
                    bounded_text(&bypass.reason, 180)
                ),
                override_active: true,
            });
        }
        expired_bypass = true;
    }

    let runtime = captured.runtime();
    let unavailable_fields = missing_required_provenance_fields(runtime);
    if !unavailable_fields.is_empty() {
        return Ok(warning_or_reject(
            policy,
            CODE_PROVENANCE_UNAVAILABLE,
            format!(
                "runtime provenance is incomplete; unavailable required fields: {}",
                unavailable_fields.join(", ")
            ),
        ));
    }

    let Some(expected_digest) = policy.expected_command_manifest_digest.as_deref() else {
        return Ok(warning_or_reject(
            policy,
            CODE_EXPECTED_MANIFEST_UNAVAILABLE,
            "trusted expected command-manifest digest is unavailable".to_string(),
        ));
    };
    if !valid_sha256_reference(expected_digest) {
        return Ok(warning_or_reject(
            policy,
            CODE_EXPECTED_MANIFEST_UNAVAILABLE,
            "trusted expected command-manifest digest is not valid sha256 syntax".to_string(),
        ));
    }

    // Open once so the freshness metadata and artifact contents come from the
    // same file, even if a caller replaces the path between operations.
    let mut gate_file = match fs::File::open(&policy.gate_path) {
        Ok(file) => file,
        Err(err) => {
            return Ok(warning_or_reject(
                policy,
                if expired_bypass {
                    CODE_OVERRIDE_EXPIRED
                } else {
                    CODE_MISSING
                },
                if expired_bypass {
                    format!("startup admission bypass expired and gate is unavailable: {err}")
                } else {
                    format!("required gate artifact missing or unreadable: {err}")
                },
            ));
        }
    };

    let gate_meta = match gate_file.metadata() {
        Ok(meta) => meta,
        Err(err) => {
            return Ok(warning_or_reject(
                policy,
                CODE_MISSING,
                format!("failed to inspect opened gate artifact: {err}"),
            ));
        }
    };

    let mut raw = String::new();
    match gate_file.read_to_string(&mut raw) {
        Ok(_) => {}
        Err(err) => {
            return Ok(warning_or_reject(
                policy,
                CODE_MISSING,
                format!("failed to read gate artifact: {err}"),
            ));
        }
    };
    let artifact = match serde_json::from_str::<GateArtifactV1>(&raw) {
        Ok(artifact) => artifact,
        Err(err) => {
            return Ok(warning_or_reject(
                policy,
                CODE_STATUS_INVALID,
                format!("invalid gate artifact JSON payload: {err}"),
            ));
        }
    };

    if artifact.schema_version != 1 {
        return Ok(warning_or_reject(
            policy,
            CODE_STATUS_INVALID,
            format!(
                "unsupported gate artifact schema_version {}; expected 1",
                artifact.schema_version
            ),
        ));
    }
    if artifact.component != runtime.build.component {
        return Ok(warning_or_reject(
            policy,
            CODE_COMPONENT_MISMATCH,
            format!(
                "gate component mismatch: expected {}, found {}",
                runtime.build.component, artifact.component
            ),
        ));
    }
    if artifact.gate_level != policy.required_level.as_str() {
        return Ok(warning_or_reject(
            policy,
            CODE_LEVEL_MISMATCH,
            format!(
                "gate level mismatch: expected {}, found {}",
                policy.required_level.as_str(),
                artifact.gate_level
            ),
        ));
    }
    if artifact.status != "pass" {
        return Ok(warning_or_reject(
            policy,
            CODE_STATUS_INVALID,
            format!("gate status is not pass: {}", artifact.status),
        ));
    }
    if artifact.build_identity != runtime.build.build_identity {
        return Ok(warning_or_reject(
            policy,
            CODE_BUILD_MISMATCH,
            format!(
                "gate build_identity mismatch: expected {}, found {}",
                runtime.build.build_identity, artifact.build_identity
            ),
        ));
    }
    if artifact.source_fingerprint != runtime.build.source_fingerprint {
        return Ok(warning_or_reject(
            policy,
            CODE_SOURCE_MISMATCH,
            format!(
                "gate source_fingerprint mismatch: expected {}, found {}",
                runtime.build.source_fingerprint, artifact.source_fingerprint
            ),
        ));
    }
    if !valid_sha256_reference(&artifact.command_manifest_digest) {
        return Ok(warning_or_reject(
            policy,
            CODE_MANIFEST_MISMATCH,
            "gate command_manifest_digest must be a non-empty sha256: reference".to_string(),
        ));
    }
    if artifact.command_manifest_digest != expected_digest {
        return Ok(warning_or_reject(
            policy,
            CODE_MANIFEST_MISMATCH,
            format!(
                "gate command_manifest_digest mismatch: expected {expected_digest}, found {}",
                artifact.command_manifest_digest
            ),
        ));
    }

    let expires_at = match OffsetDateTime::parse(&artifact.expires_at, &Rfc3339) {
        Ok(value) => value,
        Err(err) => {
            return Ok(warning_or_reject(
                policy,
                CODE_TIMESTAMP_INVALID,
                format!("gate expires_at is not valid RFC3339: {err}"),
            ));
        }
    };
    if now > expires_at {
        return Ok(warning_or_reject(
            policy,
            CODE_EXPIRED,
            format!("gate artifact expired at {}", artifact.expires_at),
        ));
    }

    // Preserve the existing reportable-time requirements and reason codes,
    // but do not compare their truncated millisecond display values.
    if captured.loaded_image_modified_unix_ms().is_none() {
        return Ok(warning_or_reject(
            policy,
            CODE_TIMESTAMP_INVALID,
            "loaded-image metadata evidence is unavailable".to_string(),
        ));
    }
    let stamp = gate_meta
        .modified()
        .ok()
        .filter(|modified| system_time_to_unix_ms(*modified).is_some())
        .map_or(StampTimestamp::Unknown, StampTimestamp::Known);
    match evaluate_stamp_freshness(captured, stamp) {
        StampFreshness::Fresh => {}
        StampFreshness::Stale => {
            return Ok(warning_or_reject(
                policy,
                CODE_EXPIRED,
                "required gate artifact is older than the running binary".to_string(),
            ));
        }
        StampFreshness::UnknownStamp => {
            return Ok(warning_or_reject(
                policy,
                CODE_TIMESTAMP_INVALID,
                "gate artifact modification time is unavailable".to_string(),
            ));
        }
        StampFreshness::UnavailableLoadedImage => {
            return Ok(warning_or_reject(
                policy,
                CODE_TIMESTAMP_INVALID,
                "loaded-image metadata evidence is unavailable".to_string(),
            ));
        }
    }

    Ok(AdmissionEvaluation {
        outcome: AdmissionOutcome::Passed,
        required_level: policy.required_level,
        gate_path: policy.gate_path.clone(),
        reason_code: None,
        detail: "startup admission checks passed".to_string(),
        override_active: false,
    })
}

/// Writes a gate artifact through a temporary sibling file.
///
/// # Errors
/// Returns a message describing directory creation, serialization, write, or rename failures.
///
/// # Security
/// Callers must restrict the destination path and permissions to their deployment trust boundary.
pub fn write_gate_artifact(path: &Path, artifact: &GateArtifactV1) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create gate artifact directory {}: {err}",
                parent.display()
            )
        })?;
    }
    let payload = serde_json::to_vec_pretty(artifact)
        .map_err(|err| format!("failed to serialize gate artifact: {err}"))?;
    let temp = path.with_extension("tmp");
    fs::write(&temp, payload)
        .map_err(|err| format!("failed to write gate artifact {}: {err}", temp.display()))?;
    fs::rename(&temp, path).map_err(|err| {
        format!(
            "failed to move gate artifact {} into {}: {err}",
            temp.display(),
            path.display()
        )
    })
}

fn warning_or_reject(
    policy: &StartupAdmissionPolicy,
    reason_code: &str,
    detail: String,
) -> AdmissionEvaluation {
    let outcome = match policy.mode {
        StartupAdmissionMode::Strict => AdmissionOutcome::Rejected,
        StartupAdmissionMode::Warn => AdmissionOutcome::Warning,
        StartupAdmissionMode::Off => AdmissionOutcome::Disabled,
    };
    AdmissionEvaluation {
        outcome,
        required_level: policy.required_level,
        gate_path: policy.gate_path.clone(),
        reason_code: Some(reason_code.to_string()),
        detail,
        override_active: false,
    }
}

fn valid_sha256_reference(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn missing_required_provenance_fields(runtime: &RuntimeProvenance) -> Vec<&'static str> {
    let mut missing = Vec::new();
    for (field, value) in [
        ("component", runtime.build.component.as_str()),
        ("server_version", runtime.build.server_version.as_str()),
        ("revision", runtime.build.source.revision.as_str()),
        ("reference", runtime.build.source.reference.as_str()),
        ("build_identity", runtime.build.build_identity.as_str()),
        (
            "source_fingerprint",
            runtime.build.source_fingerprint.as_str(),
        ),
        (
            "rustc_version",
            runtime.build.build_metadata.rustc_version.as_str(),
        ),
        ("executable_path", runtime.process.executable_path.as_str()),
    ] {
        if is_unknown(value) {
            missing.push(field);
        }
    }
    if runtime.build.source.dirty.is_none() {
        missing.push("dirty");
    }
    if runtime.process.pid == 0 {
        missing.push("pid");
    }
    if runtime.binary.file_size_bytes.is_none() {
        missing.push("binary_size_bytes");
    }
    if runtime.binary.modified_unix_ms.is_none() {
        missing.push("binary_modified_unix_ms");
    }
    missing
}

fn bounded_text(value: &str, max_chars: usize) -> String {
    let compact = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.chars().count() <= max_chars {
        return compact;
    }
    let keep = max_chars.saturating_sub(3);
    let mut out: String = compact.chars().take(keep).collect();
    out.push_str("...");
    out
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, UNIX_EPOCH};

    use time::Duration as TimeDuration;

    use super::*;
    use crate::provenance::{
        capture_current_runtime_provenance, BuildProvenance, BuildProvenanceInput, UNKNOWN_VALUE,
    };

    fn temp_path(directory: &tempfile::TempDir, prefix: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        directory
            .path()
            .join(format!("mcp-toolkit-{prefix}-{nonce}"))
    }

    fn runtime_for() -> CapturedRuntimeProvenance {
        let build = BuildProvenance::from_input(BuildProvenanceInput {
            component: "example-mcp",
            server_version: "1.0.0",
            revision: Some("abc123"),
            reference: Some("main"),
            dirty: Some(false),
            profile: Some("release"),
            target: Some("x86_64-unknown-linux-gnu"),
            rustc_version: Some("rustc test"),
            source_date_epoch: None,
            build_identity_override: None,
        });
        capture_current_runtime_provenance(build).expect("capture current executable")
    }

    fn strict_policy(gate_path: PathBuf) -> StartupAdmissionPolicy {
        StartupAdmissionPolicy {
            mode: StartupAdmissionMode::Strict,
            required_level: TestGateLevel::Fast,
            gate_path,
            production_mode: false,
            allow_production_bypass: false,
            bypass: None,
            expected_command_manifest_digest: Some(format!("sha256:{}", "a".repeat(64))),
        }
    }

    struct TestChild(std::process::Child);

    impl Drop for TestChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn strict_mode_rejects_missing_gate() {
        let fixture_dir = tempfile::tempdir().expect("create isolated fixture directory");
        let runtime = runtime_for();
        let gate_path = temp_path(&fixture_dir, "missing-gate");
        let evaluation =
            evaluate_startup_admission(&strict_policy(gate_path), &runtime).expect("valid policy");
        assert_eq!(evaluation.outcome, AdmissionOutcome::Rejected);
        assert_eq!(evaluation.reason_code.as_deref(), Some(CODE_MISSING));
    }

    #[test]
    fn every_required_provenance_field_blocks_strict_and_warns_in_warn_mode() {
        let fixture_dir = tempfile::tempdir().expect("create isolated fixture directory");
        let fields = [
            "component",
            "server_version",
            "revision",
            "reference",
            "dirty",
            "build_identity",
            "source_fingerprint",
            "rustc_version",
            "pid",
            "executable_path",
            "binary_size_bytes",
            "binary_modified_unix_ms",
        ];
        for field in fields {
            let mut captured = runtime_for();
            {
                let runtime = captured.runtime_mut_for_test();
                match field {
                    "component" => runtime.build.component = UNKNOWN_VALUE.to_string(),
                    "server_version" => runtime.build.server_version = UNKNOWN_VALUE.to_string(),
                    "revision" => runtime.build.source.revision = UNKNOWN_VALUE.to_string(),
                    "reference" => runtime.build.source.reference = UNKNOWN_VALUE.to_string(),
                    "dirty" => runtime.build.source.dirty = None,
                    "build_identity" => runtime.build.build_identity = UNKNOWN_VALUE.to_string(),
                    "source_fingerprint" => {
                        runtime.build.source_fingerprint = UNKNOWN_VALUE.to_string()
                    }
                    "rustc_version" => {
                        runtime.build.build_metadata.rustc_version = UNKNOWN_VALUE.to_string()
                    }
                    "pid" => runtime.process.pid = 0,
                    "executable_path" => {
                        runtime.process.executable_path = UNKNOWN_VALUE.to_string()
                    }
                    "binary_size_bytes" => runtime.binary.file_size_bytes = None,
                    "binary_modified_unix_ms" => runtime.binary.modified_unix_ms = None,
                    _ => unreachable!("test field is listed above"),
                }
            }
            for (mode, expected) in [
                (StartupAdmissionMode::Strict, AdmissionOutcome::Rejected),
                (StartupAdmissionMode::Warn, AdmissionOutcome::Warning),
            ] {
                let mut policy = strict_policy(temp_path(&fixture_dir, "gate"));
                policy.mode = mode;
                let evaluation =
                    evaluate_startup_admission(&policy, &captured).expect("valid policy");
                assert_eq!(
                    evaluation.outcome, expected,
                    "field {field} in {mode:?} mode"
                );
                assert_eq!(
                    evaluation.reason_code.as_deref(),
                    Some(CODE_PROVENANCE_UNAVAILABLE)
                );
                assert!(
                    evaluation.detail.contains(field),
                    "field {field} should be identified"
                );
            }
        }
    }

    #[test]
    fn strict_mode_accepts_gate_bound_to_running_build() {
        let fixture_dir = tempfile::tempdir().expect("create isolated fixture directory");
        let runtime = runtime_for();
        let gate_path = temp_path(&fixture_dir, "gate");
        let expires_at = (OffsetDateTime::now_utc() + TimeDuration::hours(1))
            .format(&Rfc3339)
            .expect("format expiry");
        let artifact = GateArtifactV1::passing(
            runtime.runtime(),
            TestGateLevel::Fast,
            format!("sha256:{}", "a".repeat(64)),
            expires_at,
        );
        write_gate_artifact(&gate_path, &artifact).expect("write gate");

        #[cfg(target_os = "linux")]
        {
            let loaded_image_modified = runtime
                .loaded_image_modified_for_test()
                .expect("Linux loaded-image metadata");
            fs::OpenOptions::new()
                .write(true)
                .open(&gate_path)
                .expect("open gate for timestamp setup")
                .set_times(fs::FileTimes::new().set_modified(loaded_image_modified))
                .expect("set gate equal to loaded-image time");
        }

        let evaluation = evaluate_startup_admission(&strict_policy(gate_path.clone()), &runtime)
            .expect("valid policy");
        #[cfg(target_os = "linux")]
        assert_eq!(evaluation.outcome, AdmissionOutcome::Passed);
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(evaluation.outcome, AdmissionOutcome::Rejected);
            assert_eq!(
                evaluation.reason_code.as_deref(),
                Some(CODE_PROVENANCE_UNAVAILABLE)
            );
        }
        let _ = fs::remove_file(gate_path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gate_freshness_distinguishes_times_in_the_same_report_millisecond() {
        let fixture_dir = tempfile::tempdir().expect("create isolated fixture directory");
        let mut runtime = runtime_for();
        let report_millisecond = UNIX_EPOCH + Duration::from_millis(10);
        let loaded = report_millisecond + Duration::from_micros(800);
        runtime.set_loaded_image_modified_for_test(loaded);
        let gate_path = temp_path(&fixture_dir, "submillisecond-gate");
        let expires_at = (OffsetDateTime::now_utc() + TimeDuration::hours(1))
            .format(&Rfc3339)
            .expect("format expiry");
        let artifact = GateArtifactV1::passing(
            runtime.runtime(),
            TestGateLevel::Fast,
            format!("sha256:{}", "a".repeat(64)),
            expires_at,
        );
        write_gate_artifact(&gate_path, &artifact).expect("write gate");
        let file = fs::OpenOptions::new()
            .write(true)
            .open(&gate_path)
            .expect("open gate for timestamp setup");
        for (micros, outcome, reason) in [
            (700, AdmissionOutcome::Rejected, Some(CODE_EXPIRED)),
            (800, AdmissionOutcome::Passed, None),
            (900, AdmissionOutcome::Passed, None),
        ] {
            let modified = report_millisecond + Duration::from_micros(micros);
            file.set_times(fs::FileTimes::new().set_modified(modified))
                .expect("set gate timestamp");
            let measured = file
                .metadata()
                .expect("gate metadata")
                .modified()
                .expect("gate modified time");
            assert_eq!(measured, modified, "fixture needs sub-ms precision");
            assert_eq!(system_time_to_unix_ms(measured), Some(10));
            assert_eq!(runtime.runtime().binary.modified_unix_ms, Some(10));
            let evaluation =
                evaluate_startup_admission(&strict_policy(gate_path.clone()), &runtime)
                    .expect("valid policy");
            assert_eq!(evaluation.outcome, outcome);
            assert_eq!(evaluation.reason_code.as_deref(), reason);
        }

        // A measurement that cannot be represented in the existing report
        // contract remains an invalid timestamp, rather than merely stale.
        let pre_epoch = UNIX_EPOCH - Duration::from_micros(1);
        file.set_times(fs::FileTimes::new().set_modified(pre_epoch))
            .expect("set unreportable gate timestamp");
        assert_eq!(
            file.metadata()
                .expect("gate metadata")
                .modified()
                .expect("mtime"),
            pre_epoch
        );
        let evaluation =
            evaluate_startup_admission(&strict_policy(gate_path), &runtime).expect("valid policy");
        assert_eq!(evaluation.outcome, AdmissionOutcome::Rejected);
        assert_eq!(
            evaluation.reason_code.as_deref(),
            Some(CODE_TIMESTAMP_INVALID)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gate_older_than_loaded_image_is_rejected() {
        let fixture_dir = tempfile::tempdir().expect("create isolated fixture directory");
        let runtime = runtime_for();
        let loaded_image_ms = runtime
            .runtime()
            .binary
            .modified_unix_ms
            .expect("Linux loaded image metadata");
        let gate_path = temp_path(&fixture_dir, "older-gate");
        let expires_at = (OffsetDateTime::now_utc() + TimeDuration::hours(1))
            .format(&Rfc3339)
            .expect("format expiry");
        let artifact = GateArtifactV1::passing(
            runtime.runtime(),
            TestGateLevel::Fast,
            format!("sha256:{}", "a".repeat(64)),
            expires_at,
        );
        write_gate_artifact(&gate_path, &artifact).expect("write gate");
        let old_mtime = UNIX_EPOCH + Duration::from_millis(loaded_image_ms - 1_000);
        fs::OpenOptions::new()
            .write(true)
            .open(&gate_path)
            .expect("open gate for timestamp setup")
            .set_times(fs::FileTimes::new().set_modified(old_mtime))
            .expect("set gate timestamp");

        let evaluation =
            evaluate_startup_admission(&strict_policy(gate_path), &runtime).expect("valid policy");
        assert_eq!(evaluation.outcome, AdmissionOutcome::Rejected);
        assert_eq!(evaluation.reason_code.as_deref(), Some(CODE_EXPIRED));
        assert!(evaluation.detail.contains("older than the running binary"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_private_image_evidence_cannot_use_report_metadata_as_fallback() {
        let fixture_dir = tempfile::tempdir().expect("create isolated fixture directory");
        let mut runtime = runtime_for();
        let gate_path = temp_path(&fixture_dir, "valid-gate");
        let expires_at = (OffsetDateTime::now_utc() + TimeDuration::hours(1))
            .format(&Rfc3339)
            .expect("format expiry");
        let artifact = GateArtifactV1::passing(
            runtime.runtime(),
            TestGateLevel::Fast,
            format!("sha256:{}", "a".repeat(64)),
            expires_at,
        );
        write_gate_artifact(&gate_path, &artifact).expect("write gate");
        runtime.clear_loaded_image_for_test();

        let evaluation =
            evaluate_startup_admission(&strict_policy(gate_path), &runtime).expect("valid policy");
        assert_eq!(evaluation.outcome, AdmissionOutcome::Rejected);
        assert_eq!(
            evaluation.reason_code.as_deref(),
            Some(CODE_TIMESTAMP_INVALID)
        );
        assert!(evaluation.detail.contains("loaded-image metadata evidence"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn loaded_image_freshness_ignores_replaced_invocation_path() {
        const CHILD_ENV: &str = "MCP_TOOLKIT_LOADED_IMAGE_REPLACEMENT_CHILD";
        const CHILD_READY: &str = "mcp-toolkit-loaded-image-ready";

        if std::env::var_os(CHILD_ENV).is_some() {
            let expected_loaded_mtime = std::env::var("MCP_TOOLKIT_LOADED_IMAGE_MTIME")
                .expect("parent supplies loaded-image mtime")
                .parse::<u64>()
                .expect("valid loaded-image mtime");
            let fixture_dir = tempfile::tempdir().expect("create child-local gate fixture");
            let gate_path = temp_path(&fixture_dir, "loaded-image-gate");
            let initial_runtime = runtime_for();
            let loaded_image_ms = initial_runtime
                .runtime()
                .binary
                .modified_unix_ms
                .expect("Linux loaded-image metadata");
            let expires_at = (OffsetDateTime::now_utc() + TimeDuration::hours(1))
                .format(&Rfc3339)
                .expect("format expiry");
            let artifact = GateArtifactV1::passing(
                initial_runtime.runtime(),
                TestGateLevel::Fast,
                format!("sha256:{}", "a".repeat(64)),
                expires_at,
            );
            write_gate_artifact(&gate_path, &artifact).expect("write current-build gate");
            fs::OpenOptions::new()
                .write(true)
                .open(&gate_path)
                .expect("open gate for timestamp setup")
                .set_times(
                    fs::FileTimes::new()
                        .set_modified(UNIX_EPOCH + Duration::from_millis(loaded_image_ms - 1_000)),
                )
                .expect("set gate older than loaded image");

            std::io::stdout()
                .write_all(format!("{CHILD_READY}\n").as_bytes())
                .expect("report child readiness");
            std::io::stdout().flush().expect("flush child readiness");
            let mut release = [0_u8; 1];
            let mut stdin = std::io::stdin();
            assert!(
                !stdin.is_terminal(),
                "child mode requires the parent's release pipe"
            );
            stdin
                .read_exact(&mut release)
                .expect("wait for parent path replacement");

            let runtime = runtime_for();
            assert_eq!(
                runtime.runtime().binary.modified_unix_ms,
                Some(expected_loaded_mtime),
                "capture follows the loaded image after its invocation path is replaced"
            );
            let policy = strict_policy(gate_path);
            let evaluation =
                evaluate_startup_admission(&policy, &runtime).expect("valid child policy");
            assert_eq!(evaluation.outcome, AdmissionOutcome::Rejected);
            assert_eq!(evaluation.reason_code.as_deref(), Some(CODE_EXPIRED));
            return;
        }

        let directory = tempfile::tempdir().expect("create isolated executable fixture");
        let invoked_path = directory.path().join("invoked-test-binary");
        let saved_path = directory.path().join("saved-test-binary");
        fs::copy("/proc/self/exe", &invoked_path).expect("copy current test executable");
        let loaded_image_ms = fs::metadata(&invoked_path)
            .expect("read copied executable metadata")
            .modified()
            .ok()
            .and_then(crate::provenance::system_time_to_unix_ms)
            .expect("Linux loaded-image metadata");

        let mut child = TestChild(
            Command::new(&invoked_path)
                .arg("--exact")
                .arg("admission::tests::loaded_image_freshness_ignores_replaced_invocation_path")
                .arg("--nocapture")
                .env(CHILD_ENV, "1")
                .env(
                    "MCP_TOOLKIT_LOADED_IMAGE_MTIME",
                    loaded_image_ms.to_string(),
                )
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("start child through copied test executable"),
        );
        let stdout = child.0.stdout.take().expect("capture child stdout");
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let ready_reader = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let mut reported_ready = false;
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        if !reported_ready {
                            let _ = ready_tx.send(false);
                        }
                        return;
                    }
                    Ok(_) if !reported_ready && line.trim_end() == CHILD_READY => {
                        reported_ready = true;
                        let _ = ready_tx.send(true);
                    }
                    Ok(_) => {}
                    Err(_) => {
                        if !reported_ready {
                            let _ = ready_tx.send(false);
                        }
                        return;
                    }
                }
            }
        });
        let ready = ready_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("child did not report readiness within the deadline");
        assert!(ready, "child exited before the capture barrier");

        fs::rename(&invoked_path, &saved_path).expect("remove invoked pathname");
        fs::write(&invoked_path, b"older-mtime decoy").expect("install path decoy");
        fs::OpenOptions::new()
            .write(true)
            .open(&invoked_path)
            .expect("open decoy for timestamp setup")
            .set_times(
                fs::FileTimes::new()
                    .set_modified(UNIX_EPOCH + Duration::from_millis(loaded_image_ms - 2_000)),
            )
            .expect("set decoy older than gate");
        child
            .0
            .stdin
            .as_mut()
            .expect("child stdin is piped")
            .write_all(b"1")
            .expect("release child capture");
        child
            .0
            .stdin
            .as_mut()
            .expect("child stdin is piped")
            .flush()
            .expect("flush child release");

        let status = child.0.wait().expect("wait for child capture result");
        ready_reader
            .join()
            .expect("child output reader should finish");
        assert!(
            status.success(),
            "child rejected or accepted unexpected evidence"
        );
    }

    #[test]
    fn gate_bound_to_different_build_is_rejected() {
        let fixture_dir = tempfile::tempdir().expect("create isolated fixture directory");
        let runtime = runtime_for();
        std::thread::sleep(Duration::from_millis(25));
        let gate_path = temp_path(&fixture_dir, "gate");
        let expires_at = (OffsetDateTime::now_utc() + TimeDuration::hours(1))
            .format(&Rfc3339)
            .expect("format expiry");
        let mut artifact = GateArtifactV1::passing(
            runtime.runtime(),
            TestGateLevel::Fast,
            format!("sha256:{}", "a".repeat(64)),
            expires_at,
        );
        artifact.build_identity = "other-mcp@1.0.0+deadbeef".to_string();
        write_gate_artifact(&gate_path, &artifact).expect("write gate");

        let evaluation = evaluate_startup_admission(&strict_policy(gate_path.clone()), &runtime)
            .expect("valid policy");
        assert_eq!(evaluation.outcome, AdmissionOutcome::Rejected);
        assert_eq!(evaluation.reason_code.as_deref(), Some(CODE_BUILD_MISMATCH));
        let _ = fs::remove_file(gate_path);
    }

    #[test]
    fn expected_manifest_digest_is_required_and_compared_exactly() {
        let fixture_dir = tempfile::tempdir().expect("create isolated fixture directory");
        let runtime = runtime_for();
        let missing = temp_path(&fixture_dir, "missing-gate");
        let mut policy = strict_policy(missing);
        policy.expected_command_manifest_digest = None;
        let evaluation = evaluate_startup_admission(&policy, &runtime).expect("valid policy");
        assert_eq!(
            evaluation.reason_code.as_deref(),
            Some(CODE_EXPECTED_MANIFEST_UNAVAILABLE)
        );

        let gate_path = temp_path(&fixture_dir, "gate");
        let expires_at = (OffsetDateTime::now_utc() + TimeDuration::hours(1))
            .format(&Rfc3339)
            .expect("format expiry");
        let artifact = GateArtifactV1::passing(
            runtime.runtime(),
            TestGateLevel::Fast,
            format!("sha256:{}", "b".repeat(64)),
            expires_at,
        );
        write_gate_artifact(&gate_path, &artifact).expect("write gate");
        let mut policy = strict_policy(gate_path.clone());
        policy.expected_command_manifest_digest = Some(format!("sha256:{}", "a".repeat(64)));
        let evaluation = evaluate_startup_admission(&policy, &runtime).expect("valid policy");
        assert_eq!(
            evaluation.reason_code.as_deref(),
            Some(CODE_MANIFEST_MISMATCH)
        );
        let _ = fs::remove_file(gate_path);
    }

    #[test]
    fn malformed_gate_and_expected_digest_do_not_pass_strict_mode() {
        let fixture_dir = tempfile::tempdir().expect("create isolated fixture directory");
        let runtime = runtime_for();
        let gate_path = temp_path(&fixture_dir, "malformed-gate");
        fs::write(&gate_path, "not-json").expect("write malformed gate");
        let evaluation = evaluate_startup_admission(&strict_policy(gate_path.clone()), &runtime)
            .expect("valid policy");
        assert_eq!(evaluation.outcome, AdmissionOutcome::Rejected);
        assert_eq!(evaluation.reason_code.as_deref(), Some(CODE_STATUS_INVALID));
        let mut policy = strict_policy(gate_path.clone());
        policy.expected_command_manifest_digest = Some("sha256:not-a-digest".to_string());
        let evaluation = evaluate_startup_admission(&policy, &runtime).expect("valid policy");
        assert_eq!(
            evaluation.reason_code.as_deref(),
            Some(CODE_EXPECTED_MANIFEST_UNAVAILABLE)
        );
        let _ = fs::remove_file(gate_path);
    }

    #[test]
    fn production_controls_and_expired_bypass_are_enforced() {
        let fixture_dir = tempfile::tempdir().expect("create isolated fixture directory");
        let mut policy = strict_policy(temp_path(&fixture_dir, "gate"));
        policy.production_mode = true;
        policy.mode = StartupAdmissionMode::Off;
        assert_eq!(
            policy.validate(),
            Err(AdmissionPolicyError::ProductionModeCannotDisableAdmission)
        );
        policy.mode = StartupAdmissionMode::Strict;
        policy.bypass = Some(AdmissionBypass {
            reason: "expired maintenance window".to_string(),
            expires_at: (OffsetDateTime::now_utc() - TimeDuration::minutes(1))
                .format(&Rfc3339)
                .expect("format expiry"),
        });
        assert_eq!(
            policy.validate(),
            Err(AdmissionPolicyError::ProductionBypassNotAllowed)
        );
        policy.allow_production_bypass = true;
        assert_eq!(policy.validate(), Ok(()));

        let runtime = runtime_for();
        let evaluation = evaluate_startup_admission(&policy, &runtime).expect("valid policy");
        assert_eq!(evaluation.outcome, AdmissionOutcome::Rejected);
        assert_eq!(
            evaluation.reason_code.as_deref(),
            Some(CODE_OVERRIDE_EXPIRED)
        );

        let mut invalid = strict_policy(temp_path(&fixture_dir, "gate"));
        invalid.bypass = Some(AdmissionBypass {
            reason: "  ".to_string(),
            expires_at: "not-a-timestamp".to_string(),
        });
        assert_eq!(
            invalid.validate(),
            Err(AdmissionPolicyError::BypassReasonRequired)
        );
        invalid.bypass = Some(AdmissionBypass {
            reason: "maintenance".to_string(),
            expires_at: "not-a-timestamp".to_string(),
        });
        assert_eq!(
            invalid.validate(),
            Err(AdmissionPolicyError::BypassExpiryInvalid)
        );
    }

    #[test]
    fn active_break_glass_bypass_requires_expiry_and_reason() {
        let fixture_dir = tempfile::tempdir().expect("create isolated fixture directory");
        let policy = StartupAdmissionPolicy {
            mode: StartupAdmissionMode::Strict,
            required_level: TestGateLevel::Standard,
            gate_path: temp_path(&fixture_dir, "gate"),
            production_mode: false,
            allow_production_bypass: false,
            bypass: Some(AdmissionBypass {
                reason: "emergency repair".to_string(),
                expires_at: (OffsetDateTime::now_utc() + TimeDuration::minutes(5))
                    .format(&Rfc3339)
                    .expect("format bypass expiry"),
            }),
            expected_command_manifest_digest: Some(format!("sha256:{}", "a".repeat(64))),
        };
        let runtime = runtime_for();

        let evaluation = evaluate_startup_admission(&policy, &runtime).expect("valid policy");
        assert_eq!(evaluation.outcome, AdmissionOutcome::Bypassed);
        assert!(evaluation.override_active);
    }
}
