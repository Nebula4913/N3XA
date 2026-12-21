//! N3XA Declarative Detection & Safety Rule Engine (v1.0.1)
//!
//! Security & Engineering Guarantees:
//! - Strictly typed, declarative TOML schema (`schema_version = "1.0"`).
//! - Closed-set telemetry field and operator enumerations: ZERO arbitrary expressions,
//!   shell commands, or dynamic code execution (`eval`-free).
//! - Rejects duplicate IDs, malformed ranges, `NaN`/`Inf`, unsupported versions,
//!   excessive rule complexity (`> max_rules_allowed`), and attempts to disable,
//!   delete, or weaken mandatory `protected = true` infrastructure safety rules.
//! - Integrity verification: verifies SHA-256 against the release default digest
//!   or verifies a detached FIPS 204 ML-DSA-65 signature (`.sig.json`) against the
//!   trusted node keystore (`MerkleTreeLedger`).
//! - Thread-safe wait-free read snapshots (`Arc<RwLock<Arc<CompiledRuleSet>>>`)
//!   with atomic staging, validation, history archiving, and rollback.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ledger::MerkleTreeLedger;

pub const SUPPORTED_SCHEMA_VERSION: &str = "1.0";
pub const DEFAULT_RULES_SHA256: &str =
    "0460235fa050e51303db1b43d00214f7a0a1ddee88cf8ebf64c6645278fc2336";
pub const MAX_RULES_HARD_CAP: usize = 512;
pub const MAX_PATTERNS_PER_LIST: usize = 64;

/// Mandatory protected safety and safeguard IDs that cannot be removed,
/// disabled, or unmarked (`protected = false`) by any rule update.
pub const MANDATORY_PROTECTED_IDS: &[&str] = &[
    "SAFE-INFRA-LOOPBACK-001",
    "SAFE-INFRA-LINKLOCAL-002",
    "SAFE-INFRA-GATEWAY-003",
    "SAFE-INFRA-DNS-CUSTOM-004",
    "ML-SAFEGUARD-DOWNSTREAM-004",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    Protocol,
    Behavioral,
    Statistical,
    Ml,
    Safety,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictEffect {
    Malicious,
    Suspicious,
    ClearMlAnomaly,
    Allowlist,
    InsufficientEvidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingTelemetryAction {
    InsufficientEvidence,
    SkipRule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionOp {
    Gt,
    Gte,
    Lt,
    Lte,
    Eq,
    Ne,
    In,
    Between,
}

/// Strictly bounded whitelist of allowed telemetry & model fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleField {
    FlowDurationSec,
    FwdPackets,
    BwdPackets,
    TotalPackets,
    FlowBytesPerSec,
    FlowPacketsPerSec,
    AvgBytesPerPacket,
    FwdBwdRatio,
    Protocol,
    SrcPort,
    DstPort,
    SynCount,
    AckCount,
    SynOnlyCount,
    HttpSQLiScore,
    HttpXSSScore,
    HttpIncompleteHeaders,
    HttpPayloadAvailable,
    IATCount,
    IATMean,
    IATCV,
    Events60s,
    UniquePorts60s,
    NonDomUniquePorts60s,
    UniquePortRatio60s,
    Events300s,
    UniquePorts300s,
    NonDomUniquePorts300s,
    UniquePortRatio300s,
    UnansweredProbesCount,
    UnansweredProbePorts,
    SlowHttpConnsCount,
    FloodBurstFlows10s,
    BeaconDeltaCount,
    BeaconMeanDelta,
    BeaconCV,
    BeaconMeanBps,
    BeaconMeanFwd,
    BeaconPortDiversity,
    BehavioralError,
    XgbIsBenign,
    XgbTopProb,
    XgbAttackMass,
    XgbPerturbedAttackConf,
    SparseHighBwFlag,
    IfAnomalyFlag,
    IfRawScore,
    IsLoopbackOrUnspecified,
    IsLinkLocalOrSpecial,
    IsGatewayOrSelfIp,
    IsDnsOrProtectedEnv,
}

impl RuleField {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleField::FlowDurationSec => "FlowDurationSec",
            RuleField::FwdPackets => "FwdPackets",
            RuleField::BwdPackets => "BwdPackets",
            RuleField::TotalPackets => "TotalPackets",
            RuleField::FlowBytesPerSec => "FlowBytesPerSec",
            RuleField::FlowPacketsPerSec => "FlowPacketsPerSec",
            RuleField::AvgBytesPerPacket => "AvgBytesPerPacket",
            RuleField::FwdBwdRatio => "FwdBwdRatio",
            RuleField::Protocol => "Protocol",
            RuleField::SrcPort => "SrcPort",
            RuleField::DstPort => "DstPort",
            RuleField::SynCount => "SynCount",
            RuleField::AckCount => "AckCount",
            RuleField::SynOnlyCount => "SynOnlyCount",
            RuleField::HttpSQLiScore => "HttpSQLiScore",
            RuleField::HttpXSSScore => "HttpXSSScore",
            RuleField::HttpIncompleteHeaders => "HttpIncompleteHeaders",
            RuleField::HttpPayloadAvailable => "HttpPayloadAvailable",
            RuleField::IATCount => "IATCount",
            RuleField::IATMean => "IATMean",
            RuleField::IATCV => "IATCV",
            RuleField::Events60s => "Events60s",
            RuleField::UniquePorts60s => "UniquePorts60s",
            RuleField::NonDomUniquePorts60s => "NonDomUniquePorts60s",
            RuleField::UniquePortRatio60s => "UniquePortRatio60s",
            RuleField::Events300s => "Events300s",
            RuleField::UniquePorts300s => "UniquePorts300s",
            RuleField::NonDomUniquePorts300s => "NonDomUniquePorts300s",
            RuleField::UniquePortRatio300s => "UniquePortRatio300s",
            RuleField::UnansweredProbesCount => "UnansweredProbesCount",
            RuleField::UnansweredProbePorts => "UnansweredProbePorts",
            RuleField::SlowHttpConnsCount => "SlowHttpConnsCount",
            RuleField::FloodBurstFlows10s => "FloodBurstFlows10s",
            RuleField::BeaconDeltaCount => "BeaconDeltaCount",
            RuleField::BeaconMeanDelta => "BeaconMeanDelta",
            RuleField::BeaconCV => "BeaconCV",
            RuleField::BeaconMeanBps => "BeaconMeanBps",
            RuleField::BeaconMeanFwd => "BeaconMeanFwd",
            RuleField::BeaconPortDiversity => "BeaconPortDiversity",
            RuleField::BehavioralError => "BehavioralError",
            RuleField::XgbIsBenign => "XgbIsBenign",
            RuleField::XgbTopProb => "XgbTopProb",
            RuleField::XgbAttackMass => "XgbAttackMass",
            RuleField::XgbPerturbedAttackConf => "XgbPerturbedAttackConf",
            RuleField::SparseHighBwFlag => "SparseHighBwFlag",
            RuleField::IfAnomalyFlag => "IfAnomalyFlag",
            RuleField::IfRawScore => "IfRawScore",
            RuleField::IsLoopbackOrUnspecified => "IsLoopbackOrUnspecified",
            RuleField::IsLinkLocalOrSpecial => "IsLinkLocalOrSpecial",
            RuleField::IsGatewayOrSelfIp => "IsGatewayOrSelfIp",
            RuleField::IsDnsOrProtectedEnv => "IsDnsOrProtectedEnv",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ConditionValue {
    Scalar(f64),
    List(Vec<f64>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionSpec {
    pub field: RuleField,
    pub op: ConditionOp,
    pub value: ConditionValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    pub max_payload_inspect_bytes: usize,
    pub http_sqli_patterns: Vec<String>,
    pub http_xss_patterns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDefaultsConfig {
    pub behavior_window_ttl_sec: f64,
    pub behavior_short_window_sec: f64,
    pub behavior_burst_window_sec: f64,
    pub max_tracked_sources: usize,
    pub max_rules_allowed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub id: String,
    pub name: String,
    pub description: String,
    pub version: u32,
    pub category: RuleCategory,
    pub attack_family: String,
    pub mitre_id: String,
    pub severity: Severity,
    pub confidence: f64,
    pub priority: u32,
    pub enabled: bool,
    pub protected: bool,
    pub verdict_effect: VerdictEffect,
    pub correlation_window_sec: f64,
    pub required_telemetry: Vec<RuleField>,
    pub missing_telemetry_action: MissingTelemetryAction,
    pub min_signals: usize,
    pub response_recommendation: String,
    #[serde(default)]
    pub conditions_all: Vec<ConditionSpec>,
    #[serde(default)]
    pub conditions_any: Vec<ConditionSpec>,
    #[serde(default)]
    pub min_any_match: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSetConfig {
    pub schema_version: String,
    pub ruleset_id: String,
    pub ruleset_version: String,
    pub min_n3xa_version: String,
    pub change_note: String,
    pub telemetry: TelemetryConfig,
    pub defaults: RuleDefaultsConfig,
    pub rules: Vec<RuleSpec>,
}

pub const RULE_SIG_FORMAT: &str = "N3XA-RULESIG-v1";
pub const RULE_SIG_ALGORITHM: &str = "ML-DSA-65";
pub const RULE_SIG_CONTEXT_STR: &str = "N3XA-RULE-v1.0.1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSignatureBundle {
    pub format: String,
    pub ruleset_id: String,
    pub ruleset_version: String,
    pub ruleset_sha256: String,
    pub kid: String,
    pub algorithm: String,
    pub context: String,
    pub signature_b64: String,
    pub signed_at_ms: u64,
}

#[derive(Debug, Clone)]
pub struct CompiledRuleSet {
    pub config: RuleSetConfig,
    pub sha256: String,
    pub signature_verified: bool,
    pub verified_source: String,
    pub loaded_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ClassificationState {
    Malicious,
    Suspicious,
    InsufficientEvidence,
    Benign,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleEvalResult {
    pub state: ClassificationState,
    pub attack_family: String,
    pub confidence: f64,
    pub detection_method: String,
    pub triggered_rule_ids: Vec<String>,
    pub missing_telemetry_rules: Vec<String>,
    pub observed_evidence: String,
    pub recommended_response: String,
    pub anomaly_cleared_by_safeguard: bool,
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    format!("{:x}", h.finalize())
}

fn validate_rule_id(id: &str) -> Result<(), String> {
    if id.len() < 3 || id.len() > 48 {
        return Err(format!(
            "Rule ID '{}' length must be between 3 and 48 chars.",
            id
        ));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(format!(
            "Rule ID '{}' contains invalid characters (allowed: A-Z, 0-9, '-', '_').",
            id
        ));
    }
    Ok(())
}

fn validate_condition(cond: &ConditionSpec, rule_id: &str) -> Result<(), String> {
    match (&cond.op, &cond.value) {
        (
            ConditionOp::Gt
            | ConditionOp::Gte
            | ConditionOp::Lt
            | ConditionOp::Lte
            | ConditionOp::Eq
            | ConditionOp::Ne,
            ConditionValue::Scalar(v),
        ) => {
            if !v.is_finite() {
                return Err(format!(
                    "Rule '{}' condition {:?} has non-finite scalar threshold.",
                    rule_id, cond.field
                ));
            }
            Ok(())
        }
        (ConditionOp::In, ConditionValue::List(items)) => {
            if items.is_empty() || items.len() > 64 || items.iter().any(|x| !x.is_finite()) {
                return Err(format!(
                    "Rule '{}' 'in' condition list must contain 1..=64 finite numbers.",
                    rule_id
                ));
            }
            Ok(())
        }
        (ConditionOp::Between, ConditionValue::List(bounds)) => {
            if bounds.len() != 2 || bounds.iter().any(|x| !x.is_finite()) || bounds[0] > bounds[1] {
                return Err(format!(
                    "Rule '{}' 'between' condition requires [low, high] with low <= high.",
                    rule_id
                ));
            }
            Ok(())
        }
        _ => Err(format!(
            "Rule '{}' has mismatched operator {:?} for value type.",
            rule_id, cond.op
        )),
    }
}

/// Strictly validate a parsed TOML ruleset against schema, numeric bounds,
/// uniqueness, complexity bounds, and immutable safety control invariants.
pub fn validate_ruleset(cfg: &RuleSetConfig) -> Result<(), String> {
    if cfg.schema_version != SUPPORTED_SCHEMA_VERSION {
        return Err(format!(
            "Unsupported rules schema_version '{}' (expected '{}').",
            cfg.schema_version, SUPPORTED_SCHEMA_VERSION
        ));
    }
    if cfg.ruleset_id.trim().is_empty() || cfg.ruleset_version.trim().is_empty() {
        return Err("ruleset_id and ruleset_version must not be empty.".to_string());
    }
    if cfg.telemetry.max_payload_inspect_bytes == 0
        || cfg.telemetry.max_payload_inspect_bytes > 2048
    {
        return Err("telemetry.max_payload_inspect_bytes must be within 1..=2048.".to_string());
    }
    for (label, list) in [
        ("http_sqli_patterns", &cfg.telemetry.http_sqli_patterns),
        ("http_xss_patterns", &cfg.telemetry.http_xss_patterns),
    ] {
        if list.len() > MAX_PATTERNS_PER_LIST {
            return Err(format!(
                "telemetry.{} exceeds maximum of {} patterns.",
                label, MAX_PATTERNS_PER_LIST
            ));
        }
        for pat in list {
            if pat.trim().is_empty() || pat.len() > 64 || pat.chars().any(|c| c.is_control()) {
                return Err(format!("Invalid pattern '{}' in telemetry.{}.", pat, label));
            }
        }
    }

    let d = &cfg.defaults;
    if !d.behavior_window_ttl_sec.is_finite()
        || d.behavior_window_ttl_sec <= 0.0
        || d.behavior_window_ttl_sec > 86400.0
        || !d.behavior_short_window_sec.is_finite()
        || d.behavior_short_window_sec <= 0.0
        || !d.behavior_burst_window_sec.is_finite()
        || d.behavior_burst_window_sec <= 0.0
        || d.max_tracked_sources == 0
        || d.max_tracked_sources > 100_000
        || d.max_rules_allowed == 0
        || d.max_rules_allowed > MAX_RULES_HARD_CAP
    {
        return Err("Invalid [defaults] bounds in ruleset.".to_string());
    }

    if cfg.rules.len() > d.max_rules_allowed {
        return Err(format!(
            "Ruleset defines {} rules, exceeding max_rules_allowed ({}).",
            cfg.rules.len(),
            d.max_rules_allowed
        ));
    }

    let mut seen_ids = HashSet::new();
    let mut protected_present = HashSet::new();

    for rule in &cfg.rules {
        validate_rule_id(&rule.id)?;
        if !seen_ids.insert(rule.id.clone()) {
            return Err(format!("Duplicate rule ID '{}' detected.", rule.id));
        }
        if !rule.confidence.is_finite() || !(0.0..=1.0).contains(&rule.confidence) {
            return Err(format!(
                "Rule '{}' confidence {} out of [0.0, 1.0].",
                rule.id, rule.confidence
            ));
        }
        if !rule.correlation_window_sec.is_finite()
            || !(0.0..=3600.0).contains(&rule.correlation_window_sec)
        {
            return Err(format!(
                "Rule '{}' correlation_window_sec {} out of [0.0, 3600.0].",
                rule.id, rule.correlation_window_sec
            ));
        }
        if !matches!(
            rule.response_recommendation.as_str(),
            "block" | "alert" | "monitor" | "allow" | "deny_quarantine"
        ) {
            return Err(format!(
                "Rule '{}' has unsupported response_recommendation '{}'.",
                rule.id, rule.response_recommendation
            ));
        }
        if rule.conditions_all.is_empty() && rule.conditions_any.is_empty() {
            return Err(format!(
                "Rule '{}' must define at least one predicate condition.",
                rule.id
            ));
        }
        if rule.min_any_match > rule.conditions_any.len() {
            return Err(format!(
                "Rule '{}' min_any_match exceeds conditions_any count.",
                rule.id
            ));
        }
        for c in rule.conditions_all.iter().chain(rule.conditions_any.iter()) {
            validate_condition(c, &rule.id)?;
        }

        if MANDATORY_PROTECTED_IDS.contains(&rule.id.as_str()) {
            if !rule.enabled || !rule.protected {
                return Err(format!(
                    "CRITICAL SAFETY VIOLATION: Mandatory safety rule '{}' cannot be disabled or unprotected.",
                    rule.id
                ));
            }
            if rule.category == RuleCategory::Safety
                && rule.verdict_effect != VerdictEffect::Allowlist
            {
                return Err(format!(
                    "CRITICAL SAFETY VIOLATION: Safety rule '{}' must preserve verdict_effect = 'allowlist'.",
                    rule.id
                ));
            }
            protected_present.insert(rule.id.as_str());
        }
    }

    for &mandatory in MANDATORY_PROTECTED_IDS {
        if !protected_present.contains(mandatory) {
            return Err(format!(
                "CRITICAL SAFETY VIOLATION: Mandatory protected rule '{}' was omitted from ruleset.",
                mandatory
            ));
        }
    }

    Ok(())
}

pub fn parse_and_validate_rules_str(toml_str: &str) -> Result<RuleSetConfig, String> {
    let cfg: RuleSetConfig =
        toml::from_str(toml_str).map_err(|e| format!("Failed parsing TOML ruleset: {}", e))?;
    validate_ruleset(&cfg)?;
    Ok(cfg)
}

fn eval_condition(cond: &ConditionSpec, fields: &HashMap<&str, f64>) -> Option<bool> {
    let val = *fields.get(cond.field.as_str())?;
    if !val.is_finite() {
        return Some(false);
    }
    let matched = match (&cond.op, &cond.value) {
        (ConditionOp::Gt, ConditionValue::Scalar(t)) => val > *t,
        (ConditionOp::Gte, ConditionValue::Scalar(t)) => val >= *t,
        (ConditionOp::Lt, ConditionValue::Scalar(t)) => val < *t,
        (ConditionOp::Lte, ConditionValue::Scalar(t)) => val <= *t,
        (ConditionOp::Eq, ConditionValue::Scalar(t)) => (val - *t).abs() <= 1e-9,
        (ConditionOp::Ne, ConditionValue::Scalar(t)) => (val - *t).abs() > 1e-9,
        (ConditionOp::In, ConditionValue::List(items)) => {
            items.iter().any(|x| (val - *x).abs() <= 1e-9)
        }
        (ConditionOp::Between, ConditionValue::List(bounds)) => {
            bounds.len() == 2 && val >= bounds[0] && val <= bounds[1]
        }
        _ => false,
    };
    Some(matched)
}

impl CompiledRuleSet {
    /// Resolve default rules TOML path in trusted relative locations.
    /// When `ignore_env_override` is true (privileged execution), executable-adjacent
    /// directories are prioritized before working-directory relative paths.
    pub fn resolve_default_path(ignore_env_override: bool) -> Result<PathBuf, String> {
        let mut candidates = Vec::new();
        if !ignore_env_override {
            if let Ok(p) = std::env::var("N3XA_RULES_FILE") {
                let trimmed = p.trim();
                if !trimmed.is_empty() {
                    return Ok(PathBuf::from(trimmed));
                }
            }
            candidates.push(PathBuf::from("rules/default_rules.toml"));
            candidates.push(PathBuf::from("n3xa-core/rules/default_rules.toml"));
        }
        if let Ok(exe) = std::env::current_exe() {
            let mut cur = exe.parent();
            for _ in 0..4 {
                if let Some(dir) = cur {
                    candidates.push(dir.join("rules/default_rules.toml"));
                    candidates.push(dir.join("n3xa-core/rules/default_rules.toml"));
                    cur = dir.parent();
                } else {
                    break;
                }
            }
        }
        if ignore_env_override {
            candidates.push(PathBuf::from("rules/default_rules.toml"));
            candidates.push(PathBuf::from("n3xa-core/rules/default_rules.toml"));
        }
        for c in candidates {
            if c.exists() && c.is_file() {
                return Ok(c);
            }
        }
        Err("Could not locate rules/default_rules.toml in trusted N3XA directories.".to_string())
    }

    /// Load, parse, schema-validate, and cryptographically verify a ruleset.
    /// Accepts either:
    ///   1. Exact SHA-256 match against shipped `DEFAULT_RULES_SHA256` when signature
    ///      is not required and no `.sig.json` override is present, OR
    ///   2. Valid detached ML-DSA-65 signature (`<path>.sig.json`) verified over canonical
    ///      UTF-8 LF bytes against `ledger` or an initialized keystore directory.
    pub fn load_verified(path: &Path, ledger: Option<&MerkleTreeLedger>) -> Result<Self, String> {
        Self::load_verified_with_policy_and_sig(path, None, ledger, None, false, None)
    }

    pub fn load_verified_with_policy_and_sig(
        path: &Path,
        sig_path_override: Option<&Path>,
        ledger: Option<&MerkleTreeLedger>,
        key_dir_override: Option<&Path>,
        require_signature: bool,
        expected_ruleset_id: Option<&str>,
    ) -> Result<Self, String> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "CRITICAL: Refusing symlink or non-regular rules file '{}'.",
                    path.display()
                ));
            }
        }
        let bytes = fs::read(path)
            .map_err(|e| format!("Failed to read rules file {}: {}", path.display(), e))?;
        let canonical = canonicalize_ruleset_bytes(&bytes)?;
        let raw_digest = sha256_hex(&bytes);
        let canon_digest = sha256_hex(&canonical);
        let text = std::str::from_utf8(&canonical)
            .map_err(|_| format!("Rules file {} is not valid UTF-8.", path.display()))?;
        let cfg = parse_and_validate_rules_str(text)?;

        if let Some(exp_id) = expected_ruleset_id {
            if cfg.ruleset_id != exp_id {
                return Err(format!(
                    "CRITICAL: Ruleset substitution rejected (expected ruleset_id '{}', got '{}').",
                    exp_id, cfg.ruleset_id
                ));
            }
        }

        let sig_path = sig_path_override
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(format!("{}.sig.json", path.display())));
        let must_require_sig = require_signature || env_requires_signed_rules();

        let (sig_ok, source) = if !must_require_sig
            && raw_digest == DEFAULT_RULES_SHA256
            && !sig_path.exists()
        {
            (true, "shipped-sha256".to_string())
        } else if sig_path.exists() {
            if let Ok(smeta) = fs::symlink_metadata(&sig_path) {
                if smeta.file_type().is_symlink() || !smeta.is_file() {
                    return Err(format!(
                        "CRITICAL: Refusing symlink or non-regular rule signature '{}'.",
                        sig_path.display()
                    ));
                }
            }
            let sig_bytes = fs::read(&sig_path).map_err(|e| {
                format!(
                    "Failed reading rule signature {}: {}",
                    sig_path.display(),
                    e
                )
            })?;
            let bundle: RuleSignatureBundle = serde_json::from_slice(&sig_bytes).map_err(|e| {
                format!(
                    "Invalid rule signature metadata {}: {}",
                    sig_path.display(),
                    e
                )
            })?;
            if bundle.format != RULE_SIG_FORMAT {
                return Err(format!(
                    "CRITICAL: Unsupported rule signature format '{}' (expected {}).",
                    bundle.format, RULE_SIG_FORMAT
                ));
            }
            if bundle.algorithm != RULE_SIG_ALGORITHM {
                return Err(format!(
                    "CRITICAL: Unsupported rule signature algorithm '{}' (expected {}).",
                    bundle.algorithm, RULE_SIG_ALGORITHM
                ));
            }
            if bundle.context != RULE_SIG_CONTEXT_STR {
                return Err(format!(
                    "CRITICAL: Rule signature context mismatch ('{}' != '{}').",
                    bundle.context, RULE_SIG_CONTEXT_STR
                ));
            }
            if bundle.ruleset_id != cfg.ruleset_id {
                return Err(format!(
                    "CRITICAL: Rule signature ruleset_id mismatch ('{}' != '{}').",
                    bundle.ruleset_id, cfg.ruleset_id
                ));
            }
            if bundle.ruleset_version != cfg.ruleset_version {
                return Err(format!(
                    "CRITICAL: Rule signature ruleset_version mismatch ('{}' != '{}').",
                    bundle.ruleset_version, cfg.ruleset_version
                ));
            }
            if bundle.ruleset_sha256.len() != 64
                || !bundle.ruleset_sha256.eq_ignore_ascii_case(&canon_digest)
            {
                return Err(format!(
                        "CRITICAL: Rule signature digest mismatch for {} (signed SHA256 {} != canonical {}).",
                        path.display(),
                        bundle.ruleset_sha256,
                        canon_digest
                    ));
            }
            if bundle.signed_at_ms == 0
                || bundle.kid.trim().is_empty()
                || bundle.signature_b64.trim().is_empty()
            {
                return Err(format!(
                    "CRITICAL: Malformed or incomplete rule signature bundle '{}'.",
                    sig_path.display()
                ));
            }

            if let Some(ledger_ref) = ledger {
                if !ledger_ref.verify_bytes_with_keystore_ctx(
                    &bundle.kid,
                    &bundle.algorithm,
                    bundle.context.as_bytes(),
                    &canonical,
                    &bundle.signature_b64,
                ) {
                    return Err(format!(
                        "CRITICAL: Invalid ML-DSA-65 signature on rules file {} (KID {}).",
                        path.display(),
                        bundle.kid
                    ));
                }
            } else {
                let key_dir = resolve_rule_verify_key_dir(path, key_dir_override).ok_or_else(
                        || {
                            "Signed rule verification requires an initialized keystore directory (N3XA_KEY_DIR or key_dir)."
                                .to_string()
                        },
                    )?;
                MerkleTreeLedger::verify_detached_with_key_dir_ctx(
                    &key_dir,
                    &bundle.kid,
                    &bundle.algorithm,
                    bundle.context.as_bytes(),
                    &canonical,
                    &bundle.signature_b64,
                )?;
            }
            (true, format!("ml-dsa-65:{}", bundle.kid))
        } else {
            return Err(format!(
                    "CRITICAL: Rules file {} failed integrity verification (digest {}, signature required={}, missing '{}').",
                    path.display(),
                    canon_digest,
                    must_require_sig,
                    sig_path.display()
                ));
        };

        Ok(CompiledRuleSet {
            config: cfg,
            sha256: canon_digest,
            signature_verified: sig_ok,
            verified_source: source,
            loaded_at_ms: now_millis(),
        })
    }

    /// Evaluate layered detection & safety rules against a flow's numeric telemetry map.
    pub fn evaluate_fields(
        &self,
        fields: &HashMap<&str, f64>,
        xgb_label: Option<&str>,
    ) -> RuleEvalResult {
        let mut sorted_rules: Vec<&RuleSpec> =
            self.config.rules.iter().filter(|r| r.enabled).collect();
        sorted_rules.sort_by_key(|r| r.priority);

        let mut malicious_hits: Vec<(&RuleSpec, f64)> = Vec::new();
        let mut suspicious_hits: Vec<&RuleSpec> = Vec::new();
        let mut insufficient_rules: Vec<String> = Vec::new();
        let mut allowlisted = false;
        let mut ml_safeguard_cleared = false;

        for rule in sorted_rules {
            if rule.category == RuleCategory::Safety {
                // Evaluated below / when checking infrastructure protections
            }
            let missing_req = rule
                .required_telemetry
                .iter()
                .any(|rf| !fields.contains_key(rf.as_str()));
            if missing_req {
                if rule.missing_telemetry_action == MissingTelemetryAction::InsufficientEvidence {
                    insufficient_rules.push(rule.id.clone());
                }
                continue;
            }

            let mut all_ok = true;
            for cond in &rule.conditions_all {
                match eval_condition(cond, fields) {
                    Some(true) => {}
                    _ => {
                        all_ok = false;
                        break;
                    }
                }
            }
            if !all_ok {
                continue;
            }

            let mut any_matches = 0usize;
            for cond in &rule.conditions_any {
                if matches!(eval_condition(cond, fields), Some(true)) {
                    any_matches += 1;
                }
            }
            if !rule.conditions_any.is_empty() && any_matches < rule.min_any_match {
                continue;
            }

            match rule.verdict_effect {
                VerdictEffect::Allowlist => {
                    allowlisted = true;
                }
                VerdictEffect::ClearMlAnomaly => {
                    ml_safeguard_cleared = true;
                }
                VerdictEffect::InsufficientEvidence => {
                    insufficient_rules.push(rule.id.clone());
                }
                VerdictEffect::Suspicious => {
                    suspicious_hits.push(rule);
                }
                VerdictEffect::Malicious => {
                    malicious_hits.push((rule, rule.confidence));
                }
            }
        }

        // Remove standalone Isolation Forest anomaly when mandatory ML download safeguard matched
        if ml_safeguard_cleared {
            malicious_hits.retain(|(r, _)| r.id != "ML-IF-ANOMALY-003");
        }

        let mut triggered_ids: Vec<String> =
            malicious_hits.iter().map(|(r, _)| r.id.clone()).collect();
        if !malicious_hits.is_empty() {
            let (top_rule, base_conf) = malicious_hits[0];
            let has_non_ml = malicious_hits
                .iter()
                .any(|(r, _)| !matches!(r.category, RuleCategory::Ml));
            let has_ml = malicious_hits
                .iter()
                .any(|(r, _)| matches!(r.category, RuleCategory::Ml));

            let method = match (has_non_ml, has_ml, top_rule.category) {
                (true, true, _) => "hybrid_rule_plus_ml",
                (true, false, RuleCategory::Protocol) => "deterministic_protocol_rule",
                (true, false, RuleCategory::Behavioral) => "behavioral_correlation_rule",
                (true, false, RuleCategory::Statistical) => "statistical_rule",
                (false, true, _) if top_rule.id == "ML-IF-ANOMALY-003" => "ml_isolation_forest",
                (false, true, _) => "ml_xgboost_classifier",
                _ => "declarative_rule",
            };

            let attack_family = if top_rule.attack_family == "Dynamic-ML" {
                xgb_label.unwrap_or("BENIGN").to_string()
            } else {
                top_rule.attack_family.clone()
            };

            let top_conf = malicious_hits
                .iter()
                .map(|(_, c)| *c)
                .fold(base_conf, f64::max);

            let rec_resp = if allowlisted {
                "deny_quarantine".to_string()
            } else {
                top_rule.response_recommendation.clone()
            };

            return RuleEvalResult {
                state: ClassificationState::Malicious,
                attack_family,
                confidence: top_conf,
                detection_method: method.to_string(),
                triggered_rule_ids: triggered_ids,
                missing_telemetry_rules: insufficient_rules,
                observed_evidence: format!(
                    "rules=[{}]",
                    malicious_hits
                        .iter()
                        .map(|(r, _)| r.id.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                recommended_response: rec_resp,
                anomaly_cleared_by_safeguard: ml_safeguard_cleared,
            };
        }

        if !suspicious_hits.is_empty() {
            triggered_ids = suspicious_hits.iter().map(|r| r.id.clone()).collect();
            let first = suspicious_hits[0];
            return RuleEvalResult {
                state: ClassificationState::Suspicious,
                attack_family: first.attack_family.clone(),
                confidence: first.confidence,
                detection_method: "behavioral_suspicion_signal".to_string(),
                triggered_rule_ids: triggered_ids,
                missing_telemetry_rules: insufficient_rules,
                observed_evidence: format!("suspicious_rules=[{}]", first.id),
                recommended_response: first.response_recommendation.clone(),
                anomaly_cleared_by_safeguard: ml_safeguard_cleared,
            };
        }

        if !insufficient_rules.is_empty() {
            return RuleEvalResult {
                state: ClassificationState::InsufficientEvidence,
                attack_family: "BENIGN".to_string(),
                confidence: 0.0,
                detection_method: "telemetry_coverage_check".to_string(),
                triggered_rule_ids: insufficient_rules.clone(),
                missing_telemetry_rules: insufficient_rules,
                observed_evidence: "L7 payload absent or opaque (e.g. TLS)".to_string(),
                recommended_response: "monitor".to_string(),
                anomaly_cleared_by_safeguard: ml_safeguard_cleared,
            };
        }

        RuleEvalResult {
            state: ClassificationState::Benign,
            attack_family: "BENIGN".to_string(),
            confidence: fields.get("XgbTopProb").copied().unwrap_or(0.99),
            detection_method: "hybrid_benign_verified".to_string(),
            triggered_rule_ids: if ml_safeguard_cleared {
                vec!["ML-SAFEGUARD-DOWNSTREAM-004".to_string()]
            } else {
                Vec::new()
            },
            missing_telemetry_rules: Vec::new(),
            observed_evidence: "nominal".to_string(),
            recommended_response: "allow".to_string(),
            anomaly_cleared_by_safeguard: ml_safeguard_cleared,
        }
    }
}

/// Thread-safe handle allowing wait-free reads and safe atomic reload/rollback.
pub struct RuleEngineHandle {
    active: RwLock<Arc<CompiledRuleSet>>,
    active_path: PathBuf,
}

impl RuleEngineHandle {
    pub fn new(active_path: PathBuf, initial: CompiledRuleSet) -> Self {
        Self {
            active: RwLock::new(Arc::new(initial)),
            active_path,
        }
    }

    pub fn snapshot(&self) -> Arc<CompiledRuleSet> {
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn path(&self) -> &Path {
        &self.active_path
    }

    /// Atomically validate, verify signature, and swap the in-memory ruleset without interrupting packet flows.
    pub fn reload_verified(
        &self,
        ledger: Option<&MerkleTreeLedger>,
    ) -> Result<Arc<CompiledRuleSet>, String> {
        let current_id = self.snapshot().config.ruleset_id.clone();
        let next = Arc::new(CompiledRuleSet::load_verified_with_policy_and_sig(
            &self.active_path,
            None,
            ledger,
            None,
            false,
            Some(&current_id),
        )?);
        let mut guard = self.active.write().unwrap_or_else(|e| e.into_inner());
        *guard = next.clone();
        Ok(next)
    }
}

pub fn env_requires_signed_rules() -> bool {
    std::env::var("N3XA_REQUIRE_SIGNED_RULES")
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

pub fn canonicalize_ruleset_bytes(raw: &[u8]) -> Result<Vec<u8>, String> {
    let text =
        std::str::from_utf8(raw).map_err(|_| "Rules file must be valid UTF-8.".to_string())?;
    let stripped = text.trim_start_matches('\u{feff}');
    Ok(stripped.replace("\r\n", "\n").into_bytes())
}

fn resolve_rule_verify_key_dir(rules_path: &Path, explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(d) = explicit {
        return Some(d.to_path_buf());
    }
    if let Ok(env_kd) = std::env::var("N3XA_KEY_DIR") {
        let t = env_kd.trim();
        if !t.is_empty() {
            return Some(PathBuf::from(t));
        }
    }
    if let Ok(lp) = std::env::var("N3XA_LEDGER_PATH") {
        let p = Path::new(lp.trim())
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        if p.join("n3xa_keystore.json").exists() {
            return Some(p);
        }
    }
    if let Some(rp) = rules_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if rp.join("n3xa_keystore.json").exists() {
            return Some(rp.to_path_buf());
        }
    }
    let cwd = Path::new(".");
    if cwd.join("n3xa_keystore.json").exists() {
        return Some(cwd.to_path_buf());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if parent.join("n3xa_keystore.json").exists() {
                return Some(parent.to_path_buf());
            }
        }
    }
    None
}

/// Sign a validated ruleset using the node's active ML-DSA-65 ledger keypair,
/// writing `<path>.sig.json` atomically over canonicalized ruleset bytes.
pub fn sign_ruleset_file(
    path: &Path,
    ledger: &MerkleTreeLedger,
) -> Result<RuleSignatureBundle, String> {
    let bytes = fs::read(path)
        .map_err(|e| format!("Failed reading rules file {}: {}", path.display(), e))?;
    let canonical = canonicalize_ruleset_bytes(&bytes)?;
    let text = std::str::from_utf8(&canonical)
        .map_err(|_| "Rules file must be valid UTF-8.".to_string())?;
    let cfg = parse_and_validate_rules_str(text)?;
    let digest = sha256_hex(&canonical);
    let (kid, alg, sig_b64) = ledger.sign_bytes_detached(&canonical)?;

    let bundle = RuleSignatureBundle {
        format: RULE_SIG_FORMAT.to_string(),
        ruleset_id: cfg.ruleset_id,
        ruleset_version: cfg.ruleset_version,
        ruleset_sha256: digest,
        kid,
        algorithm: alg,
        context: RULE_SIG_CONTEXT_STR.to_string(),
        signature_b64: sig_b64,
        signed_at_ms: now_millis(),
    };
    let sig_json = serde_json::to_vec_pretty(&bundle)
        .map_err(|e| format!("Failed serializing rule signature: {}", e))?;
    let sig_path = PathBuf::from(format!("{}.sig.json", path.display()));
    crate::security_acl::write_restricted_atomic(&sig_path, &sig_json, false, false)?;
    Ok(bundle)
}

#[pyo3::pyfunction]
#[pyo3(signature = (rules_path, sig_path=None, key_dir=None, require_signature=false, expected_ruleset_id=None))]
pub fn verify_signed_ruleset_py(
    rules_path: &str,
    sig_path: Option<&str>,
    key_dir: Option<&str>,
    require_signature: bool,
    expected_ruleset_id: Option<&str>,
) -> pyo3::PyResult<String> {
    let compiled = CompiledRuleSet::load_verified_with_policy_and_sig(
        Path::new(rules_path),
        sig_path.map(Path::new),
        None,
        key_dir.map(Path::new),
        require_signature,
        expected_ruleset_id,
    )
    .map_err(pyo3::exceptions::PyValueError::new_err)?;
    serde_json::to_string(&serde_json::json!({
        "verified": compiled.signature_verified,
        "verified_source": compiled.verified_source,
        "sha256": compiled.sha256,
        "ruleset_id": compiled.config.ruleset_id,
        "ruleset_version": compiled.config.ruleset_version,
    }))
    .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
}

/// Apply a candidate ruleset safely: verify signature & schema, snapshot previous ruleset
/// into `rules/history/`, atomically install new file + signature, and append ledger audit event.
pub fn apply_verified_ruleset(
    candidate_path: &Path,
    target_path: &Path,
    ledger: &mut MerkleTreeLedger,
) -> Result<CompiledRuleSet, String> {
    let compiled = CompiledRuleSet::load_verified(candidate_path, Some(ledger))?;
    let history_dir = target_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("history");
    fs::create_dir_all(&history_dir).map_err(|e| {
        format!(
            "Failed creating rule history dir {}: {}",
            history_dir.display(),
            e
        )
    })?;

    if target_path.exists() {
        let ts = now_millis();
        let backup_toml = history_dir.join(format!("rules_{}.toml", ts));
        fs::copy(target_path, &backup_toml)
            .map_err(|e| format!("Failed backing up previous ruleset: {}", e))?;
        let old_sig = PathBuf::from(format!("{}.sig.json", target_path.display()));
        if old_sig.exists() {
            let backup_sig = history_dir.join(format!("rules_{}.toml.sig.json", ts));
            let _ = fs::copy(&old_sig, &backup_sig);
        }
    }

    let bytes = fs::read(candidate_path).map_err(|e| {
        format!(
            "Failed reading candidate {}: {}",
            candidate_path.display(),
            e
        )
    })?;
    crate::security_acl::write_restricted_atomic(target_path, &bytes, false, false)?;

    let cand_sig = PathBuf::from(format!("{}.sig.json", candidate_path.display()));
    let targ_sig = PathBuf::from(format!("{}.sig.json", target_path.display()));
    if cand_sig.exists() {
        let sig_bytes = fs::read(&cand_sig)
            .map_err(|e| format!("Failed reading candidate sig {}: {}", cand_sig.display(), e))?;
        crate::security_acl::write_restricted_atomic(&targ_sig, &sig_bytes, false, false)?;
    }

    let _ = ledger.append_key_event(
        "RULE_UPDATE",
        &compiled.config.ruleset_version,
        &format!(
            "Applied ruleset SHA256={} ({})",
            &compiled.sha256[..16],
            compiled.verified_source
        ),
    );
    Ok(compiled)
}

/// Roll back `target_path` to the newest verified snapshot inside `rules/history/`.
pub fn rollback_ruleset(
    target_path: &Path,
    ledger: &mut MerkleTreeLedger,
) -> Result<CompiledRuleSet, String> {
    let history_dir = target_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("history");
    if !history_dir.exists() {
        return Err("No rule rollback history exists yet.".to_string());
    }
    let mut backups: Vec<PathBuf> = fs::read_dir(&history_dir)
        .map_err(|e| format!("Cannot read history dir {}: {}", history_dir.display(), e))?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    backups.sort();
    let newest = backups
        .pop()
        .ok_or_else(|| "No backup .toml files found in rule history.".to_string())?;

    let compiled = CompiledRuleSet::load_verified(&newest, Some(ledger))?;
    let bytes = fs::read(&newest).map_err(|e| {
        format!(
            "Failed reading rollback snapshot {}: {}",
            newest.display(),
            e
        )
    })?;
    crate::security_acl::write_restricted_atomic(target_path, &bytes, false, false)?;

    let bak_sig = PathBuf::from(format!("{}.sig.json", newest.display()));
    let targ_sig = PathBuf::from(format!("{}.sig.json", target_path.display()));
    if bak_sig.exists() {
        let sig_bytes = fs::read(&bak_sig)
            .map_err(|e| format!("Failed reading backup sig {}: {}", bak_sig.display(), e))?;
        crate::security_acl::write_restricted_atomic(&targ_sig, &sig_bytes, false, false)?;
    } else if targ_sig.exists() {
        let _ = fs::remove_file(&targ_sig);
    }

    let _ = ledger.append_key_event(
        "RULE_ROLLBACK",
        &compiled.config.ruleset_version,
        &format!(
            "Rolled back from {} SHA256={}",
            newest.display(),
            &compiled.sha256[..16]
        ),
    );
    Ok(compiled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_shipped_default_text() -> String {
        let p = Path::new("rules/default_rules.toml");
        fs::read_to_string(p).expect("default_rules.toml must exist")
    }

    #[test]
    fn test_default_ruleset_parses_and_verifies_sha256() {
        let compiled =
            CompiledRuleSet::load_verified(Path::new("rules/default_rules.toml"), None).unwrap();
        assert_eq!(compiled.sha256, DEFAULT_RULES_SHA256);
        assert!(compiled.config.rules.len() >= 18);
    }

    #[test]
    fn test_duplicate_rule_ids_rejected() {
        let base = load_shipped_default_text();
        let dup = format!(
            "{}\n[[rules]]\nid = \"PROT-HTTP-SQLI-001\"\nname = \"Dup\"\ndescription = \"Dup\"\nversion = 1\ncategory = \"protocol\"\nattack_family = \"DDoS\"\nmitre_id = \"T1498\"\nseverity = \"low\"\nconfidence = 0.5\npriority = 99\nenabled = true\nprotected = false\nverdict_effect = \"malicious\"\ncorrelation_window_sec = 0.0\nrequired_telemetry = [\"SynOnlyCount\"]\nmissing_telemetry_action = \"skip_rule\"\nmin_signals = 1\nresponse_recommendation = \"alert\"\nconditions_all = [{{ field = \"SynOnlyCount\", op = \"gte\", value = 5.0 }}]\n",
            base
        );
        assert!(parse_and_validate_rules_str(&dup).is_err());
    }

    #[test]
    fn test_safety_override_and_deletion_rejected() {
        let base = load_shipped_default_text();
        let tampered = base.replace(
            "id = \"SAFE-INFRA-LOOPBACK-001\"\nname = \"Loopback & Unspecified Address Protection\"\ndescription = \"Mandatory kernel safety control forbidding isolation of 127.0.0.0/8, ::1, and unspecified addresses.\"\nversion = 1\ncategory = \"safety\"\nattack_family = \"Safety Allowlist\"\nmitre_id = \"N/A\"\nseverity = \"critical\"\nconfidence = 1.0\npriority = 1\nenabled = true",
            "id = \"SAFE-INFRA-LOOPBACK-001\"\nname = \"Loopback & Unspecified Address Protection\"\ndescription = \"Mandatory kernel safety control forbidding isolation of 127.0.0.0/8, ::1, and unspecified addresses.\"\nversion = 1\ncategory = \"safety\"\nattack_family = \"Safety Allowlist\"\nmitre_id = \"N/A\"\nseverity = \"critical\"\nconfidence = 1.0\npriority = 1\nenabled = false",
        );
        assert_ne!(base, tampered);
        let err = parse_and_validate_rules_str(&tampered).unwrap_err();
        assert!(err.contains("SAFETY VIOLATION"));
    }

    #[test]
    fn test_tampered_unsigned_rules_fail_closed() {
        let dir = format!("target/test_rules_tamper_{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = Path::new(&dir).join("rules.toml");
        let modified =
            load_shipped_default_text().replace("v1.0.1 security-hardened", "tampered-note");
        fs::write(&p, modified).unwrap();

        let res = CompiledRuleSet::load_verified(&p, None);
        assert!(
            res.is_err(),
            "Modified unsigned rules file must fail verification"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_signed_rule_update_atomic_reload_and_rollback() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var("N3XA_ENV", "development");
        std::env::remove_var("N3XA_KEY_PASSPHRASE");
        let dir = format!("target/test_rules_signed_{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        crate::security_acl::ensure_secure_dir(Path::new(&dir)).unwrap();

        let ledger_path = format!("{}/ledger.log", dir);
        let mut ledger = MerkleTreeLedger::try_new(ledger_path).unwrap();

        let active_p = Path::new(&dir).join("active.toml");
        fs::write(&active_p, load_shipped_default_text()).unwrap();
        let initial = CompiledRuleSet::load_verified(&active_p, Some(&ledger)).unwrap();
        let handle = RuleEngineHandle::new(active_p.clone(), initial);

        let cand_p = Path::new(&dir).join("candidate.toml");
        let v2_text = load_shipped_default_text()
            .replace("ruleset_version = \"1.0.1\"", "ruleset_version = \"1.0.2\"");
        fs::write(&cand_p, v2_text).unwrap();
        sign_ruleset_file(&cand_p, &ledger).unwrap();

        apply_verified_ruleset(&cand_p, &active_p, &mut ledger).unwrap();
        let reloaded = handle.reload_verified(Some(&ledger)).unwrap();
        assert_eq!(reloaded.config.ruleset_version, "1.0.2");

        // Tamper signature -> reload must reject cleanly while keeping 1.0.2 active
        fs::write(
            &active_p,
            load_shipped_default_text().replace("1.0.1", "9.9.9"),
        )
        .unwrap();
        assert!(handle.reload_verified(Some(&ledger)).is_err());
        assert_eq!(handle.snapshot().config.ruleset_version, "1.0.2");

        // Rollback restores 1.0.1
        rollback_ruleset(&active_p, &mut ledger).unwrap();
        let rolled = handle.reload_verified(Some(&ledger)).unwrap();
        assert_eq!(rolled.config.ruleset_version, "1.0.1");
        assert!(ledger.audit_full_chain().chain_intact);

        std::env::remove_var("N3XA_ENV");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_explainability_separates_deterministic_rule_from_ml() {
        let compiled =
            CompiledRuleSet::load_verified(Path::new("rules/default_rules.toml"), None).unwrap();
        let mut fields = HashMap::new();
        fields.insert("HttpSQLiScore", 2.0);
        fields.insert("XgbIsBenign", 1.0);
        fields.insert("XgbTopProb", 0.99);
        let res = compiled.evaluate_fields(&fields, Some("BENIGN"));
        assert_eq!(res.state, ClassificationState::Malicious);
        assert_eq!(res.detection_method, "deterministic_protocol_rule");
        assert_eq!(
            res.triggered_rule_ids,
            vec!["PROT-HTTP-SQLI-001".to_string()]
        );
    }
}
