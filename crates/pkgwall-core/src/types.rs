use crate::error::{PkgwallError, Result};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::Stream;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::pin::Pin;
use std::str::FromStr;

pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes>> + Send + 'static>>;

/// Supported package ecosystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Oci,
    Npm,
    Pypi,
    Cargo,
    Maven,
    Go,
    Nuget,
}

impl Ecosystem {
    pub const ALL: [Ecosystem; 7] = [
        Ecosystem::Oci,
        Ecosystem::Npm,
        Ecosystem::Pypi,
        Ecosystem::Cargo,
        Ecosystem::Maven,
        Ecosystem::Go,
        Ecosystem::Nuget,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Oci => "oci",
            Self::Npm => "npm",
            Self::Pypi => "pypi",
            Self::Cargo => "cargo",
            Self::Maven => "maven",
            Self::Go => "go",
            Self::Nuget => "nuget",
        }
    }

    /// Corresponding OSV ecosystem string.
    pub fn osv_name(&self) -> &'static str {
        match self {
            Self::Oci => "Docker",
            Self::Npm => "npm",
            Self::Pypi => "PyPI",
            Self::Cargo => "crates.io",
            Self::Maven => "Maven",
            Self::Go => "Go",
            Self::Nuget => "NuGet",
        }
    }

    pub fn from_osv_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "npm" => Some(Self::Npm),
            "pypi" => Some(Self::Pypi),
            "crates.io" | "cargo" => Some(Self::Cargo),
            "maven" => Some(Self::Maven),
            "oci" | "docker" | "container" => Some(Self::Oci),
            "go" | "golang" => Some(Self::Go),
            "nuget" => Some(Self::Nuget),
            _ => None,
        }
    }
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Ecosystem {
    type Err = PkgwallError;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "oci" | "docker" => Ok(Self::Oci),
            "npm" => Ok(Self::Npm),
            "pypi" | "python" => Ok(Self::Pypi),
            "cargo" | "crates" | "crates.io" => Ok(Self::Cargo),
            "maven" | "maven2" => Ok(Self::Maven),
            "go" | "golang" | "goproxy" => Ok(Self::Go),
            "nuget" | "dotnet" => Ok(Self::Nuget),
            other => Err(PkgwallError::BadRequest(format!(
                "unknown ecosystem: {other}"
            ))),
        }
    }
}

/// Validated SHA-256 content-addressable digest (`sha256:<64 lowercase hex>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BlobDigest {
    hex: String,
}

impl BlobDigest {
    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let lower = hex_str.trim().to_ascii_lowercase();
        let cleaned = lower.strip_prefix("sha256:").unwrap_or(&lower);
        if cleaned.len() != 64 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PkgwallError::BadRequest(format!(
                "invalid sha256 digest: {hex_str}"
            )));
        }
        Ok(Self {
            hex: cleaned.to_string(),
        })
    }

    pub fn from_bytes(data: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(data);
        Self {
            hex: hex::encode(hasher.finalize()),
        }
    }

    pub fn hex(&self) -> &str {
        &self.hex
    }

    pub fn prefixed(&self) -> String {
        format!("sha256:{}", self.hex)
    }

    /// Two-level shard prefix for filesystem/object storage layout (e.g. `ab/cd`).
    pub fn shard_prefix(&self) -> (&str, &str) {
        (&self.hex[0..2], &self.hex[2..4])
    }
}

impl fmt::Display for BlobDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.hex)
    }
}

impl FromStr for BlobDigest {
    type Err = PkgwallError;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_hex(s)
    }
}

impl TryFrom<String> for BlobDigest {
    type Error = PkgwallError;

    fn try_from(value: String) -> Result<Self> {
        Self::from_hex(&value)
    }
}

impl From<BlobDigest> for String {
    fn from(value: BlobDigest) -> Self {
        value.prefixed()
    }
}

/// Metadata describing a stored content-addressable blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobMeta {
    pub digest: BlobDigest,
    pub size: u64,
    pub sha1: Option<String>,
    pub md5: Option<String>,
    pub sha512: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Precomputed digests and byte length collected during a single streaming pass.
#[derive(Debug, Clone)]
pub struct StagedHashes {
    pub digest: BlobDigest,
    pub size: u64,
    pub sha1: String,
    pub md5: String,
    pub sha512: String,
}

/// Authenticated caller metadata propagated from HTTP middleware to protocol handlers.
#[derive(Debug, Clone, Default)]
pub struct RequestContext {
    pub actor: Option<String>,
    pub client_ip: Option<String>,
    pub scopes: Vec<String>,
}

/// Inclusive byte range (`Range: bytes=start-end`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteRange {
    pub start: u64,
    pub end_inclusive: Option<u64>,
}

impl ByteRange {
    /// Parses a single HTTP `Range: bytes=...` header value.
    pub fn parse_header(header: &str, total_size: Option<u64>) -> Result<Self> {
        let spec = header
            .trim()
            .strip_prefix("bytes=")
            .ok_or_else(|| PkgwallError::BadRequest(format!("unsupported range unit: {header}")))?;
        let first = spec.split(',').next().unwrap_or("").trim();
        let (start_s, end_s) = first
            .split_once('-')
            .ok_or_else(|| PkgwallError::BadRequest(format!("invalid range syntax: {header}")))?;

        if start_s.is_empty() {
            // Suffix range: bytes=-N
            let suffix: u64 = end_s
                .parse()
                .map_err(|_| PkgwallError::BadRequest(format!("invalid suffix range: {header}")))?;
            if let Some(total) = total_size {
                if suffix == 0 || total == 0 {
                    return Err(PkgwallError::RangeNotSatisfiable { size: total });
                }
                let start = total.saturating_sub(suffix);
                return Ok(Self {
                    start,
                    end_inclusive: Some(total - 1),
                });
            }
            return Err(PkgwallError::BadRequest(
                "suffix range requires known blob size".to_string(),
            ));
        }

        let start: u64 = start_s
            .parse()
            .map_err(|_| PkgwallError::BadRequest(format!("invalid range start: {header}")))?;
        let end_inclusive = if end_s.is_empty() {
            None
        } else {
            let end: u64 = end_s
                .parse()
                .map_err(|_| PkgwallError::BadRequest(format!("invalid range end: {header}")))?;
            if end < start {
                return Err(PkgwallError::BadRequest(format!(
                    "range end {end} < start {start}"
                )));
            }
            Some(end)
        };

        if let Some(total) = total_size {
            if start >= total {
                return Err(PkgwallError::RangeNotSatisfiable { size: total });
            }
        }

        Ok(Self {
            start,
            end_inclusive,
        })
    }

    /// Resolves `(start, end_inclusive, length)` against a known total size.
    pub fn resolve(&self, total_size: u64) -> Result<(u64, u64, u64)> {
        if total_size == 0 || self.start >= total_size {
            return Err(PkgwallError::RangeNotSatisfiable { size: total_size });
        }
        let end = self
            .end_inclusive
            .map(|e| e.min(total_size - 1))
            .unwrap_or(total_size - 1);
        if end < self.start {
            return Err(PkgwallError::RangeNotSatisfiable { size: total_size });
        }
        Ok((self.start, end, end - self.start + 1))
    }
}

/// Cache delivery classification for headers & telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CacheStatus {
    Hit,
    Miss,
    Stale,
    Bypass,
}

impl CacheStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Hit => "HIT",
            Self::Miss => "MISS",
            Self::Stale => "STALE",
            Self::Bypass => "BYPASS",
        }
    }
}

/// Indexed artifact mapping an ecosystem logical path to a CAS blob digest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedArtifact {
    pub id: String,
    pub ecosystem: Ecosystem,
    pub package_name: String,
    pub version: Option<String>,
    pub path: String,
    pub digest: BlobDigest,
    pub size: u64,
    pub content_type: String,
    pub etag: Option<String>,
    pub upstream_url: Option<String>,
    pub published_at: Option<DateTime<Utc>>,
    pub license: Option<String>,
    pub fetched_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_accessed_at: DateTime<Utc>,
    pub hit_count: u64,
    pub extra_json: Option<String>,
}

impl CachedArtifact {
    pub fn is_fresh(&self, now: DateTime<Utc>) -> bool {
        match self.expires_at {
            None => true,
            Some(exp) => now < exp,
        }
    }
}

/// Severity classification used across advisories, violations, and SARIF export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Self::Low => "note",
            Self::Medium => "warning",
            Self::High | Self::Critical => "error",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ViolationCategory {
    Quarantine,
    Malware,
    Advisory,
    Provenance,
    License,
}

impl fmt::Display for ViolationCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Quarantine => "quarantine",
            Self::Malware => "malware",
            Self::Advisory => "advisory",
            Self::Provenance => "provenance",
            Self::License => "license",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecisionOutcome {
    Allow,
    Warn,
    Quarantine,
    Block,
    Waived,
}

impl DecisionOutcome {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Block | Self::Quarantine)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Warn => "warn",
            Self::Quarantine => "quarantine",
            Self::Block => "block",
            Self::Waived => "waived",
        }
    }
}

impl fmt::Display for DecisionOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub rule_id: String,
    pub category: ViolationCategory,
    pub severity: Severity,
    pub message: String,
    pub reference_url: Option<String>,
    pub advisory_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallDecision {
    pub outcome: DecisionOutcome,
    pub ecosystem: Ecosystem,
    pub package_name: String,
    pub version: String,
    pub violations: Vec<PolicyViolation>,
    pub waiver_id: Option<String>,
    pub evaluated_at: DateTime<Utc>,
}

impl FirewallDecision {
    pub fn allow(
        ecosystem: Ecosystem,
        package_name: impl Into<String>,
        version: impl Into<String>,
    ) -> Self {
        Self {
            outcome: DecisionOutcome::Allow,
            ecosystem,
            package_name: package_name.into(),
            version: version.into(),
            violations: Vec::new(),
            waiver_id: None,
            evaluated_at: Utc::now(),
        }
    }

    pub fn summary(&self) -> String {
        if self.violations.is_empty() {
            return self.outcome.as_str().to_string();
        }
        self.violations
            .iter()
            .map(|v| format!("[{}] {}", v.rule_id, v.message))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceFormat {
    SigstoreBundle,
    CosignSimple,
    NpmAttestation,
    PypiPep740,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceBundle {
    pub format: ProvenanceFormat,
    /// Raw payload bytes (e.g., DSSE payload or artifact digest payload).
    pub payload: Vec<u8>,
    /// Signature bytes (DER/raw ECDSA or Ed25519).
    pub signature: Vec<u8>,
    /// Optional PEM-encoded public key.
    pub public_key_pem: Option<String>,
    /// Optional PEM-encoded X.509 signing certificate (Fulcio / Cosign).
    pub cert_pem: Option<String>,
    /// Optional Rekor transparency log entry ID.
    pub rekor_log_id: Option<String>,
    /// Optional raw JSON bundle (Sigstore v0.2/v0.3, npm attestation, PEP 740).
    pub raw_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageEvaluationInput {
    pub ecosystem: Ecosystem,
    pub package_name: String,
    pub version: String,
    pub digest: Option<String>,
    pub published_at: Option<DateTime<Utc>>,
    pub license: Option<String>,
    pub provenance_bundle: Option<ProvenanceBundle>,
    pub requested_by: Option<String>,
    pub source_ip: Option<String>,
}

impl PackageEvaluationInput {
    pub fn new(
        ecosystem: Ecosystem,
        package_name: impl Into<String>,
        version: impl Into<String>,
    ) -> Self {
        Self {
            ecosystem,
            package_name: package_name.into(),
            version: version.into(),
            digest: None,
            published_at: None,
            license: None,
            provenance_bundle: None,
            requested_by: None,
            source_ip: None,
        }
    }
}

/// Audited override / waiver allowing a package version through a specific policy rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaiverRecord {
    pub id: String,
    pub ecosystem: Ecosystem,
    pub package_pattern: String,
    pub version_pattern: String,
    pub rule_id: Option<String>,
    pub reason: String,
    pub approved_by: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
}

/// Vulnerability or malicious-package advisory ingested from OSV / OpenSSF.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvisoryRecord {
    pub id: String,
    pub source: String,
    pub ecosystem: Ecosystem,
    pub package_name: String,
    pub affected_versions: Vec<String>,
    pub summary: String,
    pub severity: Severity,
    pub is_malicious: bool,
    pub cvss_score: Option<f32>,
    pub reference_url: Option<String>,
    pub published_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

/// Tamper-evident hash-chained audit log entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: i64,
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub ecosystem: Ecosystem,
    pub package_name: String,
    pub version: Option<String>,
    pub action: String,
    pub outcome: DecisionOutcome,
    pub rule_ids: Vec<String>,
    pub reason: String,
    pub actor: Option<String>,
    pub client_ip: Option<String>,
    pub waiver_id: Option<String>,
    pub digest: Option<String>,
    pub prev_hash: String,
    pub event_hash: String,
}

impl AuditEvent {
    pub const GENESIS_HASH: &'static str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    /// Computes canonical SHA-256 hash chaining `prev_hash` and all immutable event fields
    /// using length-prefixed framing to prevent delimiter ambiguity.
    pub fn compute_hash(&self) -> String {
        fn update_field(hasher: &mut Sha256, value: &str) {
            hasher.update(value.len().to_string().as_bytes());
            hasher.update(b":");
            hasher.update(value.as_bytes());
            hasher.update(b"|");
        }

        let mut hasher = Sha256::new();
        update_field(&mut hasher, &self.prev_hash);
        update_field(&mut hasher, &self.id);
        update_field(&mut hasher, &self.timestamp.to_rfc3339());
        update_field(&mut hasher, self.ecosystem.as_str());
        update_field(&mut hasher, &self.package_name);
        update_field(&mut hasher, self.version.as_deref().unwrap_or(""));
        update_field(&mut hasher, &self.action);
        update_field(&mut hasher, self.outcome.as_str());
        update_field(&mut hasher, &self.rule_ids.join(","));
        update_field(&mut hasher, &self.reason);
        update_field(&mut hasher, self.actor.as_deref().unwrap_or(""));
        update_field(&mut hasher, self.client_ip.as_deref().unwrap_or(""));
        update_field(&mut hasher, self.waiver_id.as_deref().unwrap_or(""));
        update_field(&mut hasher, self.digest.as_deref().unwrap_or(""));
        hex::encode(hasher.finalize())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditQuery {
    pub ecosystem: Option<Ecosystem>,
    pub outcome: Option<DecisionOutcome>,
    pub package_name: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub limit: usize,
    pub offset: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheStats {
    pub total_blobs: u64,
    pub total_bytes: u64,
    pub total_artifacts: u64,
    pub total_advisories: u64,
    pub total_waivers: u64,
    pub total_audit_events: u64,
}
