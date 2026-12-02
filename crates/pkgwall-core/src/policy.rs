use crate::types::{DecisionOutcome, Ecosystem};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Supply-chain firewall enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnforcementMode {
    #[default]
    Enforce,
    Audit,
    Disabled,
}

/// Action taken when a policy rule triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyAction {
    #[default]
    Block,
    Quarantine,
    Warn,
}

/// Provenance verification mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProvenanceMode {
    #[default]
    Warn,
    Block,
}

/// Top-level Policy-as-Code TOML configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub mode: EnforcementMode,
    pub quarantine: QuarantinePolicy,
    pub malware: MalwarePolicy,
    pub provenance: ProvenancePolicy,
    pub license: LicensePolicy,
    pub webhooks: WebhookConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QuarantinePolicy {
    pub enabled: bool,
    /// Minimum release age in hours before a package version is allowed (e.g., 72h).
    pub min_age_hours: u64,
    pub action: PolicyAction,
    /// Scoped allowlist patterns, e.g. `"npm:@internal/*"`, `"pypi:my-*"`, `"cargo:my-crate"`.
    pub allowlist: Vec<String>,
    /// Ecosystems subject to release quarantine (empty = all ecosystems).
    pub ecosystems: Vec<Ecosystem>,
}

impl Default for QuarantinePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            min_age_hours: 72,
            action: PolicyAction::Quarantine,
            allowlist: Vec::new(),
            ecosystems: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MalwarePolicy {
    pub enabled: bool,
    /// Always block known malicious packages (OpenSSF MAL-* advisories).
    pub block_malicious: bool,
    /// Block packages with critical severity advisories.
    pub block_critical_advisories: bool,
    /// Optional CVSS threshold (0.0 - 10.0) above which packages are blocked.
    pub min_cvss_block: Option<f32>,
    pub feeds: Vec<FeedSourceConfig>,
    pub sync_interval_secs: u64,
    pub offline_bundle_path: Option<PathBuf>,
}

impl Default for MalwarePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            block_malicious: true,
            block_critical_advisories: true,
            min_cvss_block: Some(9.0),
            feeds: vec![FeedSourceConfig::default_osv_malicious()],
            sync_interval_secs: 3600,
            offline_bundle_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedSourceConfig {
    pub name: String,
    pub kind: FeedKind,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl FeedSourceConfig {
    pub fn default_osv_malicious() -> Self {
        Self {
            name: "openssf-malicious-packages".to_string(),
            kind: FeedKind::OsvZip,
            url: "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip".to_string(),
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedKind {
    OsvZip,
    OsvJson,
    OfflineBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProvenancePolicy {
    pub enabled: bool,
    pub mode: ProvenanceMode,
    /// Trusted public keys (PEM) for Sigstore/Cosign/ECDSA/Ed25519 verification.
    pub trusted_public_keys: Vec<TrustedKeyConfig>,
    /// Optional Fulcio / Sigstore root CA certificates (PEM) for keyless OIDC verification.
    pub trusted_root_certs_pem: Vec<String>,
    /// Allowed OIDC issuers in keyless Fulcio certificates (e.g., `https://token.actions.githubusercontent.com`).
    pub allowed_oidc_issuers: Vec<String>,
    /// Allowed OIDC identity SAN globs (e.g., `https://github.com/org/*`).
    pub allowed_identities: Vec<String>,
    /// Require a Rekor transparency log entry when using keyless verification.
    pub require_rekor_entry: bool,
    /// Ecosystems requiring provenance attestations when enabled.
    pub require_ecosystems: Vec<Ecosystem>,
    /// Glob patterns exempted from provenance requirements.
    pub allow_unsigned: Vec<String>,
}

impl Default for ProvenancePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: ProvenanceMode::Warn,
            trusted_public_keys: Vec::new(),
            trusted_root_certs_pem: Vec::new(),
            allowed_oidc_issuers: Vec::new(),
            allowed_identities: Vec::new(),
            require_rekor_entry: false,
            require_ecosystems: Vec::new(),
            allow_unsigned: Vec::new(),
        }
    }
}

/// Real-time webhook alerting configuration for firewall decisions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WebhookConfig {
    pub enabled: bool,
    /// Destination HTTP/HTTPS webhook URLs.
    pub urls: Vec<String>,
    /// Optional HMAC-SHA256 shared secret for signing `X-Pkgwall-Signature-256`.
    pub secret: Option<String>,
    /// Outcomes triggering alerts (empty defaults to `[Block, Quarantine]`).
    pub outcomes: Vec<DecisionOutcome>,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            urls: Vec::new(),
            secret: None,
            outcomes: vec![DecisionOutcome::Block, DecisionOutcome::Quarantine],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedKeyConfig {
    pub id: String,
    pub algorithm: String,
    pub public_key_pem: String,
    #[serde(default)]
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LicensePolicy {
    pub enabled: bool,
    /// Allowed SPDX license identifiers (empty = allow all not explicitly denied).
    pub allow: Vec<String>,
    /// Denied SPDX license identifiers (e.g., `["AGPL-3.0-only", "GPL-3.0-only"]`).
    pub deny: Vec<String>,
    /// Action when a package has no declared license and `require_known` is true.
    pub require_known: bool,
    pub action: PolicyAction,
}

impl Default for LicensePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            allow: Vec::new(),
            deny: Vec::new(),
            require_known: false,
            action: PolicyAction::Block,
        }
    }
}

fn default_true() -> bool {
    true
}
