use crate::types::FirewallDecision;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, PkgwallError>;

#[derive(Debug, Error)]
pub enum PkgwallError {
    #[error("resource not found: {0}")]
    NotFound(String),

    #[error("upstream returned HTTP {status}: {message}")]
    Upstream { status: u16, message: String },

    #[error("upstream unavailable: {0}")]
    UpstreamUnavailable(String),

    #[error("outbound request blocked in air-gapped mode: {url}")]
    AirGappedBlocked { url: String },

    #[error("supply-chain firewall blocked {ecosystem}:{package}@{version}: {reason}",
        ecosystem = decision.ecosystem,
        package = decision.package_name,
        version = decision.version,
        reason = decision.summary())]
    FirewallBlocked { decision: Box<FirewallDecision> },

    #[error("digest mismatch: expected {expected}, actual {actual}")]
    DigestMismatch { expected: String, actual: String },

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("range not satisfiable for size {size}")]
    RangeNotSatisfiable { size: u64 },

    #[error("storage error: {0}")]
    Storage(String),

    #[error("metadata error: {0}")]
    Metadata(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl PkgwallError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::NotFound(_) => 404,
            Self::Upstream { status, .. } => *status,
            Self::UpstreamUnavailable(_) => 502,
            Self::AirGappedBlocked { .. } => 503,
            Self::FirewallBlocked { .. } => 403,
            Self::DigestMismatch { .. } => 502,
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::BadRequest(_) => 400,
            Self::RangeNotSatisfiable { .. } => 416,
            Self::Storage(_) | Self::Metadata(_) | Self::Config(_) | Self::Internal(_) => 500,
        }
    }
}
