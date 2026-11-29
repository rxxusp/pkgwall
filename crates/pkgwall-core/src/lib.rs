//! Core domain types, traits, configuration, policy-as-code schema, and telemetry for `pkgwall`.

pub mod config;
pub mod error;
pub mod policy;
pub mod telemetry;
pub mod traits;
pub mod types;

pub use config::*;
pub use error::{PkgwallError, Result};
pub use policy::*;
pub use telemetry::{EcosystemCounters, Telemetry, TelemetrySnapshot};
pub use traits::{
    BlobStore, FetchRequest, FetchResponse, FetchResponseMeta, FirewallEvaluator, MetadataStore,
    ProxyEngine, RawUpstreamResponse,
};
pub use types::*;
