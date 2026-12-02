use crate::error::{PkgwallError, Result};
use crate::policy::PolicyConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PkgwallConfig {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub metadata: MetadataConfig,
    pub upstreams: UpstreamsConfig,
    pub auth: AuthConfig,
    pub policy: PolicyConfig,
    pub policy_path: Option<PathBuf>,
    pub observability: ObservabilityConfig,
}

impl PkgwallConfig {
    /// Loads a `PkgwallConfig` from a TOML file, resolving `policy_path` if specified.
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            PkgwallError::Config(format!("failed to read config {}: {e}", path.display()))
        })?;
        let mut cfg: Self = toml::from_str(&raw).map_err(|e| {
            PkgwallError::Config(format!("invalid TOML config {}: {e}", path.display()))
        })?;
        if let Some(ref policy_file) = cfg.policy_path {
            let resolved = if policy_file.is_absolute() {
                policy_file.clone()
            } else {
                path.parent().unwrap_or(Path::new(".")).join(policy_file)
            };
            let policy_raw = std::fs::read_to_string(&resolved).map_err(|e| {
                PkgwallError::Config(format!(
                    "failed to read policy file {}: {e}",
                    resolved.display()
                ))
            })?;
            cfg.policy = toml::from_str(&policy_raw).map_err(|e| {
                PkgwallError::Config(format!("invalid TOML policy {}: {e}", resolved.display()))
            })?;
        }
        Ok(cfg)
    }

    pub fn to_toml_string(&self) -> Result<String> {
        toml::to_string_pretty(self)
            .map_err(|e| PkgwallError::Config(format!("failed to serialize config: {e}")))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub bind: String,
    /// Publicly reachable base URL used when rewriting package tarball/index URLs
    /// (e.g. `http://localhost:8080`). When unset, derived from incoming `Host` header.
    pub public_url: Option<String>,
    /// True air-gapped mirror mode: guarantees ZERO outbound network calls.
    pub airgapped: bool,
    /// Bounded streaming buffer size per active transfer (default 64 KiB).
    pub stream_chunk_size: usize,
    /// Max concurrent upstream transfers.
    pub max_concurrent_streams: usize,
    /// Upstream HTTP connect + response-header timeout in seconds.
    pub upstream_timeout_secs: u64,
    /// Optional TLS / mTLS configuration.
    pub tls: Option<TlsConfig>,
    /// Enable Phase-2 hosted private registry push/publish endpoints (`PUT`/`POST`).
    pub enable_hosted_push: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8080".to_string(),
            public_url: None,
            airgapped: false,
            stream_chunk_size: 64 * 1024,
            max_concurrent_streams: 256,
            upstream_timeout_secs: 30,
            tls: None,
            enable_hosted_push: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    /// When set, enables mutual TLS (mTLS) requiring client certificates signed by this CA bundle.
    pub client_ca_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "lowercase")]
pub enum StorageConfig {
    Local {
        root: PathBuf,
        max_size_bytes: Option<u64>,
    },
    S3 {
        bucket: String,
        endpoint: Option<String>,
        #[serde(default = "default_region")]
        region: String,
        prefix: Option<String>,
        access_key_id: Option<String>,
        secret_access_key: Option<String>,
        #[serde(default)]
        session_token: Option<String>,
        #[serde(default)]
        path_style: bool,
        temp_dir: Option<PathBuf>,
    },
    Gcs {
        bucket: String,
        endpoint: Option<String>,
        prefix: Option<String>,
        bearer_token: Option<String>,
        temp_dir: Option<PathBuf>,
    },
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self::Local {
            root: PathBuf::from("./pkgwall-data/blobs"),
            max_size_bytes: None,
        }
    }
}

fn default_region() -> String {
    "us-east-1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "lowercase")]
pub enum MetadataConfig {
    Sqlite {
        path: PathBuf,
    },
    Postgres {
        url: String,
        #[serde(default = "default_pg_pool")]
        max_connections: u32,
        #[serde(default)]
        tls: bool,
        #[serde(default)]
        ca_cert_path: Option<PathBuf>,
    },
}

impl Default for MetadataConfig {
    fn default() -> Self {
        Self::Sqlite {
            path: PathBuf::from("./pkgwall-data/pkgwall.db"),
        }
    }
}

fn default_pg_pool() -> u32 {
    16
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamsConfig {
    pub oci: OciUpstreamConfig,
    pub npm: UpstreamEndpointConfig,
    pub pypi: UpstreamEndpointConfig,
    pub cargo: CargoUpstreamConfig,
    pub maven: UpstreamEndpointConfig,
    pub go: GoUpstreamConfig,
    pub nuget: NugetUpstreamConfig,
}

impl Default for UpstreamsConfig {
    fn default() -> Self {
        Self {
            oci: OciUpstreamConfig::default(),
            npm: UpstreamEndpointConfig {
                url: "https://registry.npmjs.org".to_string(),
                ..UpstreamEndpointConfig::default()
            },
            pypi: UpstreamEndpointConfig {
                url: "https://pypi.org".to_string(),
                ..UpstreamEndpointConfig::default()
            },
            cargo: CargoUpstreamConfig::default(),
            maven: UpstreamEndpointConfig {
                url: "https://repo1.maven.org/maven2".to_string(),
                ..UpstreamEndpointConfig::default()
            },
            go: GoUpstreamConfig::default(),
            nuget: NugetUpstreamConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GoUpstreamConfig {
    pub url: String,
    pub sumdb_url: String,
    pub metadata_ttl_secs: u64,
    pub stale_while_revalidate_secs: u64,
    pub auth_token: Option<String>,
}

impl Default for GoUpstreamConfig {
    fn default() -> Self {
        Self {
            url: "https://proxy.golang.org".to_string(),
            sumdb_url: "https://sum.golang.org".to_string(),
            metadata_ttl_secs: 300,
            stale_while_revalidate_secs: 86_400,
            auth_token: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NugetUpstreamConfig {
    pub url: String,
    pub flatcontainer_url: String,
    pub registration_url: String,
    pub metadata_ttl_secs: u64,
    pub stale_while_revalidate_secs: u64,
    pub auth_token: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl Default for NugetUpstreamConfig {
    fn default() -> Self {
        Self {
            url: "https://api.nuget.org/v3/index.json".to_string(),
            flatcontainer_url: "https://api.nuget.org/v3-flatcontainer".to_string(),
            registration_url: "https://api.nuget.org/v3/registration5-gz-semver2".to_string(),
            metadata_ttl_secs: 300,
            stale_while_revalidate_secs: 86_400,
            auth_token: None,
            username: None,
            password: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OciUpstreamConfig {
    pub default_registry: String,
    pub registries: BTreeMap<String, UpstreamEndpointConfig>,
    pub manifest_ttl_secs: u64,
    pub stale_while_revalidate_secs: u64,
}

impl Default for OciUpstreamConfig {
    fn default() -> Self {
        Self {
            default_registry: "https://registry-1.docker.io".to_string(),
            registries: BTreeMap::new(),
            manifest_ttl_secs: 300,
            stale_while_revalidate_secs: 86_400,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamEndpointConfig {
    pub url: String,
    pub metadata_ttl_secs: u64,
    pub stale_while_revalidate_secs: u64,
    pub auth_token: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl Default for UpstreamEndpointConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            metadata_ttl_secs: 300,
            stale_while_revalidate_secs: 86_400,
            auth_token: None,
            username: None,
            password: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CargoUpstreamConfig {
    pub index_url: String,
    pub dl_url: String,
    pub metadata_ttl_secs: u64,
    pub stale_while_revalidate_secs: u64,
    pub auth_token: Option<String>,
}

impl Default for CargoUpstreamConfig {
    fn default() -> Self {
        Self {
            index_url: "https://index.crates.io".to_string(),
            dl_url: "https://static.crates.io/crates".to_string(),
            metadata_ttl_secs: 300,
            stale_while_revalidate_secs: 86_400,
            auth_token: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    pub enabled: bool,
    pub allow_anonymous_pulls: bool,
    pub oidc: Option<OidcConfig>,
    pub tokens: Vec<ApiTokenConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcConfig {
    pub issuer: String,
    pub audience: String,
    pub jwks_url: Option<String>,
    /// Optional HS256 shared secret (convenient for local/CI JWT testing).
    pub hs256_secret: Option<String>,
    /// Optional static RSA/EC public key PEM.
    pub public_key_pem: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiTokenConfig {
    pub id: String,
    pub name: String,
    /// Hex-encoded SHA-256 hash of the raw bearer/basic secret token.
    pub sha256_hash: String,
    /// Scopes such as `"pull:*"`, `"pull:npm"`, `"admin:waiver"`, `"admin:audit"`, `"metrics:read"`.
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ObservabilityConfig {
    pub metrics_enabled: bool,
    pub log_level: String,
    pub json_logs: bool,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            metrics_enabled: true,
            log_level: "info".to_string(),
            json_logs: false,
        }
    }
}
