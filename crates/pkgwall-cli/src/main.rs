mod migrate;
mod scan;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use pkgwall_core::{
    AdvisoryRecord, AuditEvent, AuditQuery, DecisionOutcome, Ecosystem, FirewallEvaluator,
    MetadataStore, PackageEvaluationInput, PkgwallConfig, PolicyConfig, Telemetry, WaiverRecord,
};
use pkgwall_firewall::{
    export_offline_feed_bundle, export_sarif, export_sarif_from_audit, import_offline_feed_bundle,
    spawn_background_feed_sync, sync_feeds, SupplyChainFirewall,
};
use pkgwall_meta::build_metadata_store;
use pkgwall_proxy::StreamingProxy;
use pkgwall_server::{
    audit_events_to_csv, audit_events_to_ndjson, hash_token_hex, serve, ServerState,
};
use pkgwall_storage::{build_blob_store, export_mirror_bundle, import_mirror_bundle};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "pkgwall",
    version,
    about = "Unified enterprise package proxy, cache, and supply-chain firewall"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the pkgwall HTTP/HTTPS/mTLS proxy and admin server
    Serve(ServeArgs),
    /// Generate starter pkgwall.toml and policy.toml files
    Init(InitArgs),
    /// Evaluate or manage supply-chain firewall policies
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },
    /// Sync vulnerability & malicious-package advisory feeds
    Feed {
        #[command(subcommand)]
        command: FeedCommands,
    },
    /// Export or import air-gapped mirror bundles (.tar.gz)
    Mirror {
        #[command(subcommand)]
        command: MirrorCommands,
    },
    /// Query or verify the tamper-evident audit log
    Audit(AuditArgs),
    /// Manage audited policy waivers
    Waiver {
        #[command(subcommand)]
        command: WaiverCommands,
    },
    /// Generate or hash scoped API tokens
    Token {
        #[command(subcommand)]
        command: TokenCommands,
    },
    /// Launch the live interactive terminal dashboard
    Tui(TuiArgs),
    /// Migrate repository configs and warm artifacts from Artifactory or Nexus 3
    Migrate(migrate::MigrateArgs),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum InitPreset {
    /// 72h release cooldown + OSV/OpenSSF malware blocking (ideal for laptops, CI, and AI agents)
    #[value(name = "supply-chain-shield")]
    SupplyChainShield,
    /// Fast pull-through CI cache with malware blocking and audit-only quarantine
    #[value(name = "ci-cache")]
    CiCache,
    /// Zero-outbound air-gapped mirror mode with offline advisory bundle support
    #[value(name = "airgapped")]
    Airgapped,
}

#[derive(Args)]
struct ServeArgs {
    /// Path to pkgwall.toml (uses zero-config defaults if absent)
    #[arg(long, default_value = "pkgwall.toml")]
    config: PathBuf,
    /// Override listen address (e.g., 0.0.0.0:8080)
    #[arg(long)]
    bind: Option<String>,
    /// Enable true air-gapped mirror mode (zero outbound network calls)
    #[arg(long)]
    airgapped: bool,
    /// Override policy TOML file path
    #[arg(long)]
    policy: Option<PathBuf>,
}

#[derive(Args)]
struct InitArgs {
    /// Output path for pkgwall configuration TOML
    #[arg(long, default_value = "pkgwall.toml")]
    output: PathBuf,
    /// Output path for policy-as-code TOML
    #[arg(long, default_value = "policy.toml")]
    policy_output: PathBuf,
    /// Policy & caching preset (`supply-chain-shield`, `ci-cache`, or `airgapped`)
    #[arg(long, value_enum, default_value_t = InitPreset::SupplyChainShield)]
    preset: InitPreset,
    /// Front an existing JFrog Artifactory base URL on Day 1 (e.g., https://artifactory.corp/artifactory)
    #[arg(long, conflicts_with = "upstream_nexus")]
    upstream_artifactory: Option<String>,
    /// Front an existing Sonatype Nexus 3 base URL on Day 1 (e.g., https://nexus.corp)
    #[arg(long, conflicts_with = "upstream_artifactory")]
    upstream_nexus: Option<String>,
    /// Generate configuration for air-gapped mirror mode (shorthand for --preset airgapped)
    #[arg(long)]
    airgapped: bool,
    /// Overwrite existing files
    #[arg(long)]
    force: bool,
}

#[derive(Subcommand)]
enum PolicyCommands {
    /// Evaluate a package against policy rules and advisory feeds
    Check(PolicyCheckArgs),
    /// Scan a lockfile, manifest, SBOM, or workspace directory against firewall policy
    Scan(scan::PolicyScanArgs),
}

#[derive(Args)]
struct PolicyCheckArgs {
    #[arg(long)]
    ecosystem: String,
    #[arg(long)]
    package: String,
    #[arg(long)]
    version: String,
    #[arg(long)]
    published_at: Option<String>,
    #[arg(long)]
    license: Option<String>,
    #[arg(long)]
    digest: Option<String>,
    #[arg(long, default_value = "pkgwall.toml")]
    config: PathBuf,
    /// Write SARIF 2.1.0 output to file
    #[arg(long)]
    sarif: Option<PathBuf>,
}

#[derive(Subcommand)]
enum FeedCommands {
    /// Sync online OSV/OpenSSF feeds or import/export an offline bundle
    Sync(FeedSyncArgs),
}

#[derive(Args)]
struct FeedSyncArgs {
    #[arg(long, default_value = "pkgwall.toml")]
    config: PathBuf,
    /// Import advisories from an offline bundle instead of fetching upstream
    #[arg(long)]
    offline_bundle: Option<PathBuf>,
    /// Export synced advisories to an offline bundle path
    #[arg(long)]
    export_bundle: Option<PathBuf>,
}

#[derive(Subcommand)]
enum MirrorCommands {
    /// Export cached artifacts, blobs, and advisories to a .tar.gz air-gapped bundle
    Export(MirrorExportArgs),
    /// Import an air-gapped .tar.gz bundle into local storage and metadata
    Import(MirrorImportArgs),
}

#[derive(Args)]
struct MirrorExportArgs {
    #[arg(long)]
    output: PathBuf,
    #[arg(long)]
    ecosystem: Option<String>,
    #[arg(long, default_value = "pkgwall.toml")]
    config: PathBuf,
}

#[derive(Args)]
struct MirrorImportArgs {
    #[arg(long)]
    input: PathBuf,
    #[arg(long, default_value = "pkgwall.toml")]
    config: PathBuf,
}

#[derive(Args)]
struct AuditArgs {
    #[arg(long, default_value = "pkgwall.toml")]
    config: PathBuf,
    #[arg(long)]
    ecosystem: Option<String>,
    #[arg(long)]
    outcome: Option<String>,
    #[arg(long, default_value_t = 50)]
    limit: usize,
    /// Verify the tamper-evident SHA-256 audit hash chain
    #[arg(long)]
    verify: bool,
    /// Write matching events to a SARIF 2.1.0 report (GitHub Code Scanning)
    #[arg(long)]
    sarif: Option<PathBuf>,
    /// Output audit events as structured JSON
    #[arg(long, conflicts_with_all = ["csv", "ndjson"])]
    json: bool,
    /// Output audit events as RFC 4180 CSV (compliance / spreadsheet export)
    #[arg(long, conflicts_with_all = ["json", "ndjson"])]
    csv: bool,
    /// Output audit events as NDJSON (Splunk / Datadog SIEM ingestion)
    #[arg(long, conflicts_with_all = ["json", "csv"])]
    ndjson: bool,
    /// Optional file path to write JSON/CSV/NDJSON output instead of stdout
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Subcommand)]
enum WaiverCommands {
    /// Add an audited policy waiver
    Add(WaiverAddArgs),
    /// List policy waivers
    List(WaiverListArgs),
    /// Revoke an active waiver by ID
    Revoke(WaiverRevokeArgs),
}

#[derive(Args)]
struct WaiverAddArgs {
    #[arg(long)]
    ecosystem: String,
    #[arg(long)]
    package: String,
    #[arg(long, default_value = "*")]
    version: String,
    #[arg(long)]
    rule: Option<String>,
    #[arg(long)]
    reason: String,
    #[arg(long, default_value = "cli-admin")]
    approved_by: String,
    #[arg(long, default_value_t = 168)]
    ttl_hours: u64,
    #[arg(long, default_value = "pkgwall.toml")]
    config: PathBuf,
}

#[derive(Args)]
struct WaiverListArgs {
    #[arg(long)]
    include_revoked: bool,
    #[arg(long)]
    json: bool,
    #[arg(long, default_value = "pkgwall.toml")]
    config: PathBuf,
}

#[derive(Args)]
struct WaiverRevokeArgs {
    id: String,
    /// Identity of the person/system revoking this waiver (recorded in tamper-evident audit log)
    #[arg(long, default_value = "cli-admin")]
    revoked_by: String,
    /// Optional audit reason for revocation
    #[arg(long, default_value = "manual revocation")]
    reason: String,
    #[arg(long, default_value = "pkgwall.toml")]
    config: PathBuf,
}

#[derive(Subcommand)]
enum TokenCommands {
    /// Compute the SHA-256 hex digest of a raw API token for pkgwall.toml
    Hash { raw_token: String },
}

#[derive(Args)]
struct TuiArgs {
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    url: String,
    #[arg(long, env = "PKGWALL_TOKEN")]
    token: Option<String>,
    #[arg(long, default_value_t = 1000)]
    refresh_ms: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Serve(args) => cmd_serve(args).await,
        Commands::Init(args) => cmd_init(args),
        Commands::Policy { command } => match command {
            PolicyCommands::Check(args) => cmd_policy_check(args).await,
            PolicyCommands::Scan(args) => scan::cmd_policy_scan(args).await,
        },
        Commands::Feed { command } => match command {
            FeedCommands::Sync(args) => cmd_feed_sync(args).await,
        },
        Commands::Mirror { command } => match command {
            MirrorCommands::Export(args) => cmd_mirror_export(args).await,
            MirrorCommands::Import(args) => cmd_mirror_import(args).await,
        },
        Commands::Audit(args) => cmd_audit(args).await,
        Commands::Waiver { command } => match command {
            WaiverCommands::Add(args) => cmd_waiver_add(args).await,
            WaiverCommands::List(args) => cmd_waiver_list(args).await,
            WaiverCommands::Revoke(args) => cmd_waiver_revoke(args).await,
        },
        Commands::Token { command } => match command {
            TokenCommands::Hash { raw_token } => {
                println!("{}", hash_token_hex(&raw_token));
                Ok(())
            }
        },
        Commands::Tui(args) => pkgwall_tui::run_tui(args.url, args.token, args.refresh_ms).await,
        Commands::Migrate(args) => migrate::run_migrate(args).await,
    }
}

fn load_config_or_default(path: &Path) -> Result<PkgwallConfig> {
    if path.exists() {
        PkgwallConfig::from_file(path).map_err(|e| anyhow::anyhow!("{e}"))
    } else {
        Ok(PkgwallConfig::default())
    }
}

fn init_tracing(cfg: &PkgwallConfig) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(cfg.observability.log_level.clone()));
    if cfg.observability.json_logs {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    }
}

async fn cmd_serve(args: ServeArgs) -> Result<()> {
    let mut cfg = load_config_or_default(&args.config)?;
    if let Some(bind) = args.bind {
        cfg.server.bind = bind;
    }
    if args.airgapped {
        cfg.server.airgapped = true;
    }
    if let Some(ref policy_path) = args.policy {
        let raw = std::fs::read_to_string(policy_path)
            .with_context(|| format!("failed to read policy {}", policy_path.display()))?;
        let policy: PolicyConfig = toml::from_str(&raw)
            .with_context(|| format!("invalid policy TOML {}", policy_path.display()))?;
        cfg.policy = policy;
    }

    init_tracing(&cfg);

    let config = Arc::new(cfg);
    let storage = build_blob_store(&config.storage)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let metadata = build_metadata_store(&config.metadata)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let telemetry = Arc::new(Telemetry::new());
    let firewall = Arc::new(SupplyChainFirewall::new(
        config.policy.clone(),
        metadata.clone(),
        telemetry.clone(),
    ));
    let proxy = Arc::new(
        StreamingProxy::new(
            config.clone(),
            storage.clone(),
            metadata.clone(),
            telemetry.clone(),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?,
    );

    let feed_handle = spawn_background_feed_sync(
        config.policy.clone(),
        metadata.clone(),
        config.server.airgapped,
    );

    let eviction_handle = match config.storage {
        pkgwall_core::StorageConfig::Local {
            max_size_bytes: Some(max_bytes),
            ..
        } if max_bytes > 0 => Some(pkgwall_storage::spawn_background_eviction(
            storage.clone(),
            metadata.clone(),
            max_bytes,
            std::time::Duration::from_secs(60),
        )),
        _ => None,
    };

    #[cfg(unix)]
    let sighup_handle = {
        let cfg_path = args.config.clone();
        let policy_override = args.policy.clone();
        let fw = firewall.clone();
        let md = metadata.clone();
        Some(tokio::spawn(async move {
            let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            else {
                return;
            };
            while sig.recv().await.is_some() {
                let new_policy_res: anyhow::Result<PolicyConfig> = match &policy_override {
                    Some(p) => std::fs::read_to_string(p)
                        .with_context(|| format!("failed reading policy {}", p.display()))
                        .and_then(|raw| toml::from_str(&raw).map_err(Into::into)),
                    None => PkgwallConfig::from_file(&cfg_path)
                        .map(|c| c.policy)
                        .map_err(|e| anyhow::anyhow!("{e}")),
                };
                match new_policy_res {
                    Ok(policy) => {
                        if let Err(e) = fw.reload_policy(policy) {
                            tracing::error!(error = %e, "SIGHUP policy reload failed");
                        } else {
                            let gen = fw.policy_generation();
                            info!(generation = gen, "reloaded firewall policy via SIGHUP");
                            let _ = append_cli_audit_event(
                                md.as_ref(),
                                Ecosystem::Npm,
                                "policy",
                                None,
                                "policy_reload",
                                DecisionOutcome::Allow,
                                Vec::new(),
                                format!("Reloaded firewall policy via SIGHUP (generation={gen})"),
                                "sighup".to_string(),
                                None,
                            )
                            .await;
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "failed reading updated policy on SIGHUP");
                    }
                }
            }
        }))
    };

    let state = ServerState::with_config_path(
        config.clone(),
        storage,
        metadata,
        proxy,
        firewall,
        telemetry,
        Some(args.config.clone()),
    );

    info!(
        bind = %config.server.bind,
        airgapped = config.server.airgapped,
        "starting pkgwall server"
    );

    serve(config, state, shutdown_signal())
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    if let Some(handle) = feed_handle {
        handle.abort();
    }
    if let Some(handle) = eviction_handle {
        handle.abort();
    }
    #[cfg(unix)]
    if let Some(handle) = sighup_handle {
        handle.abort();
    }

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn cmd_init(args: InitArgs) -> Result<()> {
    if !args.force {
        if args.output.exists() {
            bail!(
                "{} already exists (pass --force to overwrite)",
                args.output.display()
            );
        }
        if args.policy_output.exists() {
            bail!(
                "{} already exists (pass --force to overwrite)",
                args.policy_output.display()
            );
        }
    }

    let preset = if args.airgapped {
        InitPreset::Airgapped
    } else {
        args.preset
    };
    let airgapped = preset == InitPreset::Airgapped;

    let (oci_url, npm_url, pypi_url, cargo_idx, cargo_dl, maven_url) =
        if let Some(ref base) = args.upstream_artifactory {
            let b = base.trim_end_matches('/');
            (
                format!("{b}/api/docker/docker-virtual"),
                format!("{b}/api/npm/npm-virtual"),
                format!("{b}/api/pypi/pypi-virtual"),
                format!("{b}/api/cargo/cargo-virtual/index"),
                format!("{b}/api/cargo/cargo-virtual/crates/{{crate}}/{{crate}}-{{version}}.crate"),
                format!("{b}/libs-release"),
            )
        } else if let Some(ref base) = args.upstream_nexus {
            let b = base.trim_end_matches('/');
            (
                format!("{b}/repository/docker-group"),
                format!("{b}/repository/npm-group"),
                format!("{b}/repository/pypi-group"),
                format!("{b}/repository/cargo-group/index"),
                format!("{b}/repository/cargo-group/crates/{{crate}}/{{crate}}-{{version}}.crate"),
                format!("{b}/repository/maven-public"),
            )
        } else {
            (
                "https://registry-1.docker.io".to_string(),
                "https://registry.npmjs.org".to_string(),
                "https://pypi.org".to_string(),
                "https://index.crates.io".to_string(),
                "https://static.crates.io/crates".to_string(),
                "https://repo1.maven.org/maven2".to_string(),
            )
        };

    // Use forward slashes in TOML path so Windows paths parse cleanly without escape issues.
    let policy_rel = args.policy_output.to_string_lossy().replace('\\', "/");
    let metadata_ttl = match preset {
        InitPreset::CiCache => 600,
        _ => 300,
    };
    let preset_label = match preset {
        InitPreset::SupplyChainShield => "supply-chain-shield",
        InitPreset::CiCache => "ci-cache",
        InitPreset::Airgapped => "airgapped",
    };

    let cfg_content = format!(
        r#"# pkgwall configuration (preset: {preset_label})
# See docs/quickstart.md and docs/configuration.md for all options.

policy_path = "{policy_rel}"

[server]
bind = "127.0.0.1:8080"
airgapped = {airgapped}
stream_chunk_size = 65536
max_concurrent_streams = 256
upstream_timeout_secs = 30

[storage]
backend = "local"
root = "./pkgwall-data/blobs"
# max_size_bytes = 10737418240  # 10 GiB optional LRU eviction cap

[metadata]
backend = "sqlite"
path = "./pkgwall-data/pkgwall.db"

[upstreams.oci]
default_registry = "{oci_url}"
manifest_ttl_secs = {metadata_ttl}
stale_while_revalidate_secs = 86400

[upstreams.npm]
url = "{npm_url}"
metadata_ttl_secs = {metadata_ttl}

[upstreams.pypi]
url = "{pypi_url}"
metadata_ttl_secs = {metadata_ttl}

[upstreams.cargo]
index_url = "{cargo_idx}"
dl_url = "{cargo_dl}"
metadata_ttl_secs = {metadata_ttl}

[upstreams.maven]
url = "{maven_url}"
metadata_ttl_secs = {metadata_ttl}

[upstreams.go]
url = "https://proxy.golang.org"
sumdb_url = "https://sum.golang.org"
metadata_ttl_secs = {metadata_ttl}

[upstreams.nuget]
url = "https://api.nuget.org/v3/index.json"
flatcontainer_url = "https://api.nuget.org/v3-flatcontainer"
registration_url = "https://api.nuget.org/v3/registration5-gz-semver2"
metadata_ttl_secs = {metadata_ttl}

[auth]
enabled = false
allow_anonymous_pulls = false

# Generate a token hash with: pkgwall token hash <raw-token>
# [[auth.tokens]]
# id = "ci-admin"
# name = "CI Admin"
# sha256_hash = "..."
# scopes = ["pull:*", "admin:*", "metrics:read"]

[observability]
metrics_enabled = true
log_level = "info"
json_logs = false
"#
    );

    let policy_content = match preset {
        InitPreset::SupplyChainShield => {
            r#"# pkgwall Policy-as-Code rules (preset: supply-chain-shield)
# Recommended Day-1 guardrail for developer laptops, CI runners, and AI coding agents.
mode = "enforce"  # "enforce" | "audit" | "disabled"

[quarantine]
enabled = true
min_age_hours = 72
action = "quarantine"
allowlist = []
ecosystems = []

[malware]
enabled = true
block_malicious = true
block_critical_advisories = true
min_cvss_block = 9.0
sync_interval_secs = 3600

[[malware.feeds]]
name = "openssf-malicious-packages-npm"
kind = "osv_zip"
url = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"
enabled = true

[[malware.feeds]]
name = "openssf-malicious-packages-pypi"
kind = "osv_zip"
url = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
enabled = true

[provenance]
enabled = true
mode = "warn"
trusted_public_keys = []
require_ecosystems = []
allow_unsigned = []

[license]
enabled = false
allow = []
deny = ["AGPL-3.0-only", "GPL-3.0-only"]
require_known = false
action = "block"
"#
        }
        InitPreset::CiCache => {
            r#"# pkgwall Policy-as-Code rules (preset: ci-cache)
# High-throughput CI pull-through cache: blocks known malware while auditing quarantine.
mode = "enforce"

[quarantine]
enabled = true
min_age_hours = 72
action = "warn"
allowlist = []
ecosystems = []

[malware]
enabled = true
block_malicious = true
block_critical_advisories = false
sync_interval_secs = 3600

[[malware.feeds]]
name = "openssf-malicious-packages-npm"
kind = "osv_zip"
url = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"
enabled = true

[provenance]
enabled = false
mode = "warn"
trusted_public_keys = []
require_ecosystems = []
allow_unsigned = []

[license]
enabled = false
allow = []
deny = []
require_known = false
action = "warn"
"#
        }
        InitPreset::Airgapped => {
            r#"# pkgwall Policy-as-Code rules (preset: airgapped)
# Zero-outbound mirror mode: import advisories offline with `pkgwall feed sync --offline-bundle`.
mode = "enforce"

[quarantine]
enabled = true
min_age_hours = 72
action = "quarantine"
allowlist = []
ecosystems = []

[malware]
enabled = true
block_malicious = true
block_critical_advisories = true
min_cvss_block = 9.0
sync_interval_secs = 3600
feeds = []
# offline_bundle_path = "./pkgwall-data/osv-offline.tar.gz"

[provenance]
enabled = true
mode = "block"
trusted_public_keys = []
require_ecosystems = []
allow_unsigned = []

[license]
enabled = true
allow = []
deny = ["AGPL-3.0-only", "GPL-3.0-only"]
require_known = false
action = "block"
"#
        }
    };

    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if let Some(parent) = args.policy_output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    std::fs::write(&args.output, cfg_content)
        .with_context(|| format!("failed to write {}", args.output.display()))?;
    std::fs::write(&args.policy_output, policy_content)
        .with_context(|| format!("failed to write {}", args.policy_output.display()))?;

    println!(
        "Generated {} and {} (preset: {preset_label})",
        args.output.display(),
        args.policy_output.display()
    );
    println!("Next steps:");
    println!(
        "  1. Start proxy:  pkgwall serve --config {}",
        args.output.display()
    );
    println!("  2. Point clients (npm / pip / cargo / maven / docker) to http://127.0.0.1:8080");
    println!("  3. Monitor live: pkgwall tui");
    Ok(())
}

async fn cmd_policy_check(args: PolicyCheckArgs) -> Result<()> {
    let cfg = load_config_or_default(&args.config)?;
    let metadata = build_metadata_store(&cfg.metadata)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let telemetry = Arc::new(Telemetry::new());
    let firewall = SupplyChainFirewall::new(cfg.policy.clone(), metadata, telemetry);

    let ecosystem = Ecosystem::from_str(&args.ecosystem).map_err(|e| anyhow::anyhow!("{e}"))?;
    let published_at = match args.published_at {
        Some(ref raw) => Some(
            DateTime::parse_from_rfc3339(raw)
                .with_context(|| format!("invalid RFC3339 timestamp: {raw}"))?
                .with_timezone(&Utc),
        ),
        None => None,
    };

    let mut input = PackageEvaluationInput::new(ecosystem, &args.package, &args.version);
    input.published_at = published_at;
    input.license = args.license;
    input.digest = args.digest;

    let decision = firewall
        .evaluate(&input)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    if let Some(ref sarif_path) = args.sarif {
        let sarif = export_sarif(std::slice::from_ref(&decision));
        std::fs::write(sarif_path, serde_json::to_string_pretty(&sarif)?)
            .with_context(|| format!("failed to write SARIF to {}", sarif_path.display()))?;
    }

    println!(
        "{}:{}@{} -> {} ({} violation(s))",
        decision.ecosystem,
        decision.package_name,
        decision.version,
        decision.outcome,
        decision.violations.len()
    );
    if let Some(ref wid) = decision.waiver_id {
        println!("  Waived by: {wid}");
    }
    for v in &decision.violations {
        println!(
            "  - [{} / {} / {}] {}",
            v.severity, v.category, v.rule_id, v.message
        );
    }

    if decision.outcome.is_blocked() {
        std::process::exit(2);
    }
    Ok(())
}

async fn cmd_feed_sync(args: FeedSyncArgs) -> Result<()> {
    let cfg = load_config_or_default(&args.config)?;
    let metadata = build_metadata_store(&cfg.metadata)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    if let Some(ref bundle) = args.offline_bundle {
        let count = import_offline_feed_bundle(bundle, metadata.as_ref())
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        println!(
            "Imported {count} advisories from offline bundle {}",
            bundle.display()
        );
        return Ok(());
    }

    let report = sync_feeds(&cfg.policy, metadata.as_ref(), cfg.server.airgapped)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    println!(
        "Synced {} feed(s), ingested {} advisories ({} error(s))",
        report.feeds_synced,
        report.advisories_ingested,
        report.errors.len()
    );
    for err in &report.errors {
        eprintln!("  feed error: {err}");
    }

    if let Some(ref export_path) = args.export_bundle {
        let artifacts = metadata
            .list_artifacts(None, 10_000, 0)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut seen = HashSet::new();
        let mut advisories: Vec<AdvisoryRecord> = Vec::new();
        for art in artifacts {
            if seen.insert((art.ecosystem, art.package_name.clone())) {
                let found = metadata
                    .find_advisories(art.ecosystem, &art.package_name)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                advisories.extend(found);
            }
        }
        let exported = export_offline_feed_bundle(&advisories, export_path)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        println!(
            "Exported {exported} advisories to offline bundle {}",
            export_path.display()
        );
    }

    Ok(())
}

async fn cmd_mirror_export(args: MirrorExportArgs) -> Result<()> {
    let cfg = load_config_or_default(&args.config)?;
    let storage = build_blob_store(&cfg.storage)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let metadata = build_metadata_store(&cfg.metadata)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let eco = match args.ecosystem.as_deref() {
        Some(s) => Some(Ecosystem::from_str(s).map_err(|e| anyhow::anyhow!("{e}"))?),
        None => None,
    };

    let summary = export_mirror_bundle(storage.as_ref(), metadata.as_ref(), &args.output, eco)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    println!(
        "Exported mirror bundle {}: {} artifacts, {} blobs, {} bytes, {} advisories",
        args.output.display(),
        summary.artifacts,
        summary.blobs,
        summary.total_bytes,
        summary.advisories
    );
    Ok(())
}

async fn cmd_mirror_import(args: MirrorImportArgs) -> Result<()> {
    let cfg = load_config_or_default(&args.config)?;
    let storage = build_blob_store(&cfg.storage)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let metadata = build_metadata_store(&cfg.metadata)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let summary = import_mirror_bundle(storage.as_ref(), metadata.as_ref(), &args.input)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    println!(
        "Imported mirror bundle {}: {} artifacts, {} blobs, {} bytes, {} advisories",
        args.input.display(),
        summary.artifacts,
        summary.blobs,
        summary.total_bytes,
        summary.advisories
    );
    Ok(())
}

async fn cmd_audit(args: AuditArgs) -> Result<()> {
    let cfg = load_config_or_default(&args.config)?;
    let metadata = build_metadata_store(&cfg.metadata)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    if args.verify {
        let telemetry = Arc::new(Telemetry::new());
        let firewall = SupplyChainFirewall::new(cfg.policy.clone(), metadata.clone(), telemetry);
        let report = firewall
            .verify_audit_chain()
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let also_exporting =
            args.sarif.is_some() || args.csv || args.ndjson || args.output.is_some();
        if args.json && !also_exporting {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!(
                "Audit chain valid: {} ({} events)",
                report.valid, report.total_events
            );
            if let Some(err) = &report.error {
                eprintln!("  Chain error (seq {:?}): {err}", report.first_invalid_seq);
            }
        }
        if !report.valid {
            std::process::exit(2);
        }
        if !also_exporting {
            return Ok(());
        }
    }

    let ecosystem = match args.ecosystem.as_deref() {
        Some(s) => Some(Ecosystem::from_str(s).map_err(|e| anyhow::anyhow!("{e}"))?),
        None => None,
    };
    let outcome = match args.outcome.as_deref() {
        Some(s) => Some(parse_outcome(s)?),
        None => None,
    };

    let events = metadata
        .query_audit_events(&AuditQuery {
            ecosystem,
            outcome,
            package_name: None,
            since: None,
            limit: args.limit,
            offset: 0,
        })
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    if let Some(ref sarif_path) = args.sarif {
        let sarif = export_sarif_from_audit(&events);
        std::fs::write(sarif_path, serde_json::to_string_pretty(&sarif)?)
            .with_context(|| format!("failed to write SARIF to {}", sarif_path.display()))?;
    }

    let rendered = if args.csv {
        Some(audit_events_to_csv(&events))
    } else if args.ndjson {
        Some(audit_events_to_ndjson(&events))
    } else if args.json {
        Some(serde_json::to_string_pretty(&events)?)
    } else {
        None
    };

    if let Some(text) = rendered {
        if let Some(ref out_path) = args.output {
            std::fs::write(out_path, &text)
                .with_context(|| format!("failed to write audit export {}", out_path.display()))?;
        } else {
            print!("{text}");
            if !text.ends_with('\n') {
                println!();
            }
        }
    } else if args.sarif.is_none() || !args.verify {
        for ev in &events {
            println!(
                "#{} [{}] {} {}:{}@{} -> {} [actor={}] ({})",
                ev.seq,
                ev.timestamp.to_rfc3339(),
                ev.action,
                ev.ecosystem,
                ev.package_name,
                ev.version.as_deref().unwrap_or("*"),
                ev.outcome,
                ev.actor.as_deref().unwrap_or("-"),
                ev.reason
            );
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn append_cli_audit_event(
    metadata: &dyn MetadataStore,
    ecosystem: Ecosystem,
    package_name: &str,
    version: Option<String>,
    action: &str,
    outcome: DecisionOutcome,
    rule_ids: Vec<String>,
    reason: String,
    actor: String,
    waiver_id: Option<String>,
) -> Result<()> {
    let event = AuditEvent {
        seq: 0,
        id: uuid::Uuid::new_v4().to_string(),
        timestamp: Utc::now(),
        ecosystem,
        package_name: package_name.to_string(),
        version,
        action: action.to_string(),
        outcome,
        rule_ids,
        reason,
        actor: Some(actor),
        client_ip: None,
        waiver_id,
        digest: None,
        prev_hash: AuditEvent::GENESIS_HASH.to_string(),
        event_hash: String::new(),
    };
    metadata
        .append_chained_audit_event(event)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}

async fn cmd_waiver_add(args: WaiverAddArgs) -> Result<()> {
    let cfg = load_config_or_default(&args.config)?;
    let metadata = build_metadata_store(&cfg.metadata)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let ecosystem = Ecosystem::from_str(&args.ecosystem).map_err(|e| anyhow::anyhow!("{e}"))?;

    let now = Utc::now();
    let waiver = WaiverRecord {
        id: uuid::Uuid::new_v4().to_string(),
        ecosystem,
        package_pattern: args.package,
        version_pattern: args.version,
        rule_id: args.rule,
        reason: args.reason,
        approved_by: args.approved_by,
        created_at: now,
        expires_at: now + Duration::hours(args.ttl_hours.min(24 * 365 * 10) as i64),
        revoked: false,
    };

    metadata
        .create_waiver(&waiver)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    append_cli_audit_event(
        metadata.as_ref(),
        waiver.ecosystem,
        &waiver.package_pattern,
        Some(waiver.version_pattern.clone()),
        "waiver_create",
        DecisionOutcome::Waived,
        waiver.rule_id.iter().cloned().collect(),
        format!(
            "Created waiver {} (approved_by={}, expires={}): {}",
            waiver.id,
            waiver.approved_by,
            waiver.expires_at.to_rfc3339(),
            waiver.reason
        ),
        waiver.approved_by.clone(),
        Some(waiver.id.clone()),
    )
    .await?;

    println!(
        "Created waiver {} ({}:{}@{}, approved_by={}, expires={})",
        waiver.id,
        waiver.ecosystem,
        waiver.package_pattern,
        waiver.version_pattern,
        waiver.approved_by,
        waiver.expires_at.to_rfc3339()
    );
    Ok(())
}

async fn cmd_waiver_list(args: WaiverListArgs) -> Result<()> {
    let cfg = load_config_or_default(&args.config)?;
    let metadata = build_metadata_store(&cfg.metadata)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let waivers = metadata
        .list_waivers(args.include_revoked)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&waivers)?);
    } else if waivers.is_empty() {
        println!("No waivers found.");
    } else {
        for w in &waivers {
            println!(
                "{} | {}:{}@{} | rule={} | by={} | expires={} | revoked={} | {}",
                w.id,
                w.ecosystem,
                w.package_pattern,
                w.version_pattern,
                w.rule_id.as_deref().unwrap_or("*"),
                w.approved_by,
                w.expires_at.to_rfc3339(),
                w.revoked,
                w.reason
            );
        }
    }
    Ok(())
}

async fn cmd_waiver_revoke(args: WaiverRevokeArgs) -> Result<()> {
    let cfg = load_config_or_default(&args.config)?;
    let metadata = build_metadata_store(&cfg.metadata)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let existing = metadata
        .list_waivers(true)
        .await
        .ok()
        .and_then(|list| list.into_iter().find(|w| w.id == args.id));

    let revoked = metadata
        .revoke_waiver(&args.id)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if !revoked {
        bail!("waiver '{}' not found", args.id);
    }

    let (eco, pkg, ver, rule_ids) = match existing {
        Some(w) => (
            w.ecosystem,
            w.package_pattern,
            Some(w.version_pattern),
            w.rule_id.into_iter().collect(),
        ),
        None => (Ecosystem::Npm, "*".to_string(), None, Vec::new()),
    };

    append_cli_audit_event(
        metadata.as_ref(),
        eco,
        &pkg,
        ver,
        "waiver_revoke",
        DecisionOutcome::Allow,
        rule_ids,
        format!(
            "Revoked waiver {} (revoked_by={}): {}",
            args.id, args.revoked_by, args.reason
        ),
        args.revoked_by.clone(),
        Some(args.id.clone()),
    )
    .await?;

    println!(
        "Revoked waiver {} (revoked_by={})",
        args.id, args.revoked_by
    );
    Ok(())
}

fn parse_outcome(s: &str) -> Result<DecisionOutcome> {
    match s.to_ascii_lowercase().as_str() {
        "allow" => Ok(DecisionOutcome::Allow),
        "warn" => Ok(DecisionOutcome::Warn),
        "quarantine" => Ok(DecisionOutcome::Quarantine),
        "block" => Ok(DecisionOutcome::Block),
        "waived" => Ok(DecisionOutcome::Waived),
        other => bail!("unknown outcome '{other}' (expected allow|warn|quarantine|block|waived)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn cli_parses_all_subcommands() {
        let cli =
            Cli::try_parse_from(["pkgwall", "serve", "--bind", "0.0.0.0:9090", "--airgapped"])
                .unwrap();
        assert!(matches!(cli.command, Commands::Serve(_)));

        let cli = Cli::try_parse_from(["pkgwall", "token", "hash", "secret-123"]).unwrap();
        assert!(matches!(cli.command, Commands::Token { .. }));

        let cli = Cli::try_parse_from([
            "pkgwall",
            "policy",
            "check",
            "--ecosystem",
            "npm",
            "--package",
            "lodash",
            "--version",
            "4.17.21",
        ])
        .unwrap();
        assert!(matches!(cli.command, Commands::Policy { .. }));

        let cli =
            Cli::try_parse_from(["pkgwall", "init", "--preset", "supply-chain-shield"]).unwrap();
        assert!(matches!(cli.command, Commands::Init(_)));

        let cli = Cli::try_parse_from([
            "pkgwall",
            "migrate",
            "--from-artifactory",
            "https://artifactory.example.com/artifactory",
            "--warm",
        ])
        .unwrap();
        assert!(matches!(cli.command, Commands::Migrate(_)));

        let cli = Cli::try_parse_from([
            "pkgwall",
            "migrate",
            "--from-nexus",
            "https://nexus.example.com",
            "--dry-run",
        ])
        .unwrap();
        assert!(matches!(cli.command, Commands::Migrate(_)));

        let cli = Cli::try_parse_from(["pkgwall", "audit", "--csv", "--verify"]).unwrap();
        assert!(matches!(cli.command, Commands::Audit(_)));
    }
}
