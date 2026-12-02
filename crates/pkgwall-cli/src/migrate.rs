//! Migration on-ramp from JFrog Artifactory and Sonatype Nexus 3 into `pkgwall`.
//!
//! Discovers upstream repositories via REST APIs, generates a ready-to-run `pkgwall.toml`
//! fronting the legacy registry for zero-downtime Day-1 adoption, and optionally streams
//! artifacts (`--warm`) directly into `pkgwall`'s SHA-256 CAS store and metadata catalog.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use clap::Args;
use futures_util::TryStreamExt;
use pkgwall_core::{
    BlobStore, ByteStream, CachedArtifact, CargoUpstreamConfig, Ecosystem, GoUpstreamConfig,
    MetadataStore, NugetUpstreamConfig, OciUpstreamConfig, PkgwallConfig, PkgwallError,
    UpstreamEndpointConfig,
};
use pkgwall_meta::build_metadata_store;
use pkgwall_storage::build_blob_store;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Args)]
pub struct MigrateArgs {
    /// Source JFrog Artifactory base URL (e.g., https://artifactory.corp.internal/artifactory)
    #[arg(long, conflicts_with = "from_nexus")]
    pub from_artifactory: Option<String>,

    /// Source Sonatype Nexus 3 base URL (e.g., https://nexus.corp.internal)
    #[arg(long, conflicts_with = "from_artifactory")]
    pub from_nexus: Option<String>,

    /// Username for Basic authentication against the source registry
    #[arg(long, env = "PKGWALL_MIGRATE_USERNAME")]
    pub username: Option<String>,

    /// Password for Basic authentication against the source registry
    #[arg(long, env = "PKGWALL_MIGRATE_PASSWORD")]
    pub password: Option<String>,

    /// Bearer / API token for authenticating against the source registry
    #[arg(long, env = "PKGWALL_MIGRATE_TOKEN")]
    pub token: Option<String>,

    /// Optional comma-separated list of repository names/keys to include (default: all supported)
    #[arg(long, value_delimiter = ',')]
    pub repos: Vec<String>,

    /// Output path for the generated pkgwall.toml configuration
    #[arg(long, default_value = "pkgwall.toml")]
    pub output: PathBuf,

    /// Existing pkgwall.toml used for storage/metadata paths when warming artifacts
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Warm pkgwall's local CAS blob store and metadata index by streaming artifacts from source repos
    #[arg(long)]
    pub warm: bool,

    /// Maximum number of artifacts to stream per repository during `--warm`
    #[arg(long, default_value_t = 500)]
    pub max_artifacts: usize,

    /// Print discovered repositories and generated plan without writing files or fetching blobs
    #[arg(long)]
    pub dry_run: bool,

    /// Overwrite `--output` if it already exists
    #[arg(long)]
    pub force: bool,

    /// Emit machine-readable JSON summary
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredRepo {
    pub name: String,
    pub ecosystem: Ecosystem,
    pub repo_type: String,
    pub url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MigrationSummary {
    pub source_kind: String,
    pub source_url: String,
    pub discovered_repos: Vec<DiscoveredRepo>,
    pub config_written: Option<String>,
    pub artifacts_warmed: usize,
    pub bytes_warmed: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ArtifactoryRepoEntry {
    key: String,
    #[serde(rename = "type", default)]
    repo_type: String,
    #[serde(rename = "packageType", default)]
    package_type: String,
    #[serde(default)]
    url: String,
}

#[derive(Debug, Deserialize)]
struct ArtifactoryStorageList {
    #[serde(default)]
    files: Vec<ArtifactoryFileEntry>,
}

#[derive(Debug, Deserialize)]
struct ArtifactoryFileEntry {
    uri: String,
    #[serde(default)]
    folder: bool,
}

#[derive(Debug, Deserialize)]
struct NexusRepoEntry {
    name: String,
    #[serde(default)]
    format: String,
    #[serde(rename = "type", default)]
    repo_type: String,
    #[serde(default)]
    url: String,
}

#[derive(Debug, Deserialize)]
struct NexusAssetsPage {
    #[serde(default)]
    items: Vec<NexusAssetEntry>,
    #[serde(rename = "continuationToken")]
    continuation_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NexusAssetEntry {
    path: String,
    #[serde(rename = "downloadUrl")]
    download_url: String,
    #[serde(rename = "contentType")]
    content_type: Option<String>,
}

pub async fn run_migrate(args: MigrateArgs) -> Result<()> {
    let (source_kind, base_url) = match (&args.from_artifactory, &args.from_nexus) {
        (Some(url), None) => ("artifactory", url.trim_end_matches('/').to_string()),
        (None, Some(url)) => ("nexus", url.trim_end_matches('/').to_string()),
        _ => bail!("specify exactly one of --from-artifactory <URL> or --from-nexus <URL>"),
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .context("failed to initialize HTTP client for migration")?;

    let mut repos = if source_kind == "artifactory" {
        discover_artifactory_repos(&client, &base_url, &args).await?
    } else {
        discover_nexus_repos(&client, &base_url, &args).await?
    };

    if !args.repos.is_empty() {
        repos.retain(|r| args.repos.iter().any(|wanted| wanted == &r.name));
    }

    let mut summary = MigrationSummary {
        source_kind: source_kind.to_string(),
        source_url: base_url.clone(),
        discovered_repos: repos.clone(),
        ..Default::default()
    };

    let mut generated_cfg = build_migrated_config(&base_url, &repos, &args);
    if let Some(ref existing_cfg_path) = args.config {
        if existing_cfg_path.exists() {
            let existing =
                PkgwallConfig::from_file(existing_cfg_path).map_err(|e| anyhow::anyhow!("{e}"))?;
            generated_cfg.storage = existing.storage;
            generated_cfg.metadata = existing.metadata;
            generated_cfg.policy = existing.policy;
            generated_cfg.policy_path = existing.policy_path;
        }
    }

    if !args.dry_run {
        if !args.force && args.output.exists() && args.config.as_ref() != Some(&args.output) {
            bail!(
                "{} already exists (pass --force to overwrite)",
                args.output.display()
            );
        }
        if let Some(parent) = args.output.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let toml_body = generated_cfg
            .to_toml_string()
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let header = format!(
            "# Generated by `pkgwall migrate --from-{source_kind} {base_url}`\n\
             # Discovered {} supported repository(ies). Ready for Day-1 pull-through fronting.\n\n",
            repos.len()
        );
        std::fs::write(&args.output, format!("{header}{toml_body}"))
            .with_context(|| format!("failed to write {}", args.output.display()))?;
        summary.config_written = Some(args.output.display().to_string());

        if args.warm {
            let storage = build_blob_store(&generated_cfg.storage)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let metadata = build_metadata_store(&generated_cfg.metadata)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;

            for repo in &repos {
                let res = if source_kind == "artifactory" {
                    warm_artifactory_repo(
                        &client,
                        &base_url,
                        repo,
                        &args,
                        storage.as_ref(),
                        metadata.as_ref(),
                    )
                    .await
                } else {
                    warm_nexus_repo(
                        &client,
                        &base_url,
                        repo,
                        &args,
                        storage.as_ref(),
                        metadata.as_ref(),
                    )
                    .await
                };
                match res {
                    Ok((count, bytes)) => {
                        summary.artifacts_warmed += count;
                        summary.bytes_warmed += bytes;
                    }
                    Err(e) => {
                        summary.errors.push(format!("repo '{}': {e}", repo.name));
                    }
                }
            }
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "Migration discovery from {} ({}): {} supported repository(ies)",
            summary.source_kind,
            summary.source_url,
            summary.discovered_repos.len()
        );
        for r in &summary.discovered_repos {
            println!(
                "  - [{}] {} ({}) -> {}",
                r.ecosystem, r.name, r.repo_type, r.url
            );
        }
        if let Some(ref cfg_out) = summary.config_written {
            println!("Wrote fronting configuration to {cfg_out}");
        } else if args.dry_run {
            println!("Dry run: no files written and no artifacts warmed.");
        }
        if args.warm && !args.dry_run {
            println!(
                "Warmed {} artifact(s) ({} bytes) into local SHA-256 CAS",
                summary.artifacts_warmed, summary.bytes_warmed
            );
        }
        for err in &summary.errors {
            eprintln!("  warning: {err}");
        }
    }

    Ok(())
}

fn apply_auth(req: reqwest::RequestBuilder, args: &MigrateArgs) -> reqwest::RequestBuilder {
    if let Some(ref token) = args.token {
        req.bearer_auth(token)
    } else if let Some(ref user) = args.username {
        req.basic_auth(user, args.password.as_deref())
    } else {
        req
    }
}

fn map_package_type(raw: &str) -> Option<Ecosystem> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "docker" | "oci" => Some(Ecosystem::Oci),
        "npm" => Some(Ecosystem::Npm),
        "pypi" => Some(Ecosystem::Pypi),
        "cargo" => Some(Ecosystem::Cargo),
        "maven" | "maven2" | "gradle" => Some(Ecosystem::Maven),
        "go" | "golang" => Some(Ecosystem::Go),
        "nuget" => Some(Ecosystem::Nuget),
        _ => None,
    }
}

async fn discover_artifactory_repos(
    client: &reqwest::Client,
    base_url: &str,
    args: &MigrateArgs,
) -> Result<Vec<DiscoveredRepo>> {
    let url = format!("{base_url}/api/repositories");
    let resp = apply_auth(client.get(&url), args)
        .send()
        .await
        .with_context(|| format!("failed to query Artifactory API {url}"))?;
    if !resp.status().is_success() {
        bail!("Artifactory {url} returned HTTP {}", resp.status());
    }
    let entries: Vec<ArtifactoryRepoEntry> = resp
        .json()
        .await
        .context("failed to decode Artifactory /api/repositories JSON")?;

    let mut repos = Vec::new();
    for entry in entries {
        if let Some(ecosystem) = map_package_type(&entry.package_type) {
            let repo_url = if !entry.url.is_empty() {
                entry.url
            } else {
                match ecosystem {
                    Ecosystem::Npm => format!("{base_url}/api/npm/{}", entry.key),
                    Ecosystem::Pypi => format!("{base_url}/api/pypi/{}", entry.key),
                    Ecosystem::Cargo => format!("{base_url}/api/cargo/{}", entry.key),
                    Ecosystem::Oci => format!("{base_url}/api/docker/{}", entry.key),
                    Ecosystem::Maven => format!("{base_url}/{}", entry.key),
                    Ecosystem::Go => format!("{base_url}/api/go/{}", entry.key),
                    Ecosystem::Nuget => format!("{base_url}/api/nuget/v3/{}", entry.key),
                }
            };
            repos.push(DiscoveredRepo {
                name: entry.key,
                ecosystem,
                repo_type: entry.repo_type.to_ascii_lowercase(),
                url: repo_url,
            });
        }
    }
    Ok(repos)
}

async fn discover_nexus_repos(
    client: &reqwest::Client,
    base_url: &str,
    args: &MigrateArgs,
) -> Result<Vec<DiscoveredRepo>> {
    let url = format!("{base_url}/service/rest/v1/repositories");
    let resp = apply_auth(client.get(&url), args)
        .send()
        .await
        .with_context(|| format!("failed to query Nexus 3 API {url}"))?;
    if !resp.status().is_success() {
        bail!("Nexus 3 {url} returned HTTP {}", resp.status());
    }
    let entries: Vec<NexusRepoEntry> = resp
        .json()
        .await
        .context("failed to decode Nexus /service/rest/v1/repositories JSON")?;

    let mut repos = Vec::new();
    for entry in entries {
        if let Some(ecosystem) = map_package_type(&entry.format) {
            let repo_url = if !entry.url.is_empty() {
                entry.url
            } else {
                format!("{base_url}/repository/{}", entry.name)
            };
            repos.push(DiscoveredRepo {
                name: entry.name,
                ecosystem,
                repo_type: entry.repo_type.to_ascii_lowercase(),
                url: repo_url,
            });
        }
    }
    Ok(repos)
}

/// Selects the highest-priority repository per ecosystem (preferring virtual/group > proxy/remote > local/hosted).
fn build_migrated_config(
    _base_url: &str,
    repos: &[DiscoveredRepo],
    args: &MigrateArgs,
) -> PkgwallConfig {
    let mut cfg = PkgwallConfig::default();

    let priority = |repo_type: &str| -> u8 {
        match repo_type {
            "virtual" | "group" => 0,
            "remote" | "proxy" => 1,
            _ => 2,
        }
    };

    let pick = |eco: Ecosystem| -> Option<&DiscoveredRepo> {
        repos
            .iter()
            .filter(|r| r.ecosystem == eco)
            .min_by_key(|r| priority(&r.repo_type))
    };

    let make_endpoint = |url: String| UpstreamEndpointConfig {
        url,
        metadata_ttl_secs: 300,
        stale_while_revalidate_secs: 86_400,
        auth_token: args.token.clone(),
        username: args.username.clone(),
        password: args.password.clone(),
    };

    if let Some(r) = pick(Ecosystem::Oci) {
        let mut registries = BTreeMap::new();
        for oci_repo in repos.iter().filter(|x| x.ecosystem == Ecosystem::Oci) {
            registries.insert(oci_repo.name.clone(), make_endpoint(oci_repo.url.clone()));
        }
        cfg.upstreams.oci = OciUpstreamConfig {
            default_registry: r.url.clone(),
            registries,
            manifest_ttl_secs: 300,
            stale_while_revalidate_secs: 86_400,
        };
    }
    if let Some(r) = pick(Ecosystem::Npm) {
        cfg.upstreams.npm = make_endpoint(r.url.clone());
    }
    if let Some(r) = pick(Ecosystem::Pypi) {
        cfg.upstreams.pypi = make_endpoint(r.url.clone());
    }
    if let Some(r) = pick(Ecosystem::Cargo) {
        let trimmed = r.url.trim_end_matches('/');
        cfg.upstreams.cargo = CargoUpstreamConfig {
            index_url: format!("{trimmed}/index"),
            dl_url: format!("{trimmed}/crates/{{crate}}/{{crate}}-{{version}}.crate"),
            metadata_ttl_secs: 300,
            stale_while_revalidate_secs: 86_400,
            auth_token: args.token.clone(),
        };
    }
    if let Some(r) = pick(Ecosystem::Maven) {
        cfg.upstreams.maven = make_endpoint(r.url.clone());
    }
    if let Some(r) = pick(Ecosystem::Go) {
        cfg.upstreams.go = GoUpstreamConfig {
            url: r.url.clone(),
            auth_token: args.token.clone(),
            ..GoUpstreamConfig::default()
        };
    }
    if let Some(r) = pick(Ecosystem::Nuget) {
        let base = r.url.trim_end_matches('/');
        let index_url = if base.ends_with("/index.json") {
            base.to_string()
        } else {
            format!("{base}/index.json")
        };
        cfg.upstreams.nuget = NugetUpstreamConfig {
            url: index_url,
            auth_token: args.token.clone(),
            username: args.username.clone(),
            password: args.password.clone(),
            ..NugetUpstreamConfig::default()
        };
    }

    cfg
}

async fn warm_artifactory_repo(
    client: &reqwest::Client,
    base_url: &str,
    repo: &DiscoveredRepo,
    args: &MigrateArgs,
    storage: &dyn BlobStore,
    metadata: &dyn MetadataStore,
) -> Result<(usize, u64)> {
    let list_url = format!("{base_url}/api/storage/{}?list&deep=1", repo.name);
    let resp = apply_auth(client.get(&list_url), args)
        .send()
        .await
        .with_context(|| format!("failed to list Artifactory repo {}", repo.name))?;
    if !resp.status().is_success() {
        bail!("storage list {list_url} returned HTTP {}", resp.status());
    }
    let listing: ArtifactoryStorageList = resp
        .json()
        .await
        .context("failed to decode Artifactory storage list JSON")?;

    let mut warmed = 0usize;
    let mut total_bytes = 0u64;
    for file in listing.files.into_iter().filter(|f| !f.folder) {
        if warmed >= args.max_artifacts {
            break;
        }
        let rel = file.uri.trim_start_matches('/');
        let download_url = format!("{base_url}/{}/{rel}", repo.name);
        let bytes = stream_artifact_into_cache(
            client,
            repo.ecosystem,
            rel,
            &download_url,
            None,
            args,
            storage,
            metadata,
        )
        .await?;
        warmed += 1;
        total_bytes += bytes;
    }

    Ok((warmed, total_bytes))
}

async fn warm_nexus_repo(
    client: &reqwest::Client,
    base_url: &str,
    repo: &DiscoveredRepo,
    args: &MigrateArgs,
    storage: &dyn BlobStore,
    metadata: &dyn MetadataStore,
) -> Result<(usize, u64)> {
    let mut warmed = 0usize;
    let mut total_bytes = 0u64;
    let mut token: Option<String> = None;

    loop {
        let mut url = format!("{base_url}/service/rest/v1/assets?repository={}", repo.name);
        if let Some(ref ct) = token {
            url.push_str("&continuationToken=");
            url.push_str(ct);
        }
        let resp = apply_auth(client.get(&url), args)
            .send()
            .await
            .with_context(|| format!("failed to list Nexus assets for {}", repo.name))?;
        if !resp.status().is_success() {
            bail!("Nexus assets list {url} returned HTTP {}", resp.status());
        }
        let page: NexusAssetsPage = resp
            .json()
            .await
            .context("failed to decode Nexus assets page JSON")?;

        for item in page.items {
            if warmed >= args.max_artifacts {
                return Ok((warmed, total_bytes));
            }
            let rel = item.path.trim_start_matches('/');
            let bytes = stream_artifact_into_cache(
                client,
                repo.ecosystem,
                rel,
                &item.download_url,
                item.content_type.as_deref(),
                args,
                storage,
                metadata,
            )
            .await?;
            warmed += 1;
            total_bytes += bytes;
        }

        match page.continuation_token {
            Some(next) if !next.is_empty() => token = Some(next),
            _ => break,
        }
    }

    Ok((warmed, total_bytes))
}

#[allow(clippy::too_many_arguments)]
async fn stream_artifact_into_cache(
    client: &reqwest::Client,
    ecosystem: Ecosystem,
    rel_path: &str,
    download_url: &str,
    default_ct: Option<&str>,
    args: &MigrateArgs,
    storage: &dyn BlobStore,
    metadata: &dyn MetadataStore,
) -> Result<u64> {
    let resp = apply_auth(client.get(download_url), args)
        .send()
        .await
        .with_context(|| format!("failed downloading {download_url}"))?;
    if !resp.status().is_success() {
        bail!("download {download_url} returned HTTP {}", resp.status());
    }
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .or(default_ct)
        .unwrap_or("application/octet-stream")
        .to_string();

    let byte_stream: ByteStream = Box::pin(
        resp.bytes_stream()
            .map_err(|e| PkgwallError::UpstreamUnavailable(e.to_string())),
    );
    let blob_meta = storage
        .put_stream(byte_stream, None)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let package_name = rel_path.split('/').next().unwrap_or(rel_path).to_string();
    let cache_path = format!("{}/{}", ecosystem.as_str(), rel_path);
    let now = Utc::now();
    let artifact = CachedArtifact {
        id: uuid::Uuid::new_v4().to_string(),
        ecosystem,
        package_name,
        version: None,
        path: cache_path,
        digest: blob_meta.digest,
        size: blob_meta.size,
        content_type,
        etag: None,
        upstream_url: Some(download_url.to_string()),
        published_at: None,
        license: None,
        fetched_at: now,
        expires_at: None,
        last_accessed_at: now,
        hit_count: 0,
        extra_json: None,
    };
    metadata
        .upsert_artifact(&artifact)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    Ok(blob_meta.size)
}
