//! Package protocol adapters for OCI/Docker Registry v2, npm, PyPI, Cargo sparse index,
//! Maven 2, Go Module Proxy (`GOPROXY`), NuGet v3, and Phase-2 hosted private registry push.

pub mod cargo_idx;
pub mod go_mod;
pub mod hosted;
pub mod maven;
pub mod npm;
pub mod nuget;
pub mod oci;
pub mod pypi;

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use futures_util::StreamExt;
use pkgwall_core::{
    BlobDigest, BlobStore, CachedArtifact, Ecosystem, FetchResponse, FirewallEvaluator,
    MetadataStore, PkgwallConfig, PkgwallError, ProvenanceBundle, ProxyEngine, RequestContext,
    Telemetry,
};
use std::hash::Hash;
use std::sync::Arc;
use std::time::Instant;

const MAX_REWRITTEN_META_ENTRIES: usize = 256;

#[derive(Clone, Default)]
pub struct NpmVersionMetaEntry {
    pub published_at: Option<DateTime<Utc>>,
    pub license: Option<String>,
    pub provenance_bundle: Option<ProvenanceBundle>,
}

#[derive(Clone)]
pub struct CachedRewrittenMeta {
    pub payload: Bytes,
    pub content_type: String,
    pub etag: String,
}

/// Shared state injected into all protocol routers.
#[derive(Clone)]
pub struct ProtocolState {
    pub config: Arc<PkgwallConfig>,
    pub storage: Arc<dyn BlobStore>,
    pub metadata: Arc<dyn MetadataStore>,
    pub proxy: Arc<dyn ProxyEngine>,
    pub firewall: Arc<dyn FirewallEvaluator>,
    pub telemetry: Arc<Telemetry>,
    /// Cached upstream OCI bearer tokens keyed by `(realm, service, scope)`.
    pub oci_token_cache: Arc<DashMap<String, (String, Instant)>>,
    /// Per-state bounded npm version metadata cache (`(package, version)` -> metadata).
    pub npm_version_meta: Arc<DashMap<(String, String), NpmVersionMetaEntry>>,
    /// Per-state bounded PyPI SHA-256 digest cache (`encoded_upstream_url` -> `BlobDigest`).
    pub pypi_digest_cache: Arc<DashMap<String, BlobDigest>>,
    /// Allowlisted upstream PyPI file URLs seen in rewritten simple index pages.
    pub pypi_allowed_urls: Arc<DashMap<String, ()>>,
    /// Bounded cache of policy-filtered/rewritten metadata responses.
    pub rewritten_meta_cache: Arc<DashMap<String, CachedRewrittenMeta>>,
    /// Active chunked OCI blob upload sessions (`uuid` -> session).
    pub oci_upload_sessions: Arc<DashMap<String, hosted::OciUploadSession>>,
    /// Hosted OCI 1.1 subject referrers (`(repo, subject_digest)` -> descriptors).
    pub oci_referrers: Arc<DashMap<(String, String), Vec<hosted::OciReferrerDescriptor>>>,
    /// Cached Go module `.info` publish timestamps (`(module, version)` -> `Time`).
    pub go_info_cache: Arc<DashMap<(String, String), DateTime<Utc>>>,
}

impl ProtocolState {
    pub fn new(
        config: Arc<PkgwallConfig>,
        storage: Arc<dyn BlobStore>,
        metadata: Arc<dyn MetadataStore>,
        proxy: Arc<dyn ProxyEngine>,
        firewall: Arc<dyn FirewallEvaluator>,
        telemetry: Arc<Telemetry>,
    ) -> Self {
        Self {
            config,
            storage,
            metadata,
            proxy,
            firewall,
            telemetry,
            oci_token_cache: Arc::new(DashMap::new()),
            npm_version_meta: Arc::new(DashMap::new()),
            pypi_digest_cache: Arc::new(DashMap::new()),
            pypi_allowed_urls: Arc::new(DashMap::new()),
            rewritten_meta_cache: Arc::new(DashMap::new()),
            oci_upload_sessions: Arc::new(DashMap::new()),
            oci_referrers: Arc::new(DashMap::new()),
            go_info_cache: Arc::new(DashMap::new()),
        }
    }

    pub fn cache_rewritten_meta(&self, key: String, entry: CachedRewrittenMeta) {
        if entry.payload.len() <= 2 * 1024 * 1024 {
            bounded_insert(
                &self.rewritten_meta_cache,
                MAX_REWRITTEN_META_ENTRIES,
                key,
                entry,
            );
        }
    }

    /// Resolves the public base URL (without trailing slash) for rewriting metadata URLs.
    pub fn base_url(&self, headers: &HeaderMap) -> String {
        if let Some(ref url) = self.config.server.public_url {
            return url.trim_end_matches('/').to_string();
        }
        let scheme = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(if self.config.server.tls.is_some() {
                "https"
            } else {
                "http"
            });
        let host = headers
            .get("x-forwarded-host")
            .or_else(|| headers.get(header::HOST))
            .and_then(|v| v.to_str().ok())
            .unwrap_or(&self.config.server.bind);
        format!("{scheme}://{host}")
    }
}

/// Mounts all 5 protocol adapters under their canonical paths:
/// - `/v2` (OCI / Docker Registry v2)
/// - `/npm` (npm registry)
/// - `/pypi` (PyPI Simple PEP 503/691 + package files)
/// - `/cargo` (Cargo sparse index + crate downloads)
/// - `/maven` (Maven 2 repository)
pub fn build_protocols_router(state: ProtocolState) -> Router {
    Router::new()
        .route(
            "/v2/",
            axum::routing::get(oci::v2_ping).head(oci::v2_ping_head),
        )
        .nest("/v2", oci::router())
        .route(
            "/npm/",
            axum::routing::get(npm::npm_root).head(npm::npm_root),
        )
        .nest("/npm", npm::router())
        .nest("/pypi", pypi::router())
        .nest("/cargo", cargo_idx::router())
        .route(
            "/maven/",
            axum::routing::get(maven::root_bad_request).head(maven::root_bad_request),
        )
        .nest("/maven", maven::router())
        .nest("/go", go_mod::router())
        .nest("/nuget", nuget::router())
        .with_state(state)
}

pub(crate) fn bounded_insert<K, V>(map: &DashMap<K, V>, max_entries: usize, key: K, val: V)
where
    K: Eq + Hash + Clone,
{
    if map.len() >= max_entries {
        let evict_count = (max_entries / 10).max(1);
        let keys: Vec<K> = map
            .iter()
            .take(evict_count)
            .map(|e| e.key().clone())
            .collect();
        for k in keys {
            map.remove(&k);
        }
    }
    map.insert(key, val);
}

pub(crate) fn compute_etag(bytes: &[u8]) -> String {
    format!("\"{}\"", BlobDigest::from_bytes(bytes).hex())
}

pub(crate) fn etag_matches(if_none_match: &str, current_etag: &str) -> bool {
    let norm_current = normalize_weak_etag(current_etag);
    if_none_match.split(',').any(|candidate| {
        let trimmed = candidate.trim();
        trimmed == "*" || normalize_weak_etag(trimmed) == norm_current
    })
}

fn normalize_weak_etag(tag: &str) -> &str {
    let trimmed = tag.trim();
    trimmed
        .strip_prefix("W/")
        .or_else(|| trimmed.strip_prefix("w/"))
        .unwrap_or(trimmed)
        .trim()
}

pub(crate) fn apply_caller_context(
    eval_input: &mut pkgwall_core::PackageEvaluationInput,
    ctx: Option<&RequestContext>,
) {
    if let Some(c) = ctx {
        eval_input.requested_by = c.actor.clone();
        eval_input.source_ip = c.client_ip.clone();
    }
}

pub(crate) async fn load_cached_artifact_bytes(
    state: &ProtocolState,
    ecosystem: Ecosystem,
    cache_path: &str,
    max_bytes: usize,
) -> Option<(CachedArtifact, Bytes)> {
    let artifact = state
        .metadata
        .get_artifact(ecosystem, cache_path)
        .await
        .ok()??;
    let (_, mut stream) = state
        .storage
        .get_stream(&artifact.digest, None)
        .await
        .ok()?;
    let mut buf = Vec::with_capacity((artifact.size as usize).min(1024 * 1024));
    while let Some(chunk_res) = stream.next().await {
        match chunk_res {
            Ok(chunk) if buf.len() + chunk.len() <= max_bytes => {
                buf.extend_from_slice(&chunk);
            }
            _ => return None,
        }
    }
    Some((artifact, Bytes::from(buf)))
}

/// Converts a `PkgwallError` into an HTTP response with structured JSON body.
pub fn error_response(err: PkgwallError) -> Response {
    let status =
        StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = match &err {
        PkgwallError::FirewallBlocked { decision } => serde_json::json!({
            "error": "supply_chain_firewall_blocked",
            "outcome": decision.outcome,
            "ecosystem": decision.ecosystem,
            "package": decision.package_name,
            "version": decision.version,
            "violations": decision.violations,
        }),
        _ => serde_json::json!({
            "error": err.to_string(),
            "status": status.as_u16(),
        }),
    };
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

/// Converts a streaming `FetchResponse` from `ProxyEngine` into an Axum streaming `Response`.
pub fn stream_fetch_response(resp: FetchResponse) -> Response {
    let status = StatusCode::from_u16(resp.meta.status).unwrap_or(StatusCode::OK);
    let body = Body::from_stream(resp.body);
    let mut builder = Response::builder().status(status);
    builder = builder.header(header::CONTENT_TYPE, &resp.meta.content_type);
    builder = builder.header(
        HeaderName::from_static("x-pkgwall-cache"),
        resp.meta.cache_status.as_str(),
    );
    builder = builder.header(header::ACCEPT_RANGES, "bytes");

    if let Some(len) = resp.meta.content_length {
        builder = builder.header(header::CONTENT_LENGTH, len.to_string());
    }
    if let (Some((start, end)), Some(total)) = (resp.meta.range_resolved, resp.meta.total_size) {
        builder = builder.header(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{total}"),
        );
    }
    if let Some(ref etag) = resp.meta.etag {
        builder = builder.header(header::ETAG, etag);
    }
    if let Some(ref digest) = resp.meta.digest {
        builder = builder.header(
            HeaderName::from_static("x-pkgwall-digest"),
            digest.prefixed(),
        );
    }
    let mut response = builder
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());

    for (k, v) in &resp.meta.extra_headers {
        if let Ok(val) = HeaderValue::from_bytes(v.as_bytes()) {
            response.headers_mut().insert(k.clone(), val);
        }
    }
    response
}
