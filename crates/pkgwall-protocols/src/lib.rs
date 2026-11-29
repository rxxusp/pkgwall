//! Package protocol adapters for OCI/Docker Registry v2, npm, PyPI, Cargo sparse index, and Maven 2.

pub mod cargo_idx;
pub mod maven;
pub mod npm;
pub mod oci;
pub mod pypi;

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use dashmap::DashMap;
use pkgwall_core::{
    BlobStore, FetchResponse, FirewallEvaluator, MetadataStore, PkgwallConfig, PkgwallError,
    ProxyEngine, Telemetry,
};
use std::sync::Arc;
use std::time::Instant;

/// Shared state injected into all 5 protocol routers.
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
        .with_state(state)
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
