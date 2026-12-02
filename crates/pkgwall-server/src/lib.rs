//! Enterprise HTTP/HTTPS/mTLS server for `pkgwall`.

pub mod admin;
pub mod auth;
pub mod metrics;
pub mod tls;

use axum::middleware;
use axum::routing::{delete, get, post};
use axum::Router;
use pkgwall_core::{
    BlobStore, FirewallEvaluator, MetadataStore, PkgwallConfig, ProxyEngine, Telemetry,
};
use pkgwall_protocols::{build_protocols_router, ProtocolState};
use std::path::PathBuf;
use std::sync::Arc;
use tower_http::trace::TraceLayer;

pub use admin::{
    audit_events_to_csv, audit_events_to_ndjson, AuditChainVerification, ServerStatsResponse,
};
pub use auth::{hash_token_hex, AuthIdentity, AuthMethod, AuthVerifier};
pub use metrics::{cached_rss_bytes, current_rss_bytes};
pub use tls::{build_tls_server_config, serve, serve_on_listener};

/// Shared server state injecting core trait abstractions and auth verification.
#[derive(Clone)]
pub struct ServerState {
    pub config: Arc<PkgwallConfig>,
    pub storage: Arc<dyn BlobStore>,
    pub metadata: Arc<dyn MetadataStore>,
    pub proxy: Arc<dyn ProxyEngine>,
    pub firewall: Arc<dyn FirewallEvaluator>,
    pub telemetry: Arc<Telemetry>,
    pub auth: Arc<AuthVerifier>,
    pub config_path: Option<PathBuf>,
}

impl ServerState {
    pub fn new(
        config: Arc<PkgwallConfig>,
        storage: Arc<dyn BlobStore>,
        metadata: Arc<dyn MetadataStore>,
        proxy: Arc<dyn ProxyEngine>,
        firewall: Arc<dyn FirewallEvaluator>,
        telemetry: Arc<Telemetry>,
    ) -> Self {
        Self::with_config_path(config, storage, metadata, proxy, firewall, telemetry, None)
    }

    pub fn with_config_path(
        config: Arc<PkgwallConfig>,
        storage: Arc<dyn BlobStore>,
        metadata: Arc<dyn MetadataStore>,
        proxy: Arc<dyn ProxyEngine>,
        firewall: Arc<dyn FirewallEvaluator>,
        telemetry: Arc<Telemetry>,
        config_path: Option<PathBuf>,
    ) -> Self {
        let auth = Arc::new(AuthVerifier::new(config.clone()));
        Self {
            config,
            storage,
            metadata,
            proxy,
            firewall,
            telemetry,
            auth,
            config_path,
        }
    }
}

/// Builds the complete `pkgwall` Axum router mounting all 7 package protocols,
/// operational endpoints (`/healthz`, `/readyz`, `/metrics`), and `/api/v1/...` admin APIs.
pub fn build_router(state: ServerState) -> Router {
    let protocol_state = ProtocolState::new(
        state.config.clone(),
        state.storage.clone(),
        state.metadata.clone(),
        state.proxy.clone(),
        state.firewall.clone(),
        state.telemetry.clone(),
    );

    let admin_router = Router::new()
        .route("/api/v1/stats", get(admin::stats_handler))
        .route("/api/v1/audit", get(admin::audit_list_handler))
        .route("/api/v1/audit/verify", get(admin::audit_verify_handler))
        .route(
            "/api/v1/waivers",
            get(admin::waivers_list_handler).post(admin::waivers_create_handler),
        )
        .route(
            "/api/v1/waivers/{id}",
            delete(admin::waivers_delete_handler),
        )
        .route("/api/v1/policy/check", post(admin::policy_check_handler))
        .route(
            "/api/v1/policy/check-batch",
            post(admin::policy_check_batch_handler),
        )
        .route("/api/v1/policy/reload", post(admin::policy_reload_handler));

    let operational_router = Router::new()
        .route("/healthz", get(admin::healthz_handler))
        .route("/readyz", get(admin::readyz_handler))
        .route("/metrics", get(metrics::metrics_handler));

    let stateful_router = Router::new()
        .merge(operational_router)
        .merge(admin_router)
        .with_state(state.clone());

    stateful_router
        .merge(build_protocols_router(protocol_state))
        .layer(middleware::from_fn_with_state(state, auth::auth_middleware))
        .layer(TraceLayer::new_for_http())
}
