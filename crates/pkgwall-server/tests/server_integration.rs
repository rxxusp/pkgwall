use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use bytes::Bytes;
use chrono::Utc;
use futures_util::stream;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use pkgwall_core::{
    AdvisoryRecord, ApiTokenConfig, AuditEvent, AuditQuery, BlobDigest, BlobMeta, BlobStore,
    ByteRange, ByteStream, CacheStats, CachedArtifact, DecisionOutcome, Ecosystem, FetchRequest,
    FetchResponse, FirewallDecision, FirewallEvaluator, MetadataStore, OidcConfig,
    PackageEvaluationInput, PkgwallConfig, PkgwallError, PolicyConfig, PolicyViolation,
    ProxyEngine, RawUpstreamResponse, Result, Severity, Telemetry, TlsConfig, ViolationCategory,
    WaiverRecord,
};
use pkgwall_server::{
    build_router, current_rss_bytes, hash_token_hex, serve_on_listener, ServerState,
    ServerStatsResponse,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower::ServiceExt;

struct MockBlobStore {
    temp: PathBuf,
}

impl MockBlobStore {
    fn new(temp: PathBuf) -> Self {
        Self { temp }
    }
}

#[async_trait]
impl BlobStore for MockBlobStore {
    async fn exists(&self, _digest: &BlobDigest) -> Result<bool> {
        Ok(false)
    }

    async fn head(&self, _digest: &BlobDigest) -> Result<Option<BlobMeta>> {
        Ok(None)
    }

    async fn get_stream(
        &self,
        digest: &BlobDigest,
        _range: Option<ByteRange>,
    ) -> Result<(BlobMeta, ByteStream)> {
        Err(PkgwallError::NotFound(digest.to_string()))
    }

    async fn put_stream(
        &self,
        _stream: ByteStream,
        _expected_digest: Option<&BlobDigest>,
    ) -> Result<BlobMeta> {
        Ok(BlobMeta {
            digest: BlobDigest::from_bytes(b""),
            size: 0,
            sha1: None,
            md5: None,
            sha512: None,
            created_at: Utc::now(),
        })
    }

    async fn commit_temp_file(
        &self,
        _temp_path: &Path,
        _expected_digest: Option<&BlobDigest>,
    ) -> Result<BlobMeta> {
        Ok(BlobMeta {
            digest: BlobDigest::from_bytes(b""),
            size: 0,
            sha1: None,
            md5: None,
            sha512: None,
            created_at: Utc::now(),
        })
    }

    async fn delete(&self, _digest: &BlobDigest) -> Result<bool> {
        Ok(false)
    }

    async fn list_digests(&self) -> Result<Vec<BlobMeta>> {
        Ok(Vec::new())
    }

    async fn total_bytes(&self) -> Result<u64> {
        Ok(0)
    }

    fn temp_dir(&self) -> PathBuf {
        self.temp.clone()
    }
}

struct MockMetadataStore {
    healthy: AtomicBool,
    waivers: Mutex<Vec<WaiverRecord>>,
    audits: Mutex<Vec<AuditEvent>>,
}

impl MockMetadataStore {
    fn new() -> Self {
        Self {
            healthy: AtomicBool::new(true),
            waivers: Mutex::new(Vec::new()),
            audits: Mutex::new(Vec::new()),
        }
    }

    fn seed_audit(&self, ev: AuditEvent) {
        self.audits.lock().unwrap().push(ev);
    }
}

#[async_trait]
impl MetadataStore for MockMetadataStore {
    async fn get_artifact(
        &self,
        _ecosystem: Ecosystem,
        _path: &str,
    ) -> Result<Option<CachedArtifact>> {
        Ok(None)
    }

    async fn upsert_artifact(&self, _artifact: &CachedArtifact) -> Result<()> {
        Ok(())
    }

    async fn record_hit(&self, _ecosystem: Ecosystem, _path: &str) -> Result<()> {
        Ok(())
    }

    async fn delete_artifact(&self, _ecosystem: Ecosystem, _path: &str) -> Result<bool> {
        Ok(false)
    }

    async fn list_artifacts(
        &self,
        _ecosystem: Option<Ecosystem>,
        _limit: usize,
        _offset: usize,
    ) -> Result<Vec<CachedArtifact>> {
        Ok(Vec::new())
    }

    async fn list_lru_artifacts(&self, _limit: usize) -> Result<Vec<CachedArtifact>> {
        Ok(Vec::new())
    }

    async fn upsert_advisories(&self, _advisories: &[AdvisoryRecord]) -> Result<usize> {
        Ok(0)
    }

    async fn find_advisories(
        &self,
        _ecosystem: Ecosystem,
        _package_name: &str,
    ) -> Result<Vec<AdvisoryRecord>> {
        Ok(Vec::new())
    }

    async fn advisory_count(&self) -> Result<u64> {
        Ok(42)
    }

    async fn create_waiver(&self, waiver: &WaiverRecord) -> Result<()> {
        self.waivers.lock().unwrap().push(waiver.clone());
        Ok(())
    }

    async fn list_waivers(&self, include_revoked: bool) -> Result<Vec<WaiverRecord>> {
        let guard = self.waivers.lock().unwrap();
        Ok(guard
            .iter()
            .filter(|w| include_revoked || !w.revoked)
            .cloned()
            .collect())
    }

    async fn find_matching_waiver(
        &self,
        _ecosystem: Ecosystem,
        _package_name: &str,
        _version: &str,
        _rule_id: Option<&str>,
    ) -> Result<Option<WaiverRecord>> {
        Ok(None)
    }

    async fn revoke_waiver(&self, id: &str) -> Result<bool> {
        let mut guard = self.waivers.lock().unwrap();
        for w in guard.iter_mut() {
            if w.id == id && !w.revoked {
                w.revoked = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn append_audit_event(&self, event: &AuditEvent) -> Result<i64> {
        let mut guard = self.audits.lock().unwrap();
        let seq = (guard.len() + 1) as i64;
        let mut ev = event.clone();
        ev.seq = seq;
        guard.push(ev);
        Ok(seq)
    }

    async fn last_audit_hash(&self) -> Result<String> {
        let guard = self.audits.lock().unwrap();
        Ok(guard
            .last()
            .map(|e| e.event_hash.clone())
            .unwrap_or_else(|| AuditEvent::GENESIS_HASH.to_string()))
    }

    async fn query_audit_events(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>> {
        let guard = self.audits.lock().unwrap();
        let filtered = guard
            .iter()
            .filter(|e| query.ecosystem.is_none_or(|eco| e.ecosystem == eco))
            .filter(|e| query.outcome.is_none_or(|out| e.outcome == out))
            .filter(|e| {
                query
                    .package_name
                    .as_ref()
                    .is_none_or(|p| e.package_name.contains(p))
            })
            .skip(query.offset)
            .take(query.limit)
            .cloned()
            .collect();
        Ok(filtered)
    }

    async fn all_audit_events_ordered(&self) -> Result<Vec<AuditEvent>> {
        Ok(self.audits.lock().unwrap().clone())
    }

    async fn stats(&self) -> Result<CacheStats> {
        let guard = self.audits.lock().unwrap();
        let waivers = self.waivers.lock().unwrap();
        Ok(CacheStats {
            total_blobs: 3,
            total_bytes: 1024,
            total_artifacts: 3,
            total_advisories: 42,
            total_waivers: waivers.len() as u64,
            total_audit_events: guard.len() as u64,
        })
    }

    async fn health_check(&self) -> Result<()> {
        if self.healthy.load(Ordering::Relaxed) {
            Ok(())
        } else {
            Err(PkgwallError::Metadata("db unavailable".into()))
        }
    }
}

struct MockProxyEngine {
    airgapped: bool,
}

#[async_trait]
impl ProxyEngine for MockProxyEngine {
    async fn fetch_stream(&self, _req: FetchRequest) -> Result<FetchResponse> {
        let body: ByteStream = Box::pin(stream::iter(vec![Ok(Bytes::from_static(b"{}"))]));
        Ok(FetchResponse {
            meta: pkgwall_core::FetchResponseMeta {
                status: 200,
                content_type: "application/json".to_string(),
                content_length: Some(2),
                total_size: Some(2),
                range_resolved: None,
                etag: None,
                digest: None,
                cache_status: pkgwall_core::CacheStatus::Hit,
                extra_headers: http::HeaderMap::new(),
            },
            body,
        })
    }

    async fn fetch_bytes(
        &self,
        _req: FetchRequest,
        _max_bytes: usize,
    ) -> Result<(pkgwall_core::FetchResponseMeta, Bytes)> {
        let bytes = Bytes::from_static(br#"{"name":"demo","versions":{}}"#);
        Ok((
            pkgwall_core::FetchResponseMeta {
                status: 200,
                content_type: "application/json".to_string(),
                content_length: Some(bytes.len() as u64),
                total_size: Some(bytes.len() as u64),
                range_resolved: None,
                etag: None,
                digest: None,
                cache_status: pkgwall_core::CacheStatus::Hit,
                extra_headers: http::HeaderMap::new(),
            },
            bytes,
        ))
    }

    async fn head(&self, _req: FetchRequest) -> Result<pkgwall_core::FetchResponseMeta> {
        Ok(pkgwall_core::FetchResponseMeta {
            status: 200,
            content_type: "application/octet-stream".to_string(),
            content_length: Some(0),
            total_size: Some(0),
            range_resolved: None,
            etag: None,
            digest: None,
            cache_status: pkgwall_core::CacheStatus::Hit,
            extra_headers: http::HeaderMap::new(),
        })
    }

    async fn upstream_request_raw(
        &self,
        _method: Method,
        url: &str,
        _headers: http::HeaderMap,
    ) -> Result<RawUpstreamResponse> {
        Err(PkgwallError::AirGappedBlocked {
            url: url.to_string(),
        })
    }

    fn is_airgapped(&self) -> bool {
        self.airgapped
    }
}

struct MockFirewall {
    policy: PolicyConfig,
}

#[async_trait]
impl FirewallEvaluator for MockFirewall {
    async fn evaluate(&self, input: &PackageEvaluationInput) -> Result<FirewallDecision> {
        if input.package_name == "evil-pkg" {
            return Ok(FirewallDecision {
                outcome: DecisionOutcome::Block,
                ecosystem: input.ecosystem,
                package_name: input.package_name.clone(),
                version: input.version.clone(),
                violations: vec![PolicyViolation {
                    rule_id: "MAL-2026-0001".to_string(),
                    category: ViolationCategory::Malware,
                    severity: Severity::Critical,
                    message: "Known malicious package".to_string(),
                    reference_url: None,
                    advisory_id: Some("MAL-2026-0001".to_string()),
                }],
                waiver_id: None,
                evaluated_at: Utc::now(),
            });
        }
        Ok(FirewallDecision::allow(
            input.ecosystem,
            &input.package_name,
            &input.version,
        ))
    }

    async fn record_decision(
        &self,
        input: &PackageEvaluationInput,
        decision: &FirewallDecision,
    ) -> Result<AuditEvent> {
        let mut ev = AuditEvent {
            seq: 1,
            id: "audit-1".to_string(),
            timestamp: Utc::now(),
            ecosystem: input.ecosystem,
            package_name: input.package_name.clone(),
            version: Some(input.version.clone()),
            action: "pull".to_string(),
            outcome: decision.outcome,
            rule_ids: decision
                .violations
                .iter()
                .map(|v| v.rule_id.clone())
                .collect(),
            reason: decision.summary(),
            actor: input.requested_by.clone(),
            client_ip: input.source_ip.clone(),
            waiver_id: decision.waiver_id.clone(),
            digest: input.digest.clone(),
            prev_hash: AuditEvent::GENESIS_HASH.to_string(),
            event_hash: String::new(),
        };
        ev.event_hash = ev.compute_hash();
        Ok(ev)
    }

    fn policy(&self) -> Arc<PolicyConfig> {
        Arc::new(self.policy.clone())
    }
}

fn build_test_state(cfg: PkgwallConfig) -> (ServerState, Arc<MockMetadataStore>) {
    let config = Arc::new(cfg);
    let storage = Arc::new(MockBlobStore::new(std::env::temp_dir()));
    let metadata = Arc::new(MockMetadataStore::new());
    let proxy = Arc::new(MockProxyEngine {
        airgapped: config.server.airgapped,
    });
    let firewall = Arc::new(MockFirewall {
        policy: config.policy.clone(),
    });
    let telemetry = Arc::new(Telemetry::new());
    let state = ServerState::new(
        config,
        storage,
        metadata.clone(),
        proxy,
        firewall,
        telemetry,
    );
    (state, metadata)
}

#[tokio::test]
async fn operational_endpoints_healthz_readyz_and_metrics() {
    let mut cfg = PkgwallConfig::default();
    cfg.server.airgapped = true;
    let (state, metadata) = build_test_state(cfg);
    state
        .telemetry
        .record_request(Ecosystem::Npm, pkgwall_core::CacheStatus::Hit);
    let app = build_router(state);

    // /healthz
    let resp = app
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["airgapped"], true);

    // /readyz -> 200 OK
    let resp = app
        .clone()
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // /readyz -> 503 when DB fails
    metadata.healthy.store(false, Ordering::Relaxed);
    let resp = app
        .clone()
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // /metrics -> Prometheus 0.0.4 + RSS
    assert!(current_rss_bytes().is_some());
    let resp = app
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/plain; version=0.0.4")
    );
    let metrics_text = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_text.contains("pkgwall_uptime_seconds"));
    assert!(metrics_text.contains("pkgwall_process_resident_memory_bytes"));
}

#[tokio::test]
async fn admin_endpoints_stats_audit_verify_waivers_and_policy_check() {
    let cfg = PkgwallConfig::default();
    let (state, metadata) = build_test_state(cfg);

    // Seed valid chained audit event
    let mut ev1 = AuditEvent {
        seq: 1,
        id: "ev-1".to_string(),
        timestamp: Utc::now(),
        ecosystem: Ecosystem::Npm,
        package_name: "evil-pkg".to_string(),
        version: Some("1.0.0".to_string()),
        action: "pull".to_string(),
        outcome: DecisionOutcome::Block,
        rule_ids: vec!["MAL-2026-0001".to_string()],
        reason: "Malware detected".to_string(),
        actor: Some("dev".to_string()),
        client_ip: None,
        waiver_id: None,
        digest: None,
        prev_hash: AuditEvent::GENESIS_HASH.to_string(),
        event_hash: String::new(),
    };
    ev1.event_hash = ev1.compute_hash();
    metadata.seed_audit(ev1);

    let app = build_router(state);

    // /api/v1/stats
    let resp = app
        .clone()
        .oneshot(Request::get("/api/v1/stats").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let stats: ServerStatsResponse = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(stats.cache.total_advisories, 42);

    // /api/v1/audit?format=sarif
    let resp = app
        .clone()
        .oneshot(
            Request::get("/api/v1/audit?format=sarif")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let sarif: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 1);

    // /api/v1/audit/verify (valid)
    let resp = app
        .clone()
        .oneshot(
            Request::get("/api/v1/audit/verify")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let verify_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(verify_json["valid"], true);
    assert_eq!(verify_json["total_events"], 1);

    // Waivers CRUD
    let create_body = serde_json::json!({
        "ecosystem": "npm",
        "package_pattern": "evil-pkg",
        "version_pattern": "1.0.0",
        "reason": "Sandbox testing"
    });
    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/waivers")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(create_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created: WaiverRecord = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();

    let resp = app
        .clone()
        .oneshot(Request::get("/api/v1/waivers").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let list: Vec<WaiverRecord> = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(list.len(), 1);

    let resp = app
        .clone()
        .oneshot(
            Request::delete(format!("/api/v1/waivers/{}", created.id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Policy check
    let check_body = PackageEvaluationInput::new(Ecosystem::Npm, "evil-pkg", "1.0.0");
    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/policy/check")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_string(&check_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let decision: FirewallDecision = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(decision.outcome, DecisionOutcome::Block);

    // Tamper with audit chain and verify fails
    metadata.audits.lock().unwrap()[0].reason = "tampered".to_string();
    let resp = app
        .oneshot(
            Request::get("/api/v1/audit/verify")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let verify_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(verify_json["valid"], false);
    assert_eq!(verify_json["first_invalid_seq"], 1);
}

#[tokio::test]
async fn scoped_api_tokens_bearer_and_basic_auth_and_anonymous_pulls() {
    let mut cfg = PkgwallConfig::default();
    cfg.auth.enabled = true;
    cfg.auth.allow_anonymous_pulls = false;
    cfg.auth.tokens = vec![
        ApiTokenConfig {
            id: "npm-ci".to_string(),
            name: "npm-ci".to_string(),
            sha256_hash: hash_token_hex("npm-secret"),
            scopes: vec!["pull:npm".to_string()],
        },
        ApiTokenConfig {
            id: "auditor".to_string(),
            name: "auditor".to_string(),
            sha256_hash: hash_token_hex("audit-secret"),
            scopes: vec!["admin:audit".to_string(), "metrics:read".to_string()],
        },
    ];
    let (state, _) = build_test_state(cfg.clone());
    let app = build_router(state);

    // Unauthenticated /npm -> 401
    let resp = app
        .clone()
        .oneshot(Request::get("/npm/demo").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Basic auth user:token on /npm -> 200
    let basic_val = base64::engine::general_purpose::STANDARD.encode("ci-user:npm-secret");
    let resp = app
        .clone()
        .oneshot(
            Request::get("/npm/demo")
                .header(header::AUTHORIZATION, format!("Basic {basic_val}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // npm token on /pypi/simple/demo/ -> 403 Forbidden
    let resp = app
        .clone()
        .oneshot(
            Request::get("/pypi/simple/demo/")
                .header(header::AUTHORIZATION, "Bearer npm-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // auditor token on /metrics & /api/v1/audit -> 200, on /api/v1/waivers -> 403
    let resp = app
        .clone()
        .oneshot(
            Request::get("/metrics")
                .header(header::AUTHORIZATION, "Bearer audit-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::get("/api/v1/waivers")
                .header(header::AUTHORIZATION, "Bearer audit-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // allow_anonymous_pulls = true allows unauth /npm/demo, still protects /api/v1/stats
    cfg.auth.allow_anonymous_pulls = true;
    let (state_anon, _) = build_test_state(cfg);
    let app_anon = build_router(state_anon);

    let resp = app_anon
        .clone()
        .oneshot(Request::get("/npm/demo").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app_anon
        .oneshot(Request::get("/api/v1/stats").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[derive(serde::Serialize)]
struct TestClaims {
    sub: String,
    iss: String,
    aud: String,
    exp: usize,
    scope: String,
    roles: Vec<String>,
}

#[tokio::test]
async fn oidc_hs256_and_jwks_and_airgapped_block() {
    let secret = "super-secret-hs256-key-for-tests";
    let mut cfg = PkgwallConfig::default();
    cfg.auth.enabled = true;
    cfg.auth.oidc = Some(OidcConfig {
        issuer: "https://idp.example.com".to_string(),
        audience: "pkgwall".to_string(),
        jwks_url: None,
        hs256_secret: Some(secret.to_string()),
        public_key_pem: None,
    });
    let (state, _) = build_test_state(cfg);
    let app = build_router(state);

    let valid_claims = TestClaims {
        sub: "alice@example.com".to_string(),
        iss: "https://idp.example.com".to_string(),
        aud: "pkgwall".to_string(),
        exp: (Utc::now().timestamp() + 3600) as usize,
        scope: "metrics:read".to_string(),
        roles: vec!["admin:audit".to_string()],
    };
    let jwt = encode(
        &Header::new(Algorithm::HS256),
        &valid_claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap();

    let resp = app
        .clone()
        .oneshot(
            Request::get("/api/v1/audit")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Expired JWT -> 401
    let expired_claims = TestClaims {
        sub: "alice@example.com".to_string(),
        iss: "https://idp.example.com".to_string(),
        aud: "pkgwall".to_string(),
        exp: 1000,
        scope: "admin:*".to_string(),
        roles: vec![],
    };
    let expired_jwt = encode(
        &Header::new(Algorithm::HS256),
        &expired_claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap();
    let resp = app
        .oneshot(
            Request::get("/api/v1/audit")
                .header(header::AUTHORIZATION, format!("Bearer {expired_jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Dynamic JWKS fetch & air-gapped rejection
    let tmp = tempfile::tempdir().unwrap();
    let priv_pem_path = tmp.path().join("rsa_priv.pem");
    let pub_der_path = tmp.path().join("rsa_pub.der");
    let gen_status = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            priv_pem_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(gen_status.success());

    // Extract modulus/exponent via openssl rsa -pubout -outform DER or test PEM directly + mock JWKS
    let pub_pem_path = tmp.path().join("rsa_pub.pem");
    let pub_status = Command::new("openssl")
        .args([
            "rsa",
            "-in",
            priv_pem_path.to_str().unwrap(),
            "-pubout",
            "-out",
            pub_pem_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(pub_status.success());
    let _ = pub_der_path;

    let priv_pem = std::fs::read(&priv_pem_path).unwrap();
    let pub_pem = std::fs::read_to_string(&pub_pem_path).unwrap();

    // Verify static public_key_pem RS256
    let mut rs_header = Header::new(Algorithm::RS256);
    rs_header.kid = Some("test-kid-1".to_string());
    let rs_jwt = encode(
        &rs_header,
        &valid_claims,
        &EncodingKey::from_rsa_pem(&priv_pem).unwrap(),
    )
    .unwrap();

    let mut cfg_pem = PkgwallConfig::default();
    cfg_pem.auth.enabled = true;
    cfg_pem.auth.oidc = Some(OidcConfig {
        issuer: "https://idp.example.com".to_string(),
        audience: "pkgwall".to_string(),
        jwks_url: None,
        hs256_secret: None,
        public_key_pem: Some(pub_pem),
    });
    let (state_pem, _) = build_test_state(cfg_pem);
    let resp = build_router(state_pem)
        .oneshot(
            Request::get("/api/v1/stats")
                .header(header::AUTHORIZATION, format!("Bearer {rs_jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Mock JWKS server using HMAC or RSA? Wait: JWKS with oct/RSA — let's spin up a mock JWKS server returning an empty/non-matching JWKS or valid oct JWK!
    // Actually jsonwebtoken supports JwkSet with RSA or oct; let's test airgapped blocks JWKS fetch even before HTTP call!
    let jwks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let jwks_addr = jwks_listener.local_addr().unwrap();
    let jwks_router = Router::new().route(
        "/jwks.json",
        get(|| async {
            Json(serde_json::json!({
                "keys": [{
                    "kty": "oct",
                    "kid": "k1",
                    "alg": "HS256",
                    "k": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"jwks-oct-key-123")
                }]
            }))
        }),
    );
    let (jwks_tx, jwks_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(jwks_listener, jwks_router)
            .with_graceful_shutdown(async {
                let _ = jwks_rx.await;
            })
            .await
            .unwrap();
    });

    let mut cfg_airgap = PkgwallConfig::default();
    cfg_airgap.server.airgapped = true;
    cfg_airgap.auth.enabled = true;
    cfg_airgap.auth.oidc = Some(OidcConfig {
        issuer: "https://idp.example.com".to_string(),
        audience: "pkgwall".to_string(),
        jwks_url: Some(format!("http://{jwks_addr}/jwks.json")),
        hs256_secret: None,
        public_key_pem: None,
    });
    let (state_airgap, _) = build_test_state(cfg_airgap);
    let resp = build_router(state_airgap)
        .oneshot(
            Request::get("/api/v1/stats")
                .header(header::AUTHORIZATION, format!("Bearer {rs_jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let _ = jwks_tx.send(());
}

#[tokio::test]
async fn tls_and_mtls_serve_on_listener() {
    let tmp = tempfile::tempdir().unwrap();
    let ca_key = tmp.path().join("ca.key");
    let ca_cert = tmp.path().join("ca.crt");
    let srv_key = tmp.path().join("srv.key");
    let srv_csr = tmp.path().join("srv.csr");
    let srv_ext = tmp.path().join("srv.ext");
    let srv_cert = tmp.path().join("srv.crt");
    let cli_key = tmp.path().join("cli.key");
    let cli_csr = tmp.path().join("cli.csr");
    let cli_cert = tmp.path().join("cli.crt");

    // Generate CA (X.509 v3) using a self-contained OpenSSL config
    let ca_cnf = tmp.path().join("ca.cnf");
    std::fs::write(
        &ca_cnf,
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=pkgwall-test-ca\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
    )
    .unwrap();
    assert!(Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-config",
            ca_cnf.to_str().unwrap(),
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_cert.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    // Server cert with SAN IP:127.0.0.1
    std::fs::write(&srv_ext, "subjectAltName=IP:127.0.0.1,DNS:localhost\n").unwrap();
    assert!(Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-keyout",
            srv_key.to_str().unwrap(),
            "-out",
            srv_csr.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            srv_csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            srv_cert.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            srv_ext.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    // Client cert (X.509 v3 with clientAuth EKU)
    let cli_ext = tmp.path().join("cli.ext");
    std::fs::write(
        &cli_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n",
    )
    .unwrap();
    assert!(Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=pkgwall-client",
            "-keyout",
            cli_key.to_str().unwrap(),
            "-out",
            cli_csr.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            cli_csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            cli_cert.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            cli_ext.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    let mut cfg = PkgwallConfig::default();
    cfg.server.tls = Some(TlsConfig {
        cert_path: srv_cert.clone(),
        key_path: srv_key.clone(),
        client_ca_path: Some(ca_cert.clone()),
    });
    let config = Arc::new(cfg.clone());
    let (state, _) = build_test_state(cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();

    let srv_handle = tokio::spawn(async move {
        serve_on_listener(listener, config, state, async move {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });

    let ca_pem = std::fs::read(&ca_cert).unwrap();
    let root_cert = reqwest::Certificate::from_pem(&ca_pem).unwrap();

    // Without client cert -> mTLS rejects
    let no_cli_client = reqwest::Client::builder()
        .add_root_certificate(root_cert.clone())
        .build()
        .unwrap();
    let res = no_cli_client
        .get(format!("https://{addr}/healthz"))
        .send()
        .await;
    assert!(res.is_err(), "expected mTLS to reject client without cert");

    // With client cert -> mTLS succeeds
    let mut combined_pem = std::fs::read(&cli_cert).unwrap();
    combined_pem.extend_from_slice(&std::fs::read(&cli_key).unwrap());
    let identity = reqwest::Identity::from_pem(&combined_pem).unwrap();

    let mtls_client = reqwest::Client::builder()
        .add_root_certificate(root_cert)
        .identity(identity)
        .build()
        .unwrap();
    let resp = mtls_client
        .get(format!("https://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: HashMap<String, serde_json::Value> = resp.json().await.unwrap();
    assert_eq!(body["status"], "ok");

    let _ = tx.send(());
    srv_handle.await.unwrap();
}

#[tokio::test]
async fn policy_check_batch_hot_reload_push_rbac_and_client_ip_audit() {
    struct LiveFirewall {
        policy: std::sync::RwLock<PolicyConfig>,
        generation: std::sync::atomic::AtomicU64,
    }

    #[async_trait]
    impl FirewallEvaluator for LiveFirewall {
        async fn evaluate(
            &self,
            input: &PackageEvaluationInput,
        ) -> pkgwall_core::Result<FirewallDecision> {
            let deny_gpl = self
                .policy
                .read()
                .unwrap()
                .license
                .deny
                .iter()
                .any(|d| Some(d.as_str()) == input.license.as_deref());
            if deny_gpl {
                Ok(FirewallDecision {
                    outcome: DecisionOutcome::Block,
                    ecosystem: input.ecosystem,
                    package_name: input.package_name.clone(),
                    version: input.version.clone(),
                    violations: vec![pkgwall_core::PolicyViolation {
                        rule_id: "license.denied".into(),
                        category: pkgwall_core::ViolationCategory::License,
                        severity: pkgwall_core::Severity::High,
                        message: "denied license".into(),
                        reference_url: None,
                        advisory_id: None,
                    }],
                    waiver_id: None,
                    evaluated_at: Utc::now(),
                })
            } else {
                Ok(FirewallDecision::allow(
                    input.ecosystem,
                    &input.package_name,
                    &input.version,
                ))
            }
        }

        async fn record_decision(
            &self,
            input: &PackageEvaluationInput,
            decision: &FirewallDecision,
        ) -> pkgwall_core::Result<AuditEvent> {
            let mut ev = AuditEvent {
                seq: 0,
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                ecosystem: input.ecosystem,
                package_name: input.package_name.clone(),
                version: Some(input.version.clone()),
                action: "pull".into(),
                outcome: decision.outcome,
                rule_ids: Vec::new(),
                reason: decision.summary(),
                actor: input.requested_by.clone(),
                client_ip: input.source_ip.clone(),
                waiver_id: None,
                digest: input.digest.clone(),
                prev_hash: AuditEvent::GENESIS_HASH.to_string(),
                event_hash: String::new(),
            };
            ev.event_hash = ev.compute_hash();
            Ok(ev)
        }

        fn policy(&self) -> Arc<PolicyConfig> {
            Arc::new(self.policy.read().unwrap().clone())
        }

        fn policy_generation(&self) -> u64 {
            self.generation.load(std::sync::atomic::Ordering::Relaxed)
        }

        fn reload_policy(&self, new_policy: PolicyConfig) -> pkgwall_core::Result<()> {
            *self.policy.write().unwrap() = new_policy;
            self.generation
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("pkgwall.toml");

    let mut cfg = PkgwallConfig::default();
    cfg.auth.enabled = true;
    cfg.auth.allow_anonymous_pulls = false;
    cfg.auth.tokens = vec![
        pkgwall_core::ApiTokenConfig {
            id: "pull-only".into(),
            name: "Pull Only".into(),
            sha256_hash: hash_token_hex("pull-tok"),
            scopes: vec!["pull:npm".into()],
        },
        pkgwall_core::ApiTokenConfig {
            id: "push-admin".into(),
            name: "Push & Policy Admin".into(),
            sha256_hash: hash_token_hex("push-tok"),
            scopes: vec![
                "push:npm".into(),
                "admin:policy".into(),
                "admin:audit".into(),
            ],
        },
    ];
    cfg.policy.license.enabled = true;
    cfg.policy.license.deny = vec!["GPL-3.0-only".into()];
    std::fs::write(&cfg_path, cfg.to_toml_string().unwrap()).unwrap();

    let config = Arc::new(cfg.clone());
    let storage = Arc::new(MockBlobStore::new(tmp.path().to_path_buf()));
    let metadata = Arc::new(MockMetadataStore::new());
    let proxy = Arc::new(MockProxyEngine { airgapped: false });
    let firewall = Arc::new(LiveFirewall {
        policy: std::sync::RwLock::new(config.policy.clone()),
        generation: std::sync::atomic::AtomicU64::new(1),
    });
    let telemetry = Arc::new(Telemetry::new());
    let state = ServerState::with_config_path(
        config,
        storage,
        metadata.clone(),
        proxy,
        firewall,
        telemetry,
        Some(cfg_path.clone()),
    );
    let app = build_router(state);

    // 1. pull:npm token gets 403 Forbidden on PUT /npm/private-pkg; push:npm succeeds!
    let npm_put_body = serde_json::json!({
        "name": "private-pkg",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": { "name": "private-pkg", "version": "1.0.0", "license": "MIT", "dist": {} }
        }
    })
    .to_string();
    let res_forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/npm/private-pkg")
                .header(header::AUTHORIZATION, "Bearer pull-tok")
                .body(Body::from(npm_put_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_forbidden.status(), StatusCode::FORBIDDEN);

    let res_push_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/npm/private-pkg")
                .header(header::AUTHORIZATION, "Bearer push-tok")
                .body(Body::from(npm_put_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_push_ok.status(), StatusCode::CREATED);

    // 2. POST /api/v1/policy/check-batch
    let mut bad_in = PackageEvaluationInput::new(Ecosystem::Npm, "gpl-lib", "1.0.0");
    bad_in.license = Some("GPL-3.0-only".into());
    let ok_in = PackageEvaluationInput::new(Ecosystem::Npm, "mit-lib", "1.0.0");
    let batch_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/policy/check-batch")
                .header(header::AUTHORIZATION, "Bearer push-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&vec![bad_in.clone(), ok_in]).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(batch_res.status(), StatusCode::OK);
    let decisions: Vec<FirewallDecision> = serde_json::from_slice(
        &axum::body::to_bytes(batch_res.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(decisions[0].outcome, DecisionOutcome::Block);
    assert_eq!(decisions[1].outcome, DecisionOutcome::Allow);

    // 3. Modify pkgwall.toml on disk & POST /api/v1/policy/reload with X-Forwarded-For
    let mut updated_cfg = cfg;
    updated_cfg.policy.license.deny.clear();
    std::fs::write(&cfg_path, updated_cfg.to_toml_string().unwrap()).unwrap();

    let reload_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/policy/reload")
                .header(header::AUTHORIZATION, "Bearer push-tok")
                .header("x-forwarded-for", "203.0.113.42, 10.0.0.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reload_res.status(), StatusCode::OK);
    let reload_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(reload_res.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(reload_json["generation"], 2);

    // Confirm client_ip propagated into the chained policy_reload audit event!
    let events = metadata.all_audit_events_ordered().await.unwrap();
    let reload_ev = events.iter().find(|e| e.action == "policy_reload").unwrap();
    assert_eq!(reload_ev.client_ip.as_deref(), Some("203.0.113.42"));
}
