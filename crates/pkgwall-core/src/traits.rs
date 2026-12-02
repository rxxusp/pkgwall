use crate::error::Result;
use crate::policy::PolicyConfig;
use crate::types::{
    AdvisoryRecord, AuditEvent, AuditQuery, BlobDigest, BlobMeta, ByteRange, ByteStream,
    CacheStats, CacheStatus, CachedArtifact, Ecosystem, FirewallDecision, PackageEvaluationInput,
    StagedHashes, WaiverRecord,
};
use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::{HeaderMap, Method};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Content-addressable, SHA-256 verified streaming blob store.
#[async_trait]
pub trait BlobStore: Send + Sync {
    async fn exists(&self, digest: &BlobDigest) -> Result<bool>;

    async fn head(&self, digest: &BlobDigest) -> Result<Option<BlobMeta>>;

    /// Opens a streaming reader for a stored blob, optionally sliced to a byte range.
    async fn get_stream(
        &self,
        digest: &BlobDigest,
        range: Option<ByteRange>,
    ) -> Result<(BlobMeta, ByteStream)>;

    /// Streams bytes into CAS storage, computing SHA-256/SHA-1/MD5/SHA-512 on the fly.
    /// Rejects with `DigestMismatch` if `expected_digest` is provided and does not match.
    async fn put_stream(
        &self,
        stream: ByteStream,
        expected_digest: Option<&BlobDigest>,
    ) -> Result<BlobMeta>;

    /// Commits a pre-staged temporary file into CAS storage (zero-copy rename on local disk,
    /// streaming upload on object storage), verifying digest if provided.
    async fn commit_temp_file(
        &self,
        temp_path: &Path,
        expected_digest: Option<&BlobDigest>,
    ) -> Result<BlobMeta>;

    /// Commits a pre-staged temporary file using precomputed hashes from the streaming tee pass,
    /// avoiding a redundant full-file disk read & re-hash.
    async fn commit_staged_file(
        &self,
        temp_path: &Path,
        _hashes: StagedHashes,
        expected_digest: Option<&BlobDigest>,
    ) -> Result<BlobMeta> {
        self.commit_temp_file(temp_path, expected_digest).await
    }

    async fn delete(&self, digest: &BlobDigest) -> Result<bool>;

    async fn list_digests(&self) -> Result<Vec<BlobMeta>>;

    async fn total_bytes(&self) -> Result<u64>;

    /// Directory where streaming proxy tee operations can create temporary staging files.
    fn temp_dir(&self) -> PathBuf;
}

/// Metadata, advisory feed, waiver, and tamper-evident audit store (SQLite WAL or PostgreSQL).
#[async_trait]
pub trait MetadataStore: Send + Sync {
    // --- Cached artifacts ---
    async fn get_artifact(
        &self,
        ecosystem: Ecosystem,
        path: &str,
    ) -> Result<Option<CachedArtifact>>;

    async fn upsert_artifact(&self, artifact: &CachedArtifact) -> Result<()>;

    async fn record_hit(&self, ecosystem: Ecosystem, path: &str) -> Result<()>;

    /// Applies batched hit count increments and `last_accessed_at` updates.
    async fn record_hits_batch(
        &self,
        hits: &[(Ecosystem, String, u64, DateTime<Utc>)],
    ) -> Result<()> {
        for (eco, path, count, _) in hits {
            for _ in 0..*count {
                self.record_hit(*eco, path).await?;
            }
        }
        Ok(())
    }

    async fn delete_artifact(&self, ecosystem: Ecosystem, path: &str) -> Result<bool>;

    async fn list_artifacts(
        &self,
        ecosystem: Option<Ecosystem>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<CachedArtifact>>;

    async fn list_lru_artifacts(&self, limit: usize) -> Result<Vec<CachedArtifact>>;

    // --- Advisories & malicious packages ---
    async fn upsert_advisories(&self, advisories: &[AdvisoryRecord]) -> Result<usize>;

    async fn find_advisories(
        &self,
        ecosystem: Ecosystem,
        package_name: &str,
    ) -> Result<Vec<AdvisoryRecord>>;

    async fn advisory_count(&self) -> Result<u64>;

    // --- Waivers ---
    async fn create_waiver(&self, waiver: &WaiverRecord) -> Result<()>;

    async fn list_waivers(&self, include_revoked: bool) -> Result<Vec<WaiverRecord>>;

    async fn find_matching_waiver(
        &self,
        ecosystem: Ecosystem,
        package_name: &str,
        version: &str,
        rule_id: Option<&str>,
    ) -> Result<Option<WaiverRecord>>;

    async fn revoke_waiver(&self, id: &str) -> Result<bool>;

    // --- Tamper-evident audit log ---
    async fn append_audit_event(&self, event: &AuditEvent) -> Result<i64>;

    /// Atomically links `prev_hash`, computes `event_hash`, and inserts the audit event inside
    /// a serialized storage transaction so concurrent writers cannot fork the hash chain.
    async fn append_chained_audit_event(&self, mut event: AuditEvent) -> Result<AuditEvent> {
        let prev = self.last_audit_hash().await?;
        event.prev_hash = if prev.trim().is_empty() {
            AuditEvent::GENESIS_HASH.to_string()
        } else {
            prev
        };
        event.event_hash = event.compute_hash();
        let seq = self.append_audit_event(&event).await?;
        event.seq = seq;
        Ok(event)
    }

    async fn last_audit_hash(&self) -> Result<String>;

    async fn query_audit_events(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>>;

    async fn all_audit_events_ordered(&self) -> Result<Vec<AuditEvent>>;

    /// Returns a page of audit events with `seq > after_seq` ordered ascending for O(1)-RAM verification.
    async fn list_audit_events_after_seq(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> Result<Vec<AuditEvent>> {
        let all = self.all_audit_events_ordered().await?;
        Ok(all
            .into_iter()
            .filter(|e| e.seq > after_seq)
            .take(limit)
            .collect())
    }

    // --- Stats & readiness ---
    async fn stats(&self) -> Result<CacheStats>;

    async fn health_check(&self) -> Result<()>;
}

/// Supply-chain firewall evaluator.
#[async_trait]
pub trait FirewallEvaluator: Send + Sync {
    async fn evaluate(&self, input: &PackageEvaluationInput) -> Result<FirewallDecision>;

    /// Evaluates a batch of package inputs (typically multiple versions of the same package),
    /// allowing implementations to deduplicate advisory and waiver queries.
    async fn evaluate_batch(
        &self,
        inputs: &[PackageEvaluationInput],
    ) -> Result<Vec<FirewallDecision>> {
        let mut out = Vec::with_capacity(inputs.len());
        for input in inputs {
            out.push(self.evaluate(input).await?);
        }
        Ok(out)
    }

    async fn record_decision(
        &self,
        input: &PackageEvaluationInput,
        decision: &FirewallDecision,
    ) -> Result<AuditEvent>;

    fn policy(&self) -> Arc<PolicyConfig>;

    /// Monotonic counter incremented whenever policy is hot-reloaded.
    fn policy_generation(&self) -> u64 {
        0
    }

    /// Atomically replaces the active policy configuration.
    fn reload_policy(&self, _new_policy: PolicyConfig) -> Result<()> {
        Ok(())
    }
}

/// Request specification for the streaming proxy engine.
#[derive(Debug, Clone)]
pub struct FetchRequest {
    pub ecosystem: Ecosystem,
    pub cache_path: String,
    pub upstream_url: String,
    pub headers: HeaderMap,
    pub range: Option<ByteRange>,
    pub expected_digest: Option<BlobDigest>,
    pub metadata_ttl_secs: Option<u64>,
    pub stale_while_revalidate_secs: u64,
    pub package_name: String,
    pub version: Option<String>,
    pub published_at: Option<DateTime<Utc>>,
    pub license: Option<String>,
    pub default_content_type: String,
    pub is_immutable_blob: bool,
    pub allow_stale_on_error: bool,
}

impl FetchRequest {
    pub fn new(
        ecosystem: Ecosystem,
        cache_path: impl Into<String>,
        upstream_url: impl Into<String>,
        package_name: impl Into<String>,
    ) -> Self {
        Self {
            ecosystem,
            cache_path: cache_path.into(),
            upstream_url: upstream_url.into(),
            headers: HeaderMap::new(),
            range: None,
            expected_digest: None,
            metadata_ttl_secs: Some(300),
            stale_while_revalidate_secs: 86_400,
            package_name: package_name.into(),
            version: None,
            published_at: None,
            license: None,
            default_content_type: "application/octet-stream".to_string(),
            is_immutable_blob: false,
            allow_stale_on_error: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FetchResponseMeta {
    pub status: u16,
    pub content_type: String,
    pub content_length: Option<u64>,
    pub total_size: Option<u64>,
    pub range_resolved: Option<(u64, u64)>,
    pub etag: Option<String>,
    pub digest: Option<BlobDigest>,
    pub cache_status: CacheStatus,
    pub extra_headers: HeaderMap,
}

pub struct FetchResponse {
    pub meta: FetchResponseMeta,
    pub body: ByteStream,
}

pub struct RawUpstreamResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// Bounded-memory streaming HTTP proxy + cache engine.
#[async_trait]
pub trait ProxyEngine: Send + Sync {
    /// Streams an artifact from cache or upstream (simultaneously teeing to CAS without
    /// buffering the full payload in RAM).
    async fn fetch_stream(&self, req: FetchRequest) -> Result<FetchResponse>;

    /// Fetches a bounded metadata payload (JSON/HTML/XML) up to `max_bytes`.
    async fn fetch_bytes(
        &self,
        req: FetchRequest,
        max_bytes: usize,
    ) -> Result<(FetchResponseMeta, Bytes)>;

    /// Serves metadata/headers for a HEAD request from cache or upstream.
    async fn head(&self, req: FetchRequest) -> Result<FetchResponseMeta>;

    /// Executes a raw upstream HTTP call (e.g. OCI WWW-Authenticate token exchange).
    /// Guaranteed to fail with `AirGappedBlocked` when air-gapped mode is enabled.
    async fn upstream_request_raw(
        &self,
        method: Method,
        url: &str,
        headers: HeaderMap,
    ) -> Result<RawUpstreamResponse>;

    fn is_airgapped(&self) -> bool;
}
