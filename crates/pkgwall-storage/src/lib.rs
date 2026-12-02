//! Content-addressable blob storage (local disk + S3/GCS-compatible) and air-gapped mirror bundles.

mod local;
mod mirror;
mod object;

pub use local::LocalBlobStore;
pub use mirror::{
    enforce_size_limit, export_mirror_bundle, import_mirror_bundle, spawn_background_eviction,
};
pub use object::{sign_sigv4, sign_sigv4_with_session_token, ObjectBlobStore};

use pkgwall_core::{BlobStore, Result, StorageConfig};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MirrorExportSummary {
    pub artifacts: usize,
    pub blobs: usize,
    pub total_bytes: u64,
    pub advisories: usize,
}

/// Builds a concrete [`BlobStore`] backend from [`StorageConfig`].
pub async fn build_blob_store(config: &StorageConfig) -> Result<Arc<dyn BlobStore>> {
    match config {
        StorageConfig::Local {
            root,
            max_size_bytes,
        } => Ok(Arc::new(LocalBlobStore::open(root, *max_size_bytes)?)),
        StorageConfig::S3 {
            bucket,
            endpoint,
            region,
            prefix,
            access_key_id,
            secret_access_key,
            session_token,
            path_style,
            temp_dir,
        } => Ok(Arc::new(ObjectBlobStore::new_s3_with_session_token(
            bucket.clone(),
            endpoint.clone(),
            region.clone(),
            prefix.clone(),
            access_key_id.clone(),
            secret_access_key.clone(),
            session_token.clone(),
            *path_style,
            temp_dir.clone(),
        )?)),
        StorageConfig::Gcs {
            bucket,
            endpoint,
            prefix,
            bearer_token,
            temp_dir,
        } => Ok(Arc::new(ObjectBlobStore::new_gcs(
            bucket.clone(),
            endpoint.clone(),
            prefix.clone(),
            bearer_token.clone(),
            temp_dir.clone(),
        )?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use axum::body::Body;
    use axum::extract::{Path as AxumPath, Query, State};
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;
    use axum::Router;
    use bytes::Bytes;
    use chrono::Utc;
    use futures_util::StreamExt;
    use md5::Md5;
    use pkgwall_core::{
        AdvisoryRecord, AuditEvent, AuditQuery, BlobDigest, ByteRange, ByteStream, CacheStats,
        CachedArtifact, Ecosystem, MetadataStore, PkgwallError, Severity, WaiverRecord,
    };
    use sha1::Sha1;
    use sha2::{Digest, Sha512};
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Mutex;
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    fn stream_from_chunks(chunks: Vec<Bytes>) -> ByteStream {
        Box::pin(futures_util::stream::iter(chunks.into_iter().map(Ok)))
    }

    async fn collect_stream(mut stream: ByteStream) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(item) = stream.next().await {
            out.extend_from_slice(&item?);
        }
        Ok(out)
    }

    #[derive(Default)]
    struct InMemMeta {
        artifacts: Mutex<HashMap<(Ecosystem, String), CachedArtifact>>,
        advisories: Mutex<Vec<AdvisoryRecord>>,
    }

    #[async_trait]
    impl MetadataStore for InMemMeta {
        async fn get_artifact(
            &self,
            ecosystem: Ecosystem,
            path: &str,
        ) -> Result<Option<CachedArtifact>> {
            Ok(self
                .artifacts
                .lock()
                .unwrap()
                .get(&(ecosystem, path.to_string()))
                .cloned())
        }

        async fn upsert_artifact(&self, artifact: &CachedArtifact) -> Result<()> {
            self.artifacts.lock().unwrap().insert(
                (artifact.ecosystem, artifact.path.clone()),
                artifact.clone(),
            );
            Ok(())
        }

        async fn record_hit(&self, ecosystem: Ecosystem, path: &str) -> Result<()> {
            if let Some(a) = self
                .artifacts
                .lock()
                .unwrap()
                .get_mut(&(ecosystem, path.to_string()))
            {
                a.hit_count += 1;
                a.last_accessed_at = Utc::now();
            }
            Ok(())
        }

        async fn delete_artifact(&self, ecosystem: Ecosystem, path: &str) -> Result<bool> {
            Ok(self
                .artifacts
                .lock()
                .unwrap()
                .remove(&(ecosystem, path.to_string()))
                .is_some())
        }

        async fn list_artifacts(
            &self,
            ecosystem: Option<Ecosystem>,
            limit: usize,
            offset: usize,
        ) -> Result<Vec<CachedArtifact>> {
            let guard = self.artifacts.lock().unwrap();
            let mut items: Vec<_> = guard
                .values()
                .filter(|a| ecosystem.is_none_or(|e| a.ecosystem == e))
                .cloned()
                .collect();
            items.sort_by(|a, b| a.path.cmp(&b.path));
            Ok(items.into_iter().skip(offset).take(limit).collect())
        }

        async fn list_lru_artifacts(&self, limit: usize) -> Result<Vec<CachedArtifact>> {
            let guard = self.artifacts.lock().unwrap();
            let mut items: Vec<_> = guard.values().cloned().collect();
            items.sort_by_key(|a| a.last_accessed_at);
            items.truncate(limit);
            Ok(items)
        }

        async fn upsert_advisories(&self, advisories: &[AdvisoryRecord]) -> Result<usize> {
            let mut guard = self.advisories.lock().unwrap();
            for adv in advisories {
                if let Some(existing) = guard.iter_mut().find(|a| a.id == adv.id) {
                    *existing = adv.clone();
                } else {
                    guard.push(adv.clone());
                }
            }
            Ok(advisories.len())
        }

        async fn find_advisories(
            &self,
            ecosystem: Ecosystem,
            package_name: &str,
        ) -> Result<Vec<AdvisoryRecord>> {
            let guard = self.advisories.lock().unwrap();
            Ok(guard
                .iter()
                .filter(|a| a.ecosystem == ecosystem && a.package_name == package_name)
                .cloned()
                .collect())
        }

        async fn advisory_count(&self) -> Result<u64> {
            Ok(self.advisories.lock().unwrap().len() as u64)
        }

        async fn create_waiver(&self, _waiver: &WaiverRecord) -> Result<()> {
            Ok(())
        }
        async fn list_waivers(&self, _include_revoked: bool) -> Result<Vec<WaiverRecord>> {
            Ok(Vec::new())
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
        async fn revoke_waiver(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }
        async fn append_audit_event(&self, _event: &AuditEvent) -> Result<i64> {
            Ok(1)
        }
        async fn last_audit_hash(&self) -> Result<String> {
            Ok(AuditEvent::GENESIS_HASH.to_string())
        }
        async fn query_audit_events(&self, _query: &AuditQuery) -> Result<Vec<AuditEvent>> {
            Ok(Vec::new())
        }
        async fn all_audit_events_ordered(&self) -> Result<Vec<AuditEvent>> {
            Ok(Vec::new())
        }
        async fn stats(&self) -> Result<CacheStats> {
            Ok(CacheStats::default())
        }
        async fn health_check(&self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn local_streaming_put_head_get_delete() {
        let dir = tempdir().unwrap();
        let store = LocalBlobStore::open(dir.path(), None).unwrap();

        // > 64 KiB payload split across multiple chunks
        let payload: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
        let chunks = payload
            .chunks(19 * 1024)
            .map(Bytes::copy_from_slice)
            .collect();
        let expected = BlobDigest::from_bytes(&payload);

        let meta = store
            .put_stream(stream_from_chunks(chunks), Some(&expected))
            .await
            .unwrap();
        assert_eq!(meta.digest, expected);
        assert_eq!(meta.size, payload.len() as u64);
        assert_eq!(
            meta.sha1.as_deref(),
            Some(hex::encode(Sha1::digest(&payload)).as_str())
        );
        assert_eq!(
            meta.md5.as_deref(),
            Some(hex::encode(Md5::digest(&payload)).as_str())
        );
        assert_eq!(
            meta.sha512.as_deref(),
            Some(hex::encode(Sha512::digest(&payload)).as_str())
        );

        assert!(store.exists(&expected).await.unwrap());
        let head_meta = store.head(&expected).await.unwrap().unwrap();
        assert_eq!(head_meta.size, payload.len() as u64);

        // Verify CAS layout <root>/sha256/<aa>/<bb>/<digest>
        let (aa, bb) = expected.shard_prefix();
        assert!(dir
            .path()
            .join("sha256")
            .join(aa)
            .join(bb)
            .join(expected.hex())
            .exists());
        assert!(dir
            .path()
            .join("sha256")
            .join(aa)
            .join(bb)
            .join(format!("{}.meta.json", expected.hex()))
            .exists());

        // Full read
        let (_, stream) = store.get_stream(&expected, None).await.unwrap();
        let downloaded = collect_stream(stream).await.unwrap();
        assert_eq!(downloaded, payload);

        // List & total_bytes
        let list = store.list_digests().await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(store.total_bytes().await.unwrap(), payload.len() as u64);

        // Delete
        assert!(store.delete(&expected).await.unwrap());
        assert!(!store.exists(&expected).await.unwrap());
        assert!(!store.delete(&expected).await.unwrap());
    }

    #[tokio::test]
    async fn local_range_reads_and_invalid_ranges() {
        let dir = tempdir().unwrap();
        let store = LocalBlobStore::open(dir.path(), None).unwrap();
        let payload: Vec<u8> = (0..100_000).map(|i| (i % 199) as u8).collect();
        let meta = store
            .put_stream(stream_from_chunks(vec![Bytes::from(payload.clone())]), None)
            .await
            .unwrap();

        // Bounded range across > 64 KiB
        let range = ByteRange {
            start: 1000,
            end_inclusive: Some(70_500),
        };
        let (_, stream) = store.get_stream(&meta.digest, Some(range)).await.unwrap();
        let got = collect_stream(stream).await.unwrap();
        assert_eq!(got, &payload[1000..=70_500]);

        // Open-ended range
        let open_range = ByteRange {
            start: 99_900,
            end_inclusive: None,
        };
        let (_, stream) = store
            .get_stream(&meta.digest, Some(open_range))
            .await
            .unwrap();
        assert_eq!(collect_stream(stream).await.unwrap(), &payload[99_900..]);

        // Range clamping beyond end
        let clamp_range = ByteRange {
            start: 99_950,
            end_inclusive: Some(500_000),
        };
        let (_, stream) = store
            .get_stream(&meta.digest, Some(clamp_range))
            .await
            .unwrap();
        assert_eq!(collect_stream(stream).await.unwrap(), &payload[99_950..]);

        // Out-of-bounds start -> RangeNotSatisfiable
        let oob = ByteRange {
            start: 100_000,
            end_inclusive: None,
        };
        let err = store
            .get_stream(&meta.digest, Some(oob))
            .await
            .err()
            .unwrap();
        assert!(matches!(
            err,
            PkgwallError::RangeNotSatisfiable { size: 100_000 }
        ));
    }

    #[tokio::test]
    async fn local_digest_mismatch_and_atomic_commit() {
        let dir = tempdir().unwrap();
        let store = LocalBlobStore::open(dir.path(), None).unwrap();
        let wrong = BlobDigest::from_bytes(b"something-else");

        let err = store
            .put_stream(
                stream_from_chunks(vec![Bytes::from_static(b"actual-data")]),
                Some(&wrong),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, PkgwallError::DigestMismatch { .. }));
        assert_eq!(store.list_digests().await.unwrap().len(), 0);
        // Ensure no leaked files in tmp/
        assert_eq!(std::fs::read_dir(store.temp_dir()).unwrap().count(), 0);

        // commit_temp_file success
        let staged = store.temp_dir().join("staged-blob.part");
        tokio::fs::write(&staged, b"staged-content").await.unwrap();
        let expected = BlobDigest::from_bytes(b"staged-content");
        let meta = store
            .commit_temp_file(&staged, Some(&expected))
            .await
            .unwrap();
        assert_eq!(meta.digest, expected);
        assert!(!staged.exists());
        assert!(store.exists(&expected).await.unwrap());

        // commit_temp_file mismatch
        let bad_staged = store.temp_dir().join("bad-staged.part");
        tokio::fs::write(&bad_staged, b"bad-content").await.unwrap();
        let err = store
            .commit_temp_file(&bad_staged, Some(&expected))
            .await
            .unwrap_err();
        assert!(matches!(err, PkgwallError::DigestMismatch { .. }));
        assert!(!bad_staged.exists());
    }

    // --- Mock S3 / GCS HTTP Server ---
    #[derive(Default, Clone)]
    struct MockS3State {
        objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        require_sigv4: bool,
        expected_bearer: Option<String>,
    }

    fn check_auth(headers: &HeaderMap, state: &MockS3State) -> bool {
        if state.require_sigv4 {
            let auth = headers
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !auth.starts_with("AWS4-HMAC-SHA256 Credential=")
                || !auth.contains("SignedHeaders=")
                || !auth.contains("Signature=")
            {
                return false;
            }
            if headers.get("x-amz-date").is_none() || headers.get("x-amz-content-sha256").is_none()
            {
                return false;
            }
        }
        if let Some(ref token) = state.expected_bearer {
            let expected = format!("Bearer {token}");
            let got = headers
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if got != expected {
                return false;
            }
        }
        true
    }

    async fn mock_bucket_list(
        State(state): State<MockS3State>,
        AxumPath(bucket): AxumPath<String>,
        Query(params): Query<HashMap<String, String>>,
        headers: HeaderMap,
    ) -> Response {
        if !check_auth(&headers, &state) {
            return StatusCode::FORBIDDEN.into_response();
        }
        let prefix = params.get("prefix").cloned().unwrap_or_default();
        let full_prefix = format!("{bucket}/{prefix}");
        let guard = state.objects.lock().unwrap();
        let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>");
        for (full_key, data) in guard.iter() {
            if let Some(rel_key) = full_key.strip_prefix(&format!("{bucket}/")) {
                if full_key.starts_with(&full_prefix) {
                    xml.push_str(&format!(
                        "<Contents><Key>{rel_key}</Key><Size>{}</Size><LastModified>2026-01-01T00:00:00Z</LastModified></Contents>",
                        data.len()
                    ));
                }
            }
        }
        xml.push_str("</ListBucketResult>");
        (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "application/xml")],
            xml,
        )
            .into_response()
    }

    async fn mock_object_get(
        State(state): State<MockS3State>,
        AxumPath((bucket, key)): AxumPath<(String, String)>,
        headers: HeaderMap,
    ) -> Response {
        if !check_auth(&headers, &state) {
            return StatusCode::FORBIDDEN.into_response();
        }
        let full_key = format!("{bucket}/{key}");
        let guard = state.objects.lock().unwrap();
        let Some(data) = guard.get(&full_key) else {
            return StatusCode::NOT_FOUND.into_response();
        };

        if let Some(range_hdr) = headers
            .get(http::header::RANGE)
            .and_then(|v| v.to_str().ok())
        {
            let Ok(r) = ByteRange::parse_header(range_hdr, Some(data.len() as u64)) else {
                return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            };
            let Ok((start, end, _)) = r.resolve(data.len() as u64) else {
                return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            };
            let slice = data[start as usize..=end as usize].to_vec();
            let mut resp = Response::new(Body::from(slice));
            *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
            resp.headers_mut().insert(
                http::header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes {start}-{end}/{}", data.len())).unwrap(),
            );
            return resp;
        }

        (StatusCode::OK, data.clone()).into_response()
    }

    async fn mock_object_head(
        State(state): State<MockS3State>,
        AxumPath((bucket, key)): AxumPath<(String, String)>,
        headers: HeaderMap,
    ) -> Response {
        if !check_auth(&headers, &state) {
            return StatusCode::FORBIDDEN.into_response();
        }
        let full_key = format!("{bucket}/{key}");
        let guard = state.objects.lock().unwrap();
        let Some(data) = guard.get(&full_key) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let mut resp = StatusCode::OK.into_response();
        resp.headers_mut().insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&data.len().to_string()).unwrap(),
        );
        resp
    }

    async fn mock_object_put(
        State(state): State<MockS3State>,
        AxumPath((bucket, key)): AxumPath<(String, String)>,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        if !check_auth(&headers, &state) {
            return StatusCode::FORBIDDEN.into_response();
        }
        let full_key = format!("{bucket}/{key}");
        state
            .objects
            .lock()
            .unwrap()
            .insert(full_key, body.to_vec());
        StatusCode::OK.into_response()
    }

    async fn mock_object_delete(
        State(state): State<MockS3State>,
        AxumPath((bucket, key)): AxumPath<(String, String)>,
        headers: HeaderMap,
    ) -> Response {
        if !check_auth(&headers, &state) {
            return StatusCode::FORBIDDEN.into_response();
        }
        let full_key = format!("{bucket}/{key}");
        if state.objects.lock().unwrap().remove(&full_key).is_some() {
            StatusCode::NO_CONTENT.into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        }
    }

    async fn spawn_mock_object_server(state: MockS3State) -> String {
        let app = Router::new()
            .route("/{bucket}", get(mock_bucket_list))
            .route(
                "/{bucket}/{*key}",
                get(mock_object_get)
                    .head(mock_object_head)
                    .put(mock_object_put)
                    .delete(mock_object_delete),
            )
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn s3_sigv4_put_get_range_head_list_delete() {
        let state = MockS3State {
            require_sigv4: true,
            ..Default::default()
        };
        let endpoint = spawn_mock_object_server(state).await;
        let tmp = tempdir().unwrap();

        let store = ObjectBlobStore::new_s3(
            "test-bucket",
            Some(endpoint),
            "us-east-1",
            Some("pkgwall-prefix".to_string()),
            Some("AKIAIOSFODNN7EXAMPLE".to_string()),
            Some("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string()),
            true,
            Some(tmp.path().to_path_buf()),
        )
        .unwrap();

        let data = b"hello-s3-sigv4-streaming-world".to_vec();
        let expected = BlobDigest::from_bytes(&data);
        let meta = store
            .put_stream(
                stream_from_chunks(vec![Bytes::from(data.clone())]),
                Some(&expected),
            )
            .await
            .unwrap();
        assert_eq!(meta.size, data.len() as u64);
        assert!(store.exists(&expected).await.unwrap());
        assert_eq!(
            store.head(&expected).await.unwrap().unwrap().size,
            data.len() as u64
        );

        // Full GET
        let (_, stream) = store.get_stream(&expected, None).await.unwrap();
        assert_eq!(collect_stream(stream).await.unwrap(), data);

        // Range GET
        let (_, rstream) = store
            .get_stream(
                &expected,
                Some(ByteRange {
                    start: 6,
                    end_inclusive: Some(14),
                }),
            )
            .await
            .unwrap();
        assert_eq!(collect_stream(rstream).await.unwrap(), b"s3-sigv4-");

        // ListObjectsV2
        let listed = store.list_digests().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].digest, expected);
        assert_eq!(store.total_bytes().await.unwrap(), data.len() as u64);

        // Delete
        assert!(store.delete(&expected).await.unwrap());
        assert!(!store.exists(&expected).await.unwrap());
    }

    #[tokio::test]
    async fn gcs_bearer_auth_roundtrip() {
        let state = MockS3State {
            expected_bearer: Some("gcs-secret-token".to_string()),
            ..Default::default()
        };
        let endpoint = spawn_mock_object_server(state).await;
        let tmp = tempdir().unwrap();

        let store = ObjectBlobStore::new_gcs(
            "gcs-bucket",
            Some(endpoint),
            None,
            Some("gcs-secret-token".to_string()),
            Some(tmp.path().to_path_buf()),
        )
        .unwrap();

        let data = b"gcs-streaming-blob".to_vec();
        let meta = store
            .put_stream(stream_from_chunks(vec![Bytes::from(data.clone())]), None)
            .await
            .unwrap();
        let (_, stream) = store.get_stream(&meta.digest, None).await.unwrap();
        assert_eq!(collect_stream(stream).await.unwrap(), data);
        assert!(store.delete(&meta.digest).await.unwrap());
    }

    #[tokio::test]
    async fn mirror_bundle_export_import_roundtrip_and_eviction() {
        let src_dir = tempdir().unwrap();
        let dst_dir = tempdir().unwrap();
        let bundle_dir = tempdir().unwrap();

        let src_store = LocalBlobStore::open(src_dir.path(), None).unwrap();
        let src_meta = InMemMeta::default();

        let blob1 = b"npm-tarball-payload-1".to_vec();
        let blob2 = vec![42u8; 90_000]; // > 64 KiB
        let m1 = src_store
            .put_stream(stream_from_chunks(vec![Bytes::from(blob1.clone())]), None)
            .await
            .unwrap();
        let m2 = src_store
            .put_stream(stream_from_chunks(vec![Bytes::from(blob2.clone())]), None)
            .await
            .unwrap();

        let now = Utc::now();
        let a1 = CachedArtifact {
            id: "a1".into(),
            ecosystem: Ecosystem::Npm,
            package_name: "lodash".into(),
            version: Some("4.17.21".into()),
            path: "lodash/-/lodash-4.17.21.tgz".into(),
            digest: m1.digest.clone(),
            size: m1.size,
            content_type: "application/gzip".into(),
            etag: None,
            upstream_url: None,
            published_at: None,
            license: Some("MIT".into()),
            fetched_at: now,
            expires_at: None,
            last_accessed_at: now - chrono::Duration::hours(2),
            hit_count: 1,
            extra_json: None,
        };
        let a2 = CachedArtifact {
            id: "a2".into(),
            ecosystem: Ecosystem::Pypi,
            package_name: "requests".into(),
            version: Some("2.31.0".into()),
            path: "packages/requests-2.31.0.whl".into(),
            digest: m2.digest.clone(),
            size: m2.size,
            content_type: "application/zip".into(),
            etag: None,
            upstream_url: None,
            published_at: None,
            license: Some("Apache-2.0".into()),
            fetched_at: now,
            expires_at: None,
            last_accessed_at: now,
            hit_count: 5,
            extra_json: None,
        };
        src_meta.upsert_artifact(&a1).await.unwrap();
        src_meta.upsert_artifact(&a2).await.unwrap();

        src_meta
            .upsert_advisories(&[AdvisoryRecord {
                id: "GHSA-test-1".into(),
                source: "osv".into(),
                ecosystem: Ecosystem::Npm,
                package_name: "lodash".into(),
                affected_versions: vec!["<4.17.21".into()],
                summary: "Prototype pollution".into(),
                severity: Severity::High,
                is_malicious: false,
                cvss_score: Some(7.5),
                reference_url: None,
                published_at: None,
                updated_at: now,
            }])
            .await
            .unwrap();

        let bundle_path = bundle_dir.path().join("mirror.tar.gz");
        let exp = export_mirror_bundle(&src_store, &src_meta, &bundle_path, None)
            .await
            .unwrap();
        assert_eq!(exp.artifacts, 2);
        assert_eq!(exp.blobs, 2);
        assert_eq!(exp.advisories, 1);

        let dst_store = LocalBlobStore::open(dst_dir.path(), None).unwrap();
        let dst_meta = InMemMeta::default();
        let imp = import_mirror_bundle(&dst_store, &dst_meta, &bundle_path)
            .await
            .unwrap();
        assert_eq!(imp.artifacts, 2);
        assert_eq!(imp.blobs, 2);
        assert_eq!(imp.advisories, 1);

        assert!(dst_store.exists(&m1.digest).await.unwrap());
        assert!(dst_store.exists(&m2.digest).await.unwrap());
        assert_eq!(
            dst_meta
                .find_advisories(Ecosystem::Npm, "lodash")
                .await
                .unwrap()
                .len(),
            1
        );

        // Enforce size limit: keep only enough for the newer blob2? Wait: m1 is older LRU (21 bytes), m2 is 90_000 bytes.
        // If max_bytes is 90_000, a1 (LRU, 21 bytes) is evicted, leaving total_bytes = 90_000 <= 90_000!
        let freed = enforce_size_limit(&dst_store, &dst_meta, 90_000)
            .await
            .unwrap();
        assert_eq!(freed, m1.size);
        assert!(!dst_store.exists(&m1.digest).await.unwrap());
        assert!(dst_store.exists(&m2.digest).await.unwrap());
    }

    #[tokio::test]
    async fn build_blob_store_local_config() {
        let dir = tempdir().unwrap();
        let cfg = StorageConfig::Local {
            root: dir.path().to_path_buf(),
            max_size_bytes: Some(1024 * 1024),
        };
        let store = build_blob_store(&cfg).await.unwrap();
        assert_eq!(store.total_bytes().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn commit_staged_file_s3_session_token_and_background_eviction() {
        let dir = tempdir().unwrap();
        let store = Arc::new(LocalBlobStore::open(dir.path(), Some(128)).unwrap());
        let payload = vec![0x42u8; 256];
        let tmp_file = store.temp_dir().join("staged-test.part");
        tokio::fs::create_dir_all(store.temp_dir()).await.unwrap();
        tokio::fs::write(&tmp_file, &payload).await.unwrap();

        let digest = BlobDigest::from_bytes(&payload);
        let hashes = pkgwall_core::StagedHashes {
            digest: digest.clone(),
            sha1: format!("{:x}", Sha1::digest(&payload)),
            md5: format!("{:x}", Md5::digest(&payload)),
            sha512: format!("{:x}", Sha512::digest(&payload)),
            size: payload.len() as u64,
        };
        let meta = store
            .commit_staged_file(&tmp_file, hashes, Some(&digest))
            .await
            .unwrap();
        assert_eq!(meta.size, 256);
        assert_eq!(store.total_bytes().await.unwrap(), 256);

        // S3 SigV4 signing includes x-amz-security-token when session_token is provided
        let mut s3_headers = HeaderMap::new();
        let s3_url = url::Url::parse("https://s3.us-east-1.amazonaws.com/bucket/key").unwrap();
        sign_sigv4_with_session_token(
            &reqwest::Method::GET,
            &s3_url,
            "us-east-1",
            "AKIAEXAMPLE",
            "secret-key",
            Some("AQoDYXdzEJr///example-sts-token"),
            &mut s3_headers,
        )
        .unwrap();
        assert_eq!(
            s3_headers
                .get("x-amz-security-token")
                .and_then(|v| v.to_str().ok()),
            Some("AQoDYXdzEJr///example-sts-token")
        );
        let auth_hdr = s3_headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(auth_hdr.contains("x-amz-security-token"));

        // Background eviction shrinks store below max_bytes = 128
        let meta_store = Arc::new(InMemMeta::default());
        let now = Utc::now();
        meta_store
            .upsert_artifact(&CachedArtifact {
                id: "evict-1".into(),
                ecosystem: Ecosystem::Npm,
                package_name: "big-pkg".into(),
                version: Some("1.0.0".into()),
                path: "big-pkg/-/big-pkg-1.0.0.tgz".into(),
                digest: digest.clone(),
                size: 256,
                content_type: "application/gzip".into(),
                etag: None,
                upstream_url: None,
                published_at: None,
                license: None,
                fetched_at: now,
                expires_at: None,
                last_accessed_at: now,
                hit_count: 1,
                extra_json: None,
            })
            .await
            .unwrap();

        let handle = spawn_background_eviction(
            store.clone(),
            meta_store,
            128,
            std::time::Duration::from_millis(20),
        );
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        handle.abort();
        assert_eq!(store.total_bytes().await.unwrap(), 0);
        assert!(!store.exists(&digest).await.unwrap());
    }
}
