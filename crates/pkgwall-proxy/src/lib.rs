//! Bounded-memory streaming HTTP proxy engine for `pkgwall`.

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use dashmap::DashMap;
use futures_util::{Stream, StreamExt};
use http::header::{AUTHORIZATION, COOKIE, IF_NONE_MATCH, LOCATION, PROXY_AUTHORIZATION};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use md5::Md5;
use pkgwall_core::{
    BlobDigest, BlobStore, ByteRange, ByteStream, CacheStatus, CachedArtifact, Ecosystem,
    FetchRequest, FetchResponse, FetchResponseMeta, MetadataStore, PkgwallConfig, PkgwallError,
    ProxyEngine, RawUpstreamResponse, Result, StagedHashes, Telemetry,
};
use reqwest::{redirect::Policy, Client};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, Notify, Semaphore};
use url::Url;
use uuid::Uuid;

const CHANNEL_CAPACITY: usize = 8;
const MAX_REDIRECTS: usize = 10;
const HIT_FLUSH_THRESHOLD: usize = 128;
const HIT_FLUSH_INTERVAL: Duration = Duration::from_secs(2);

type PendingHitsMap = DashMap<(Ecosystem, String), (u64, DateTime<Utc>)>;

/// Bounded-memory streaming HTTP proxy with single-flight coalescing and air-gapped enforcement.
pub struct StreamingProxy {
    config: Arc<PkgwallConfig>,
    storage: Arc<dyn BlobStore>,
    metadata: Arc<dyn MetadataStore>,
    telemetry: Arc<Telemetry>,
    client: Client,
    in_flight: Arc<DashMap<String, Arc<Notify>>>,
    stream_semaphore: Arc<Semaphore>,
    pending_hits: Arc<PendingHitsMap>,
    last_hit_flush: Arc<std::sync::Mutex<Instant>>,
    hit_flushing: Arc<AtomicBool>,
}

impl StreamingProxy {
    pub fn new(
        config: Arc<PkgwallConfig>,
        storage: Arc<dyn BlobStore>,
        metadata: Arc<dyn MetadataStore>,
        telemetry: Arc<Telemetry>,
    ) -> Result<Self> {
        let connect_timeout = Duration::from_secs(config.server.upstream_timeout_secs.max(1));
        // Redirects are handled explicitly via `Policy::none()` so `Authorization` and
        // cookies are deterministically stripped whenever a redirect crosses origins.
        let client = Client::builder()
            .connect_timeout(connect_timeout)
            .redirect(Policy::none())
            .build()
            .map_err(|e| PkgwallError::Internal(format!("failed building HTTP client: {e}")))?;

        let max_streams = config.server.max_concurrent_streams.max(1);
        Ok(Self {
            config,
            storage,
            metadata,
            telemetry,
            client,
            in_flight: Arc::new(DashMap::new()),
            stream_semaphore: Arc::new(Semaphore::new(max_streams)),
            pending_hits: Arc::new(DashMap::new()),
            last_hit_flush: Arc::new(std::sync::Mutex::new(Instant::now())),
            hit_flushing: Arc::new(AtomicBool::new(false)),
        })
    }

    fn record_hit_async(&self, ecosystem: Ecosystem, path: &str) {
        let now = Utc::now();
        self.pending_hits
            .entry((ecosystem, path.to_string()))
            .and_modify(|(count, ts)| {
                *count = count.saturating_add(1);
                *ts = now;
            })
            .or_insert((1, now));

        let should_flush = self.pending_hits.len() >= HIT_FLUSH_THRESHOLD
            || self
                .last_hit_flush
                .lock()
                .map(|t| t.elapsed() >= HIT_FLUSH_INTERVAL)
                .unwrap_or(false);

        if should_flush
            && self
                .hit_flushing
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let pending = Arc::clone(&self.pending_hits);
            let metadata = Arc::clone(&self.metadata);
            let last_flush = Arc::clone(&self.last_hit_flush);
            let flushing = Arc::clone(&self.hit_flushing);
            tokio::spawn(async move {
                flush_pending_hits_inner(&pending, metadata.as_ref(), &last_flush).await;
                flushing.store(false, Ordering::Release);
            });
        }
    }

    /// Flushes any buffered cache-hit counters to `MetadataStore`.
    pub async fn flush_pending_hits(&self) {
        flush_pending_hits_inner(
            &self.pending_hits,
            self.metadata.as_ref(),
            &self.last_hit_flush,
        )
        .await;
    }

    fn chunk_size(&self) -> usize {
        self.config.server.stream_chunk_size.clamp(1024, 64 * 1024)
    }

    fn header_timeout(&self) -> Duration {
        Duration::from_secs(self.config.server.upstream_timeout_secs.max(1))
    }

    fn wrap_stream_with_telemetry(&self, inner: ByteStream) -> ByteStream {
        self.telemetry.stream_started();
        Box::pin(TelemetryStream {
            inner,
            telemetry: Arc::clone(&self.telemetry),
        })
    }

    async fn serve_cached(
        &self,
        artifact: &CachedArtifact,
        range: Option<ByteRange>,
        status_kind: CacheStatus,
    ) -> Result<FetchResponse> {
        let (blob_meta, stream) = self.storage.get_stream(&artifact.digest, range).await?;
        let (http_status, content_length, range_resolved) = if let Some(r) = range {
            let (start, end, len) = r.resolve(blob_meta.size)?;
            (206, Some(len), Some((start, end)))
        } else {
            (200, Some(blob_meta.size), None)
        };

        self.record_hit_async(artifact.ecosystem, &artifact.path);
        self.telemetry
            .record_request(artifact.ecosystem, status_kind);

        let meta = FetchResponseMeta {
            status: http_status,
            content_type: artifact.content_type.clone(),
            content_length,
            total_size: Some(blob_meta.size),
            range_resolved,
            etag: artifact.etag.clone(),
            digest: Some(artifact.digest.clone()),
            cache_status: status_kind,
            extra_headers: HeaderMap::new(),
        };

        Ok(FetchResponse {
            meta,
            body: self.wrap_stream_with_telemetry(stream),
        })
    }

    async fn wait_if_in_flight(&self, ecosystem: Ecosystem, cache_path: &str) {
        let flight_key = format!("{}:{}", ecosystem.as_str(), cache_path);
        if let Some(notify) = self
            .in_flight
            .get(&flight_key)
            .map(|entry| Arc::clone(entry.value()))
        {
            let notified = notify.notified();
            if self.in_flight.contains_key(&flight_key) {
                notified.await;
            }
        }
    }

    async fn execute_with_redirects(
        &self,
        initial_method: Method,
        initial_url: &str,
        initial_headers: HeaderMap,
    ) -> Result<reqwest::Response> {
        let mut current_url = Url::parse(initial_url).map_err(|e| {
            PkgwallError::BadRequest(format!("invalid upstream URL {initial_url}: {e}"))
        })?;
        let mut method = initial_method;
        let mut headers = initial_headers;

        for _hop in 0..=MAX_REDIRECTS {
            let req = self
                .client
                .request(method.clone(), current_url.clone())
                .headers(headers.clone())
                .build()
                .map_err(|e| {
                    PkgwallError::UpstreamUnavailable(format!("failed building request: {e}"))
                })?;

            let resp = tokio::time::timeout(self.header_timeout(), self.client.execute(req))
                .await
                .map_err(|_| {
                    self.telemetry.record_upstream_error();
                    PkgwallError::UpstreamUnavailable(format!(
                        "upstream timeout after {}s for {current_url}",
                        self.header_timeout().as_secs()
                    ))
                })?
                .map_err(|e| {
                    self.telemetry.record_upstream_error();
                    PkgwallError::UpstreamUnavailable(format!("upstream request failed: {e}"))
                })?;

            let status = resp.status();
            if is_redirect_status(status) {
                let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) else {
                    return Ok(resp);
                };
                let next_url = current_url.join(loc).map_err(|e| {
                    PkgwallError::UpstreamUnavailable(format!(
                        "invalid redirect location '{loc}': {e}"
                    ))
                })?;

                // Strip sensitive auth headers when redirecting across origins.
                if next_url.origin() != current_url.origin() {
                    headers.remove(AUTHORIZATION);
                    headers.remove(PROXY_AUTHORIZATION);
                    headers.remove(COOKIE);
                }

                if matches!(
                    status,
                    StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND | StatusCode::SEE_OTHER
                ) && method != Method::HEAD
                {
                    method = Method::GET;
                }

                current_url = next_url;
                continue;
            }

            return Ok(resp);
        }

        self.telemetry.record_upstream_error();
        Err(PkgwallError::UpstreamUnavailable(format!(
            "exceeded {MAX_REDIRECTS} redirects for {initial_url}"
        )))
    }

    async fn fetch_upstream_and_tee(
        &self,
        req: &FetchRequest,
        flight_guard: FlightGuard,
        existing_artifact: Option<&CachedArtifact>,
    ) -> Result<FetchResponse> {
        let permit = Arc::clone(&self.stream_semaphore)
            .acquire_owned()
            .await
            .map_err(|_| PkgwallError::Internal("stream semaphore closed".to_string()))?;

        // Strip client Range header when fetching upstream so the complete blob is
        // cached into CAS while any client Range is sliced on the fly.
        let mut upstream_headers = req.headers.clone();
        upstream_headers.remove(http::header::RANGE);
        if let Some(existing) = existing_artifact {
            if !upstream_headers.contains_key(IF_NONE_MATCH) {
                if let Some(ref etag) = existing.etag {
                    if let Ok(val) = HeaderValue::from_str(etag) {
                        upstream_headers.insert(IF_NONE_MATCH, val);
                    }
                }
            }
        }

        let resp = self
            .execute_with_redirects(Method::GET, &req.upstream_url, upstream_headers)
            .await?;

        let status = resp.status();
        if status == StatusCode::NOT_MODIFIED {
            if let Some(existing) = existing_artifact {
                let mut refreshed = existing.clone();
                let now = Utc::now();
                refreshed.fetched_at = now;
                refreshed.last_accessed_at = now;
                if !req.is_immutable_blob {
                    refreshed.expires_at = req
                        .metadata_ttl_secs
                        .map(|secs| now + ChronoDuration::seconds(secs as i64));
                }
                if let Some(new_etag) = resp
                    .headers()
                    .get(http::header::ETAG)
                    .and_then(|v| v.to_str().ok())
                {
                    refreshed.etag = Some(new_etag.to_string());
                }
                let _ = self.metadata.upsert_artifact(&refreshed).await;
                drop(permit);
                drop(flight_guard);
                return self
                    .serve_cached(&refreshed, req.range, CacheStatus::Hit)
                    .await;
            }
        }

        if !status.is_success() {
            self.telemetry.record_upstream_error();
            let code = status.as_u16();
            let msg = resp.text().await.unwrap_or_default();
            return Err(PkgwallError::Upstream {
                status: code,
                message: msg,
            });
        }

        let content_type = resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| req.default_content_type.clone());

        let upstream_len = resp
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());

        let etag = resp
            .headers()
            .get(http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        let (http_status, resp_content_length, range_resolved) = match (req.range, upstream_len) {
            (Some(r), Some(total)) => {
                let (start, end, len) = r.resolve(total)?;
                (206, Some(len), Some((start, end)))
            }
            (Some(r), None) => {
                // Unknown total size: validate start <= end_inclusive (already checked by ByteRange),
                // and slice dynamically in the pump.
                if let Some(end) = r.end_inclusive {
                    (206, Some(end - r.start + 1), Some((r.start, end)))
                } else {
                    (206, None, None)
                }
            }
            (None, total) => (200, total, None),
        };

        let tmp_dir = self.storage.temp_dir();
        tokio::fs::create_dir_all(&tmp_dir).await.map_err(|e| {
            PkgwallError::Storage(format!(
                "failed ensuring temp dir {}: {e}",
                tmp_dir.display()
            ))
        })?;
        let tmp_path = tmp_dir.join(format!("proxy-tee-{}.part", Uuid::new_v4()));
        let tmp_file = tokio::fs::File::create(&tmp_path).await.map_err(|e| {
            PkgwallError::Storage(format!(
                "failed creating staging temp file {}: {e}",
                tmp_path.display()
            ))
        })?;

        let (tx, rx) = mpsc::channel::<Result<Bytes>>(CHANNEL_CAPACITY);

        let chunk_cap = self.chunk_size();
        let storage = Arc::clone(&self.storage);
        let metadata = Arc::clone(&self.metadata);
        let telemetry = Arc::clone(&self.telemetry);
        let req_owned = req.clone();
        let content_type_clone = content_type.clone();
        let etag_clone = etag.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let _flight = flight_guard;
            let mut tx_opt = Some(tx);

            let pump_res = pump_upstream_to_cache_and_client(
                resp,
                tmp_file,
                &tmp_path,
                &mut tx_opt,
                chunk_cap,
                &req_owned,
                &content_type_clone,
                etag_clone,
                Arc::clone(&storage),
                Arc::clone(&metadata),
                Arc::clone(&telemetry),
            )
            .await;

            if let Err(err) = pump_res {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                if let Some(tx) = tx_opt {
                    let _ = tx.send(Err(err)).await;
                } else {
                    tracing::warn!(error = %err, "post-stream CAS commit failed");
                }
            }
        });

        self.telemetry
            .record_request(req.ecosystem, CacheStatus::Miss);

        let meta = FetchResponseMeta {
            status: http_status,
            content_type,
            content_length: resp_content_length,
            total_size: upstream_len,
            range_resolved,
            etag,
            digest: req.expected_digest.clone(),
            cache_status: CacheStatus::Miss,
            extra_headers: HeaderMap::new(),
        };

        let body_stream: ByteStream = Box::pin(ReceiverByteStream { rx });
        Ok(FetchResponse {
            meta,
            body: self.wrap_stream_with_telemetry(body_stream),
        })
    }
}

async fn flush_pending_hits_inner(
    pending: &DashMap<(Ecosystem, String), (u64, DateTime<Utc>)>,
    metadata: &dyn MetadataStore,
    last_flush: &std::sync::Mutex<Instant>,
) {
    let keys: Vec<(Ecosystem, String)> = pending.iter().map(|e| e.key().clone()).collect();
    if keys.is_empty() {
        return;
    }
    let mut batch = Vec::with_capacity(keys.len());
    for key in keys {
        if let Some(((eco, path), (count, ts))) = pending.remove(&key) {
            if count > 0 {
                batch.push((eco, path, count, ts));
            }
        }
    }
    if !batch.is_empty() {
        let _ = metadata.record_hits_batch(&batch).await;
    }
    if let Ok(mut guard) = last_flush.lock() {
        *guard = Instant::now();
    }
}

#[allow(clippy::too_many_arguments)]
async fn pump_upstream_to_cache_and_client(
    resp: reqwest::Response,
    mut tmp_file: tokio::fs::File,
    tmp_path: &Path,
    tx_opt: &mut Option<mpsc::Sender<Result<Bytes>>>,
    chunk_cap: usize,
    req: &FetchRequest,
    content_type: &str,
    etag: Option<String>,
    storage: Arc<dyn BlobStore>,
    metadata: Arc<dyn MetadataStore>,
    telemetry: Arc<Telemetry>,
) -> Result<()> {
    let mut byte_stream = resp.bytes_stream();
    let mut h_sha256 = Sha256::new();
    let mut h_sha1 = Sha1::new();
    let mut h_md5 = Md5::new();
    let mut h_sha512 = Sha512::new();
    let mut total_written: u64 = 0;

    while let Some(item) = byte_stream.next().await {
        let chunk = item.map_err(|e| {
            telemetry.record_upstream_error();
            PkgwallError::UpstreamUnavailable(format!("upstream stream error: {e}"))
        })?;

        let mut offset = 0usize;
        while offset < chunk.len() {
            let end = (offset + chunk_cap).min(chunk.len());
            let sub = chunk.slice(offset..end);
            offset = end;

            let sub_len = sub.len() as u64;
            let chunk_start = total_written;
            let chunk_end_excl = total_written + sub_len;

            h_sha256.update(&sub);
            h_sha1.update(&sub);
            h_md5.update(&sub);
            h_sha512.update(&sub);
            tmp_file.write_all(&sub).await.map_err(|e| {
                PkgwallError::Storage(format!(
                    "failed writing proxy tee file {}: {e}",
                    tmp_path.display()
                ))
            })?;
            total_written = chunk_end_excl;
            telemetry.record_bytes_upstream(sub_len);

            let out_slice = if let Some(range) = req.range {
                let req_start = range.start;
                let req_end_excl = range.end_inclusive.map(|e| e.saturating_add(1));
                let overlap_start = chunk_start.max(req_start);
                let overlap_end = match req_end_excl {
                    Some(e) => chunk_end_excl.min(e),
                    None => chunk_end_excl,
                };
                if overlap_start < overlap_end {
                    let s = (overlap_start - chunk_start) as usize;
                    let e = (overlap_end - chunk_start) as usize;
                    Some(sub.slice(s..e))
                } else {
                    None
                }
            } else {
                Some(sub)
            };

            if let Some(slice) = out_slice {
                if !slice.is_empty() {
                    if let Some(tx) = tx_opt.as_ref() {
                        if tx.send(Ok(slice)).await.is_err() {
                            // Downstream client disconnected; abort caching partial blob cleanly.
                            return Err(PkgwallError::UpstreamUnavailable(
                                "client disconnected before upstream EOF".to_string(),
                            ));
                        }
                    }
                }
            }
        }
    }

    tmp_file.flush().await.map_err(|e| {
        PkgwallError::Storage(format!(
            "failed flushing proxy tee file {}: {e}",
            tmp_path.display()
        ))
    })?;
    drop(tmp_file);

    let actual_digest = BlobDigest::from_hex(&hex::encode(h_sha256.finalize()))?;
    if let Some(ref expected) = req.expected_digest {
        if &actual_digest != expected {
            return Err(PkgwallError::DigestMismatch {
                expected: expected.prefixed(),
                actual: actual_digest.prefixed(),
            });
        }
    }

    if let Some(range) = req.range {
        if total_written == 0 || range.start >= total_written {
            return Err(PkgwallError::RangeNotSatisfiable {
                size: total_written,
            });
        }
    }

    // Signal clean EOF to downstream client before committing to CAS (especially S3/GCS uploads).
    let _ = tx_opt.take();

    let staged_hashes = StagedHashes {
        digest: actual_digest,
        size: total_written,
        sha1: hex::encode(h_sha1.finalize()),
        md5: hex::encode(h_md5.finalize()),
        sha512: hex::encode(h_sha512.finalize()),
    };

    let blob_meta = storage
        .commit_staged_file(tmp_path, staged_hashes, req.expected_digest.as_ref())
        .await?;

    let now = Utc::now();
    let expires_at = if req.is_immutable_blob {
        None
    } else {
        req.metadata_ttl_secs
            .map(|secs| now + ChronoDuration::seconds(secs as i64))
    };

    let artifact = CachedArtifact {
        id: Uuid::new_v4().to_string(),
        ecosystem: req.ecosystem,
        package_name: req.package_name.clone(),
        version: req.version.clone(),
        path: req.cache_path.clone(),
        digest: blob_meta.digest,
        size: blob_meta.size,
        content_type: content_type.to_string(),
        etag,
        upstream_url: Some(req.upstream_url.clone()),
        published_at: req.published_at,
        license: req.license.clone(),
        fetched_at: now,
        expires_at,
        last_accessed_at: now,
        hit_count: 1,
        extra_json: None,
    };
    metadata.upsert_artifact(&artifact).await?;

    Ok(())
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn within_swr_window(artifact: &CachedArtifact, swr_secs: u64, now: chrono::DateTime<Utc>) -> bool {
    match artifact.expires_at {
        None => true,
        Some(exp) => now <= exp + ChronoDuration::seconds(swr_secs as i64),
    }
}

struct FlightGuard {
    key: String,
    in_flight: Arc<DashMap<String, Arc<Notify>>>,
    notify: Arc<Notify>,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        self.in_flight.remove(&self.key);
        self.notify.notify_waiters();
    }
}

struct ReceiverByteStream {
    rx: mpsc::Receiver<Result<Bytes>>,
}

impl Stream for ReceiverByteStream {
    type Item = Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

struct TelemetryStream {
    inner: ByteStream,
    telemetry: Arc<Telemetry>,
}

impl Stream for TelemetryStream {
    type Item = Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let poll = self.inner.as_mut().poll_next(cx);
        if let Poll::Ready(Some(Ok(ref bytes))) = poll {
            self.telemetry.record_bytes_served(bytes.len() as u64);
        }
        poll
    }
}

impl Drop for TelemetryStream {
    fn drop(&mut self) {
        self.telemetry.stream_finished();
    }
}

#[async_trait]
impl ProxyEngine for StreamingProxy {
    async fn fetch_stream(&self, req: FetchRequest) -> Result<FetchResponse> {
        let now = Utc::now();

        // 1. Check local cache first.
        if let Some(artifact) = self
            .metadata
            .get_artifact(req.ecosystem, &req.cache_path)
            .await?
        {
            if self.storage.exists(&artifact.digest).await? {
                if artifact.is_fresh(now) || req.is_immutable_blob {
                    return self
                        .serve_cached(&artifact, req.range, CacheStatus::Hit)
                        .await;
                }

                // Stale cached entry:
                let can_serve_stale =
                    within_swr_window(&artifact, req.stale_while_revalidate_secs, now);
                if self.is_airgapped() {
                    if can_serve_stale {
                        return self
                            .serve_cached(&artifact, req.range, CacheStatus::Stale)
                            .await;
                    }
                    self.telemetry.record_airgap_blocked();
                    return Err(PkgwallError::AirGappedBlocked {
                        url: req.upstream_url,
                    });
                }

                // Attempt upstream refresh under single-flight; concurrent followers within SWR
                // get immediate stale response instead of clobbering the flight entry.
                let flight_key = format!("{}:{}", req.ecosystem.as_str(), req.cache_path);
                match self.in_flight.entry(flight_key.clone()) {
                    dashmap::mapref::entry::Entry::Occupied(occ) => {
                        if can_serve_stale {
                            return self
                                .serve_cached(&artifact, req.range, CacheStatus::Stale)
                                .await;
                        }
                        let notify = Arc::clone(occ.get());
                        drop(occ);
                        notify.notified().await;
                        if let Some(refreshed) = self
                            .metadata
                            .get_artifact(req.ecosystem, &req.cache_path)
                            .await?
                        {
                            if self.storage.exists(&refreshed.digest).await? {
                                return self
                                    .serve_cached(&refreshed, req.range, CacheStatus::Hit)
                                    .await;
                            }
                        }
                        let notify = Arc::new(Notify::new());
                        self.in_flight
                            .insert(flight_key.clone(), Arc::clone(&notify));
                        let guard = FlightGuard {
                            key: flight_key,
                            in_flight: Arc::clone(&self.in_flight),
                            notify,
                        };
                        return match self
                            .fetch_upstream_and_tee(&req, guard, Some(&artifact))
                            .await
                        {
                            Ok(resp) => Ok(resp),
                            Err(err) => {
                                if req.allow_stale_on_error && can_serve_stale {
                                    tracing::warn!(
                                        ecosystem = %req.ecosystem,
                                        path = %req.cache_path,
                                        error = %err,
                                        "upstream refresh failed; serving stale cached artifact"
                                    );
                                    return self
                                        .serve_cached(&artifact, req.range, CacheStatus::Stale)
                                        .await;
                                }
                                Err(err)
                            }
                        };
                    }
                    dashmap::mapref::entry::Entry::Vacant(vac) => {
                        let notify = Arc::new(Notify::new());
                        vac.insert(Arc::clone(&notify));
                        let guard = FlightGuard {
                            key: flight_key,
                            in_flight: Arc::clone(&self.in_flight),
                            notify,
                        };
                        match self
                            .fetch_upstream_and_tee(&req, guard, Some(&artifact))
                            .await
                        {
                            Ok(resp) => return Ok(resp),
                            Err(err) => {
                                if req.allow_stale_on_error && can_serve_stale {
                                    tracing::warn!(
                                        ecosystem = %req.ecosystem,
                                        path = %req.cache_path,
                                        error = %err,
                                        "upstream refresh failed; serving stale cached artifact"
                                    );
                                    return self
                                        .serve_cached(&artifact, req.range, CacheStatus::Stale)
                                        .await;
                                }
                                return Err(err);
                            }
                        }
                    }
                }
            }
        }

        // 2. Cache miss: strictly block outbound in air-gapped mode.
        if self.is_airgapped() {
            self.telemetry.record_airgap_blocked();
            return Err(PkgwallError::AirGappedBlocked {
                url: req.upstream_url,
            });
        }

        // 3. Single-flight coalescing on cache miss.
        let flight_key = format!("{}:{}", req.ecosystem.as_str(), req.cache_path);
        loop {
            let entry = self.in_flight.entry(flight_key.clone());
            match entry {
                dashmap::mapref::entry::Entry::Occupied(occ) => {
                    let notify = Arc::clone(occ.get());
                    drop(occ);
                    notify.notified().await;

                    if let Some(artifact) = self
                        .metadata
                        .get_artifact(req.ecosystem, &req.cache_path)
                        .await?
                    {
                        if self.storage.exists(&artifact.digest).await? {
                            return self
                                .serve_cached(&artifact, req.range, CacheStatus::Hit)
                                .await;
                        }
                    }
                    // Leader failed without caching; loop to retry/acquire leadership.
                }
                dashmap::mapref::entry::Entry::Vacant(vac) => {
                    let notify = Arc::new(Notify::new());
                    vac.insert(Arc::clone(&notify));
                    let guard = FlightGuard {
                        key: flight_key,
                        in_flight: Arc::clone(&self.in_flight),
                        notify,
                    };
                    return self.fetch_upstream_and_tee(&req, guard, None).await;
                }
            }
        }
    }

    async fn fetch_bytes(
        &self,
        req: FetchRequest,
        max_bytes: usize,
    ) -> Result<(FetchResponseMeta, Bytes)> {
        let ecosystem = req.ecosystem;
        let cache_path = req.cache_path.clone();
        let mut resp = self.fetch_stream(req).await?;
        if let Some(len) = resp.meta.content_length {
            if len > max_bytes as u64 {
                return Err(PkgwallError::BadRequest(format!(
                    "response content-length {len} exceeds limit {max_bytes}"
                )));
            }
        }

        let mut buf = BytesMut::new();
        while let Some(item) = resp.body.next().await {
            let chunk = item?;
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(PkgwallError::BadRequest(format!(
                    "response body exceeded max_bytes limit {max_bytes}"
                )));
            }
            buf.extend_from_slice(&chunk);
        }

        self.wait_if_in_flight(ecosystem, &cache_path).await;
        Ok((resp.meta, buf.freeze()))
    }

    async fn head(&self, req: FetchRequest) -> Result<FetchResponseMeta> {
        self.wait_if_in_flight(req.ecosystem, &req.cache_path).await;
        let now = Utc::now();

        if let Some(artifact) = self
            .metadata
            .get_artifact(req.ecosystem, &req.cache_path)
            .await?
        {
            if let Some(blob_meta) = self.storage.head(&artifact.digest).await? {
                if artifact.is_fresh(now) || req.is_immutable_blob {
                    self.telemetry
                        .record_request(req.ecosystem, CacheStatus::Hit);
                    return Ok(FetchResponseMeta {
                        status: 200,
                        content_type: artifact.content_type,
                        content_length: Some(blob_meta.size),
                        total_size: Some(blob_meta.size),
                        range_resolved: None,
                        etag: artifact.etag,
                        digest: Some(blob_meta.digest),
                        cache_status: CacheStatus::Hit,
                        extra_headers: HeaderMap::new(),
                    });
                }

                let can_serve_stale =
                    within_swr_window(&artifact, req.stale_while_revalidate_secs, now);
                if self.is_airgapped() {
                    if can_serve_stale {
                        self.telemetry
                            .record_request(req.ecosystem, CacheStatus::Stale);
                        return Ok(FetchResponseMeta {
                            status: 200,
                            content_type: artifact.content_type,
                            content_length: Some(blob_meta.size),
                            total_size: Some(blob_meta.size),
                            range_resolved: None,
                            etag: artifact.etag,
                            digest: Some(blob_meta.digest),
                            cache_status: CacheStatus::Stale,
                            extra_headers: HeaderMap::new(),
                        });
                    }
                    self.telemetry.record_airgap_blocked();
                    return Err(PkgwallError::AirGappedBlocked {
                        url: req.upstream_url,
                    });
                }

                // Try upstream HEAD; fall back to stale if allowed.
                match self
                    .execute_with_redirects(Method::HEAD, &req.upstream_url, req.headers.clone())
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        return Ok(meta_from_upstream_head(&resp, &req));
                    }
                    Ok(resp) => {
                        self.telemetry.record_upstream_error();
                        if req.allow_stale_on_error && can_serve_stale {
                            self.telemetry
                                .record_request(req.ecosystem, CacheStatus::Stale);
                            return Ok(FetchResponseMeta {
                                status: 200,
                                content_type: artifact.content_type,
                                content_length: Some(blob_meta.size),
                                total_size: Some(blob_meta.size),
                                range_resolved: None,
                                etag: artifact.etag,
                                digest: Some(blob_meta.digest),
                                cache_status: CacheStatus::Stale,
                                extra_headers: HeaderMap::new(),
                            });
                        }
                        return Err(PkgwallError::Upstream {
                            status: resp.status().as_u16(),
                            message: "upstream HEAD failed".to_string(),
                        });
                    }
                    Err(e) => {
                        if req.allow_stale_on_error && can_serve_stale {
                            self.telemetry
                                .record_request(req.ecosystem, CacheStatus::Stale);
                            return Ok(FetchResponseMeta {
                                status: 200,
                                content_type: artifact.content_type,
                                content_length: Some(blob_meta.size),
                                total_size: Some(blob_meta.size),
                                range_resolved: None,
                                etag: artifact.etag,
                                digest: Some(blob_meta.digest),
                                cache_status: CacheStatus::Stale,
                                extra_headers: HeaderMap::new(),
                            });
                        }
                        return Err(e);
                    }
                }
            }
        }

        if self.is_airgapped() {
            self.telemetry.record_airgap_blocked();
            return Err(PkgwallError::AirGappedBlocked {
                url: req.upstream_url,
            });
        }

        let resp = self
            .execute_with_redirects(Method::HEAD, &req.upstream_url, req.headers.clone())
            .await?;
        if !resp.status().is_success() {
            self.telemetry.record_upstream_error();
            return Err(PkgwallError::Upstream {
                status: resp.status().as_u16(),
                message: "upstream HEAD failed".to_string(),
            });
        }
        self.telemetry
            .record_request(req.ecosystem, CacheStatus::Miss);
        Ok(meta_from_upstream_head(&resp, &req))
    }

    async fn upstream_request_raw(
        &self,
        method: Method,
        url: &str,
        headers: HeaderMap,
    ) -> Result<RawUpstreamResponse> {
        if self.is_airgapped() {
            self.telemetry.record_airgap_blocked();
            return Err(PkgwallError::AirGappedBlocked {
                url: url.to_string(),
            });
        }

        let resp = self.execute_with_redirects(method, url, headers).await?;
        let status = resp.status().as_u16();
        let resp_headers = resp.headers().clone();
        let body = resp.bytes().await.map_err(|e| {
            self.telemetry.record_upstream_error();
            PkgwallError::UpstreamUnavailable(format!("failed reading upstream raw body: {e}"))
        })?;
        Ok(RawUpstreamResponse {
            status,
            headers: resp_headers,
            body,
        })
    }

    fn is_airgapped(&self) -> bool {
        self.config.server.airgapped
    }
}

fn meta_from_upstream_head(resp: &reqwest::Response, req: &FetchRequest) -> FetchResponseMeta {
    let content_type = resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| req.default_content_type.clone());
    let content_length = resp
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let etag = resp
        .headers()
        .get(http::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let mut extra_headers = HeaderMap::new();
    if let Some(val) = resp.headers().get("docker-content-digest") {
        extra_headers.insert(
            http::header::HeaderName::from_static("docker-content-digest"),
            val.clone(),
        );
    }
    if let Some(val) = resp.headers().get(http::header::ACCEPT_RANGES) {
        extra_headers.insert(http::header::ACCEPT_RANGES, val.clone());
    } else {
        extra_headers.insert(
            http::header::ACCEPT_RANGES,
            HeaderValue::from_static("bytes"),
        );
    }

    FetchResponseMeta {
        status: resp.status().as_u16(),
        content_type,
        content_length,
        total_size: content_length,
        range_resolved: None,
        etag,
        digest: req.expected_digest.clone(),
        cache_status: CacheStatus::Miss,
        extra_headers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::HeaderMap as AxumHeaderMap;
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;
    use axum::Router;
    use pkgwall_core::Ecosystem;
    use pkgwall_meta::SqliteMetadataStore;
    use pkgwall_storage::LocalBlobStore;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    #[derive(Clone)]
    struct MockUpstreamState {
        payload: Bytes,
        hits: Arc<AtomicUsize>,
        fail_requests: Arc<AtomicBool>,
        last_auth: Arc<std::sync::Mutex<Option<String>>>,
        redirect_target: Arc<std::sync::Mutex<Option<String>>>,
    }

    async fn mock_artifact(
        State(st): State<MockUpstreamState>,
        headers: AxumHeaderMap,
    ) -> Response {
        st.hits.fetch_add(1, Ordering::SeqCst);
        let auth = headers
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        *st.last_auth.lock().unwrap() = auth;

        if st.fail_requests.load(Ordering::SeqCst) {
            return (StatusCode::INTERNAL_SERVER_ERROR, "upstream error").into_response();
        }
        (
            StatusCode::OK,
            [
                (http::header::CONTENT_TYPE, "application/gzip"),
                (http::header::ETAG, "\"etag-v1\""),
            ],
            st.payload.clone(),
        )
            .into_response()
    }

    async fn mock_redirect(
        State(st): State<MockUpstreamState>,
        headers: AxumHeaderMap,
    ) -> Response {
        let auth = headers
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        *st.last_auth.lock().unwrap() = auth;
        let target = st.redirect_target.lock().unwrap().clone().unwrap();
        (StatusCode::FOUND, [(LOCATION, target)]).into_response()
    }

    async fn spawn_mock_upstream(payload: Vec<u8>) -> (String, MockUpstreamState) {
        let state = MockUpstreamState {
            payload: Bytes::from(payload),
            hits: Arc::new(AtomicUsize::new(0)),
            fail_requests: Arc::new(AtomicBool::new(false)),
            last_auth: Arc::new(std::sync::Mutex::new(None)),
            redirect_target: Arc::new(std::sync::Mutex::new(None)),
        };
        let app = Router::new()
            .route("/pkg.tgz", get(mock_artifact))
            .route("/redir", get(mock_redirect))
            .with_state(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), state)
    }

    fn make_proxy(
        dir: &std::path::Path,
        airgapped: bool,
    ) -> (
        StreamingProxy,
        Arc<LocalBlobStore>,
        Arc<SqliteMetadataStore>,
        Arc<Telemetry>,
    ) {
        let mut cfg = PkgwallConfig::default();
        cfg.server.airgapped = airgapped;
        let storage = Arc::new(LocalBlobStore::open(dir.join("blobs"), None).unwrap());
        let metadata = Arc::new(SqliteMetadataStore::open_in_memory().unwrap());
        let telemetry = Arc::new(Telemetry::new());
        let proxy = StreamingProxy::new(
            Arc::new(cfg),
            storage.clone(),
            metadata.clone(),
            telemetry.clone(),
        )
        .unwrap();
        (proxy, storage, metadata, telemetry)
    }

    async fn drain_stream(mut stream: ByteStream) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(item) = stream.next().await {
            out.extend_from_slice(&item?);
        }
        Ok(out)
    }

    #[tokio::test]
    async fn cold_miss_streaming_tee_and_warm_hit() {
        let dir = tempdir().unwrap();
        let payload: Vec<u8> = (0..180_000).map(|i| (i % 241) as u8).collect();
        let expected_digest = BlobDigest::from_bytes(&payload);
        let (base_url, upstream) = spawn_mock_upstream(payload.clone()).await;

        let (proxy, storage, _, telemetry) = make_proxy(dir.path(), false);

        let mut req = FetchRequest::new(
            Ecosystem::Npm,
            "lodash/-/lodash-4.17.21.tgz",
            format!("{base_url}/pkg.tgz"),
            "lodash",
        );
        req.expected_digest = Some(expected_digest.clone());
        req.is_immutable_blob = true;

        // Cold miss
        let resp = proxy.fetch_stream(req.clone()).await.unwrap();
        assert_eq!(resp.meta.status, 200);
        assert_eq!(resp.meta.cache_status, CacheStatus::Miss);
        let body = drain_stream(resp.body).await.unwrap();
        assert_eq!(body, payload);

        // Wait briefly for pump task to finish commit + upsert
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(storage.exists(&expected_digest).await.unwrap());
        assert_eq!(upstream.hits.load(Ordering::SeqCst), 1);
        assert_eq!(telemetry.snapshot().active_streams, 0);

        // Warm hit (zero upstream calls)
        let hit_resp = proxy.fetch_stream(req).await.unwrap();
        assert_eq!(hit_resp.meta.cache_status, CacheStatus::Hit);
        let hit_body = drain_stream(hit_resp.body).await.unwrap();
        assert_eq!(hit_body, payload);
        assert_eq!(upstream.hits.load(Ordering::SeqCst), 1);
        assert_eq!(telemetry.snapshot().active_streams, 0);
    }

    #[tokio::test]
    async fn digest_mismatch_rejects_and_does_not_cache() {
        let dir = tempdir().unwrap();
        let (base_url, _) = spawn_mock_upstream(b"corrupted-tarball".to_vec()).await;
        let (proxy, storage, metadata, _) = make_proxy(dir.path(), false);

        let wrong_digest = BlobDigest::from_bytes(b"expected-tarball");
        let mut req = FetchRequest::new(
            Ecosystem::Npm,
            "bad/-/bad-1.0.0.tgz",
            format!("{base_url}/pkg.tgz"),
            "bad",
        );
        req.expected_digest = Some(wrong_digest.clone());

        let resp = proxy.fetch_stream(req).await.unwrap();
        let err = drain_stream(resp.body).await.unwrap_err();
        assert!(matches!(err, PkgwallError::DigestMismatch { .. }));
        assert_eq!(storage.list_digests().await.unwrap().len(), 0);
        assert!(metadata
            .get_artifact(Ecosystem::Npm, "bad/-/bad-1.0.0.tgz")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn range_requests_on_miss_and_hit() {
        let dir = tempdir().unwrap();
        let payload: Vec<u8> = (0..100_000).map(|i| (i % 197) as u8).collect();
        let (base_url, upstream) = spawn_mock_upstream(payload.clone()).await;
        let (proxy, _, _, _) = make_proxy(dir.path(), false);

        // Range request on cache MISS (206) - full blob still tees to CAS!
        let mut req = FetchRequest::new(
            Ecosystem::Cargo,
            "crates/foo/foo-1.0.0.crate",
            format!("{base_url}/pkg.tgz"),
            "foo",
        );
        req.is_immutable_blob = true;
        req.range = Some(ByteRange {
            start: 100,
            end_inclusive: Some(70_099),
        });

        let miss_resp = proxy.fetch_stream(req.clone()).await.unwrap();
        assert_eq!(miss_resp.meta.status, 206);
        assert_eq!(miss_resp.meta.content_length, Some(70_000));
        let got = drain_stream(miss_resp.body).await.unwrap();
        assert_eq!(got, &payload[100..=70_099]);

        tokio::time::sleep(Duration::from_millis(30)).await;

        // Range request on cache HIT (206)
        req.range = Some(ByteRange {
            start: 500,
            end_inclusive: Some(599),
        });
        let hit_resp = proxy.fetch_stream(req.clone()).await.unwrap();
        assert_eq!(hit_resp.meta.cache_status, CacheStatus::Hit);
        assert_eq!(hit_resp.meta.status, 206);
        let hit_got = drain_stream(hit_resp.body).await.unwrap();
        assert_eq!(hit_got, &payload[500..=599]);
        assert_eq!(upstream.hits.load(Ordering::SeqCst), 1);

        // Invalid range on cache HIT (416)
        req.range = Some(ByteRange {
            start: 100_000,
            end_inclusive: None,
        });
        let err = proxy.fetch_stream(req).await.err().unwrap();
        assert!(matches!(
            err,
            PkgwallError::RangeNotSatisfiable { size: 100_000 }
        ));
    }

    #[tokio::test]
    async fn stale_while_revalidate_and_airgapped_zero_outbound() {
        let dir = tempdir().unwrap();
        let payload = b"metadata-json-v1".to_vec();
        let (base_url, upstream) = spawn_mock_upstream(payload.clone()).await;

        let (proxy, storage, metadata, telemetry) = make_proxy(dir.path(), false);

        // Seed an expired artifact within stale_while_revalidate_secs
        let digest = BlobDigest::from_bytes(&payload);
        storage
            .put_stream(
                Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(
                    payload.clone(),
                ))])),
                Some(&digest),
            )
            .await
            .unwrap();
        let now = Utc::now();
        metadata
            .upsert_artifact(&CachedArtifact {
                id: "id-1".into(),
                ecosystem: Ecosystem::Npm,
                package_name: "express".into(),
                version: None,
                path: "express".into(),
                digest,
                size: payload.len() as u64,
                content_type: "application/json".into(),
                etag: None,
                upstream_url: None,
                published_at: None,
                license: None,
                fetched_at: now - ChronoDuration::hours(2),
                expires_at: Some(now - ChronoDuration::minutes(5)),
                last_accessed_at: now - ChronoDuration::hours(2),
                hit_count: 1,
                extra_json: None,
            })
            .await
            .unwrap();

        // Upstream returns 500 -> proxy serves STALE
        upstream.fail_requests.store(true, Ordering::SeqCst);
        let mut req = FetchRequest::new(
            Ecosystem::Npm,
            "express",
            format!("{base_url}/pkg.tgz"),
            "express",
        );
        req.stale_while_revalidate_secs = 3600;
        req.allow_stale_on_error = true;

        let (meta, bytes) = proxy.fetch_bytes(req.clone(), 1024 * 1024).await.unwrap();
        assert_eq!(meta.cache_status, CacheStatus::Stale);
        assert_eq!(bytes.as_ref(), payload.as_slice());

        // Now test air-gapped mode with the same storage + metadata
        let mut air_cfg = PkgwallConfig::default();
        air_cfg.server.airgapped = true;
        let air_proxy =
            StreamingProxy::new(Arc::new(air_cfg), storage, metadata, telemetry.clone()).unwrap();
        assert!(air_proxy.is_airgapped());

        let prev_hits = upstream.hits.load(Ordering::SeqCst);
        // Stale cached entry in airgap serves immediately without outbound call
        let (air_meta, air_bytes) = air_proxy.fetch_bytes(req, 1024 * 1024).await.unwrap();
        assert_eq!(air_meta.cache_status, CacheStatus::Stale);
        assert_eq!(air_bytes.as_ref(), payload.as_slice());
        assert_eq!(upstream.hits.load(Ordering::SeqCst), prev_hits);

        // Cache miss in airgap is strictly blocked
        let miss_req = FetchRequest::new(
            Ecosystem::Npm,
            "uncached-pkg",
            format!("{base_url}/pkg.tgz"),
            "uncached-pkg",
        );
        let err = air_proxy.fetch_stream(miss_req).await.err().unwrap();
        assert!(matches!(err, PkgwallError::AirGappedBlocked { .. }));

        // upstream_request_raw in airgap is strictly blocked
        let raw_err = air_proxy
            .upstream_request_raw(
                Method::GET,
                &format!("{base_url}/pkg.tgz"),
                HeaderMap::new(),
            )
            .await
            .err()
            .unwrap();
        assert!(matches!(raw_err, PkgwallError::AirGappedBlocked { .. }));
        assert_eq!(upstream.hits.load(Ordering::SeqCst), prev_hits);
        assert!(telemetry.snapshot().airgap_blocked >= 2);
    }

    #[tokio::test]
    async fn cross_origin_redirect_strips_authorization() {
        let dir = tempdir().unwrap();
        let (target_base, target_state) = spawn_mock_upstream(b"redirected-ok".to_vec()).await;
        let (redir_base, redir_state) = spawn_mock_upstream(b"unused".to_vec()).await;
        *redir_state.redirect_target.lock().unwrap() = Some(format!("{target_base}/pkg.tgz"));

        let (proxy, _, _, _) = make_proxy(dir.path(), false);
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer top-secret-token"),
        );

        let raw = proxy
            .upstream_request_raw(Method::GET, &format!("{redir_base}/redir"), headers)
            .await
            .unwrap();
        assert_eq!(raw.status, 200);
        assert_eq!(raw.body.as_ref(), b"redirected-ok");
        assert_eq!(
            redir_state.last_auth.lock().unwrap().as_deref(),
            Some("Bearer top-secret-token")
        );
        // Different port = different origin -> Authorization stripped!
        assert_eq!(*target_state.last_auth.lock().unwrap(), None);
    }

    #[tokio::test]
    async fn concurrent_single_flight_coalescing() {
        let dir = tempdir().unwrap();
        let payload = vec![7u8; 64 * 1024];
        let (base_url, upstream) = spawn_mock_upstream(payload.clone()).await;
        let (proxy, _, _, _) = make_proxy(dir.path(), false);
        let proxy = Arc::new(proxy);

        let mut handles = Vec::new();
        for _ in 0..8 {
            let p = Arc::clone(&proxy);
            let url = format!("{base_url}/pkg.tgz");
            handles.push(tokio::spawn(async move {
                let mut req =
                    FetchRequest::new(Ecosystem::Pypi, "packages/numpy.whl", url, "numpy");
                req.is_immutable_blob = true;
                let resp = p.fetch_stream(req).await.unwrap();
                let body = drain_stream(resp.body).await.unwrap();
                (resp.meta.cache_status, body)
            }));
        }

        let mut miss_count = 0usize;
        let mut hit_count = 0usize;
        for h in handles {
            let (status, body) = h.await.unwrap();
            assert_eq!(body, payload);
            match status {
                CacheStatus::Miss => miss_count += 1,
                CacheStatus::Hit => hit_count += 1,
                other => panic!("unexpected status {other:?}"),
            }
        }

        assert_eq!(miss_count, 1);
        assert_eq!(hit_count, 7);
        assert_eq!(upstream.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn head_request_serves_from_cache_or_upstream() {
        let dir = tempdir().unwrap();
        let payload = b"head-test-blob".to_vec();
        let (base_url, upstream) = spawn_mock_upstream(payload.clone()).await;
        let (proxy, _, _, _) = make_proxy(dir.path(), false);

        let mut req = FetchRequest::new(
            Ecosystem::Maven,
            "com/example/app/1.0/app-1.0.jar",
            format!("{base_url}/pkg.tgz"),
            "com.example:app",
        );
        req.is_immutable_blob = true;

        // Upstream HEAD before caching
        let meta = proxy.head(req.clone()).await.unwrap();
        assert_eq!(meta.status, 200);
        assert_eq!(meta.cache_status, CacheStatus::Miss);
        assert_eq!(meta.content_length, Some(payload.len() as u64));

        // Populate cache via fetch_bytes
        let _ = proxy.fetch_bytes(req.clone(), 1024 * 1024).await.unwrap();
        let hits_before = upstream.hits.load(Ordering::SeqCst);

        // Cached HEAD should not touch upstream
        let cached_meta = proxy.head(req).await.unwrap();
        assert_eq!(cached_meta.cache_status, CacheStatus::Hit);
        assert_eq!(cached_meta.content_length, Some(payload.len() as u64));
        assert_eq!(upstream.hits.load(Ordering::SeqCst), hits_before);
    }

    #[tokio::test]
    async fn conditional_if_none_match_304_revalidates_cached_artifact() {
        let dir = tempdir().unwrap();
        let payload = b"cached-manifest-v1".to_vec();
        let digest = BlobDigest::from_bytes(&payload);
        let (proxy, storage, metadata, _) = make_proxy(dir.path(), false);

        storage
            .put_stream(
                Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(
                    payload.clone(),
                ))])),
                Some(&digest),
            )
            .await
            .unwrap();

        let now = Utc::now();
        metadata
            .upsert_artifact(&CachedArtifact {
                id: "reval-1".into(),
                ecosystem: Ecosystem::Npm,
                package_name: "lodash".into(),
                version: None,
                path: "lodash".into(),
                digest,
                size: payload.len() as u64,
                content_type: "application/json".into(),
                etag: Some("\"etag-v1\"".into()),
                upstream_url: None,
                published_at: None,
                license: None,
                fetched_at: now - ChronoDuration::hours(2),
                expires_at: Some(now - ChronoDuration::minutes(10)),
                last_accessed_at: now - ChronoDuration::hours(2),
                hit_count: 1,
                extra_json: None,
            })
            .await
            .unwrap();

        let seen_if_none_match = Arc::new(std::sync::Mutex::new(None::<String>));
        let seen_clone = Arc::clone(&seen_if_none_match);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/lodash",
            get(move |headers: axum::http::HeaderMap| {
                let seen = seen_clone.clone();
                async move {
                    if let Some(inm) = headers
                        .get(axum::http::header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                    {
                        *seen.lock().unwrap() = Some(inm.to_string());
                        return (
                            axum::http::StatusCode::NOT_MODIFIED,
                            [(axum::http::header::ETAG, "\"etag-v1\"")],
                            Bytes::new(),
                        );
                    }
                    (
                        axum::http::StatusCode::OK,
                        [(axum::http::header::ETAG, "\"etag-v1\"")],
                        Bytes::from_static(b"unexpected-200"),
                    )
                }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut req = FetchRequest::new(
            Ecosystem::Npm,
            "lodash",
            format!("http://{addr}/lodash"),
            "lodash",
        );
        req.metadata_ttl_secs = Some(300);
        let (meta, bytes) = proxy.fetch_bytes(req, 1024 * 1024).await.unwrap();
        assert_eq!(bytes.as_ref(), payload.as_slice());
        assert_eq!(meta.etag.as_deref(), Some("\"etag-v1\""));
        assert_eq!(
            seen_if_none_match.lock().unwrap().as_deref(),
            Some("\"etag-v1\"")
        );

        proxy.flush_pending_hits().await;
        let updated = metadata
            .get_artifact(Ecosystem::Npm, "lodash")
            .await
            .unwrap()
            .unwrap();
        assert!(updated.expires_at.unwrap() > now);
        assert_eq!(updated.hit_count, 2);
    }
}
