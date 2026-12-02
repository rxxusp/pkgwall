use crate::{
    apply_caller_context, compute_etag, error_response, etag_matches, load_cached_artifact_bytes,
    stream_fetch_response, CachedRewrittenMeta, ProtocolState,
};
use axum::body::Body;
use axum::extract::{Extension, Path, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::Router;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use percent_encoding::percent_decode_str;
use pkgwall_core::{
    BlobDigest, ByteRange, CacheStatus, Ecosystem, FetchRequest, FetchResponseMeta,
    PackageEvaluationInput, PkgwallConfig, PkgwallError, RequestContext,
};
use serde_json::{json, Value};

/// Maximum size for a single Cargo sparse index file (32 MiB).
const MAX_INDEX_BYTES: usize = 32 * 1024 * 1024;

/// Builds the Cargo Sparse Registry router (mounted under `/cargo`).
pub fn router() -> Router<ProtocolState> {
    Router::new()
        .route("/index/config.json", get(get_config))
        .route("/index/{*path}", get(get_index_entry))
        .route("/api/v1/crates/new", put(handle_cargo_new))
        .route(
            "/api/v1/crates/{name}/{version}/download",
            get(download_crate_api),
        )
        .route("/crates/{name}/{file}", get(download_crate_alt))
}

async fn handle_cargo_new(
    State(state): State<ProtocolState>,
    caller: Option<Extension<RequestContext>>,
    body: Body,
) -> Response {
    crate::hosted::handle_cargo_publish(&state, body, caller.as_ref().map(|Extension(c)| c)).await
}

/// `GET /cargo/index/config.json` (RFC 2789).
async fn get_config(
    State(state): State<ProtocolState>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let base_url = state.base_url(&headers);
    let payload = json!({
        "dl": format!("{base_url}/cargo/api/v1/crates/{{crate}}/{{version}}/download"),
        "api": format!("{base_url}/cargo"),
    });
    let body = match serde_json::to_vec(&payload) {
        Ok(b) => b,
        Err(e) => return error_response(PkgwallError::Internal(e.to_string())),
    };

    let len = body.len();
    let resp_body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(body)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, len.to_string())
        .body(resp_body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// `GET` / `HEAD /cargo/index/{*path}` (RFC 2789 sparse index prefix files).
async fn get_index_entry(
    State(state): State<ProtocolState>,
    caller: Option<Extension<RequestContext>>,
    method: Method,
    headers: HeaderMap,
    Path(raw_path): Path<String>,
) -> Response {
    let (normalized_path, crate_name) = match normalize_and_validate_index_path(&raw_path) {
        Ok(v) => v,
        Err(e) => return error_response(e),
    };

    let upstream_base = state.config.upstreams.cargo.index_url.trim_end_matches('/');
    let upstream_url = format!("{upstream_base}/{normalized_path}");
    let cache_path = format!("index/{normalized_path}");

    let (meta, raw_bytes) = if let Some((art, bytes)) =
        load_cached_artifact_bytes(&state, Ecosystem::Cargo, &cache_path, MAX_INDEX_BYTES).await
    {
        if art.expires_at.is_none() {
            let meta = FetchResponseMeta {
                status: 200,
                content_type: art.content_type,
                content_length: Some(bytes.len() as u64),
                total_size: Some(bytes.len() as u64),
                range_resolved: None,
                etag: Some(compute_etag(&bytes)),
                cache_status: CacheStatus::Hit,
                digest: Some(art.digest),
                extra_headers: HeaderMap::new(),
            };
            (meta, bytes)
        } else {
            let mut req =
                FetchRequest::new(Ecosystem::Cargo, &cache_path, upstream_url, &crate_name);
            req.headers = build_upstream_headers(&state.config, &headers);
            req.metadata_ttl_secs = Some(state.config.upstreams.cargo.metadata_ttl_secs);
            req.stale_while_revalidate_secs =
                state.config.upstreams.cargo.stale_while_revalidate_secs;
            req.default_content_type = "text/plain; charset=utf-8".to_string();
            req.is_immutable_blob = false;
            match state.proxy.fetch_bytes(req, MAX_INDEX_BYTES).await {
                Ok(res) => res,
                Err(e) => return error_response(e),
            }
        }
    } else {
        let mut req = FetchRequest::new(Ecosystem::Cargo, &cache_path, upstream_url, &crate_name);
        req.headers = build_upstream_headers(&state.config, &headers);
        req.metadata_ttl_secs = Some(state.config.upstreams.cargo.metadata_ttl_secs);
        req.stale_while_revalidate_secs = state.config.upstreams.cargo.stale_while_revalidate_secs;
        req.default_content_type = "text/plain; charset=utf-8".to_string();
        req.is_immutable_blob = false;

        match state.proxy.fetch_bytes(req, MAX_INDEX_BYTES).await {
            Ok(res) => res,
            Err(e) => return error_response(e),
        }
    };

    let policy_gen = state.firewall.policy_generation();
    let raw_digest_hex = meta
        .digest
        .as_ref()
        .map(|d| d.hex().to_string())
        .unwrap_or_else(|| BlobDigest::from_bytes(&raw_bytes).hex().to_string());
    let rewrite_key = format!("cargo:{normalized_path}:{policy_gen}:{raw_digest_hex}");

    let (filtered_bytes, etag) = if let Some(cached) = state.rewritten_meta_cache.get(&rewrite_key)
    {
        (cached.payload.clone(), cached.etag.clone())
    } else {
        let (bytes, modified) = match filter_index_ndjson(
            &state,
            &crate_name,
            &raw_bytes,
            caller.as_ref().map(|Extension(c)| c),
        )
        .await
        {
            Ok(res) => res,
            Err(e) => return error_response(e),
        };
        let computed_etag = if !modified {
            meta.etag.clone().unwrap_or_else(|| compute_etag(&bytes))
        } else {
            compute_etag(&bytes)
        };
        state.cache_rewritten_meta(
            rewrite_key,
            CachedRewrittenMeta {
                payload: bytes.clone(),
                content_type: "text/plain; charset=utf-8".to_string(),
                etag: computed_etag.clone(),
            },
        );
        (bytes, computed_etag)
    };

    if let Some(if_none_match) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        if etag_matches(if_none_match, &etag) {
            return Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(header::ETAG, &etag)
                .header(
                    HeaderName::from_static("x-pkgwall-cache"),
                    meta.cache_status.as_str(),
                )
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
    }

    let len = filtered_bytes.len();
    let resp_body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(filtered_bytes)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::ETAG, &etag)
        .header(
            HeaderName::from_static("x-pkgwall-cache"),
            meta.cache_status.as_str(),
        )
        .body(resp_body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// `GET` / `HEAD /cargo/api/v1/crates/{name}/{version}/download`.
async fn download_crate_api(
    State(state): State<ProtocolState>,
    caller: Option<Extension<RequestContext>>,
    method: Method,
    headers: HeaderMap,
    Path((name, version)): Path<(String, String)>,
) -> Response {
    serve_crate_download(
        state,
        caller.as_ref().map(|Extension(c)| c).cloned(),
        method,
        headers,
        name,
        version,
    )
    .await
}

/// `GET` / `HEAD /cargo/crates/{name}/{file}` where `file` is `{name}-{version}.crate`.
async fn download_crate_alt(
    State(state): State<ProtocolState>,
    caller: Option<Extension<RequestContext>>,
    method: Method,
    headers: HeaderMap,
    Path((name, file)): Path<(String, String)>,
) -> Response {
    if let Err(e) = validate_crate_name(&name) {
        return error_response(e);
    }
    if contains_unsafe_path_chars(&file) {
        return error_response(PkgwallError::BadRequest(format!(
            "invalid crate filename: {file}"
        )));
    }
    let expected_prefix = format!("{name}-");
    let Some(rest) = file.strip_prefix(&expected_prefix) else {
        return error_response(PkgwallError::NotFound(format!(
            "crate file {file} does not match crate {name}"
        )));
    };
    let Some(version) = rest.strip_suffix(".crate") else {
        return error_response(PkgwallError::NotFound(format!(
            "crate file {file} must end with .crate"
        )));
    };
    serve_crate_download(
        state,
        caller.as_ref().map(|Extension(c)| c).cloned(),
        method,
        headers,
        name,
        version.to_string(),
    )
    .await
}

async fn serve_crate_download(
    state: ProtocolState,
    caller: Option<RequestContext>,
    method: Method,
    headers: HeaderMap,
    name: String,
    version: String,
) -> Response {
    if let Err(e) = validate_crate_name(&name) {
        return error_response(e);
    }
    if let Err(e) = validate_version(&version) {
        return error_response(e);
    }

    let range = match headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        Some(raw) => match ByteRange::parse_header(raw, None) {
            Ok(r) => Some(r),
            Err(e) => return error_response(e),
        },
        None => None,
    };

    let (expected_digest, published_at) = lookup_cached_index_entry(&state, &name, &version).await;

    let mut eval_input = PackageEvaluationInput::new(Ecosystem::Cargo, &name, &version);
    eval_input.digest = expected_digest.as_ref().map(|d| d.hex().to_string());
    eval_input.published_at = published_at;
    apply_caller_context(&mut eval_input, caller.as_ref());

    let decision = match state.firewall.evaluate(&eval_input).await {
        Ok(d) => d,
        Err(e) => return error_response(e),
    };
    if let Err(e) = state.firewall.record_decision(&eval_input, &decision).await {
        return error_response(e);
    }
    if decision.outcome.is_blocked() {
        return error_response(PkgwallError::FirewallBlocked {
            decision: Box::new(decision),
        });
    }

    let upstream_url = resolve_download_url(&state.config.upstreams.cargo.dl_url, &name, &version);
    let cache_path = format!("crates/{name}/{name}-{version}.crate");

    let mut req = FetchRequest::new(Ecosystem::Cargo, cache_path, upstream_url, &name);
    req.version = Some(version);
    req.published_at = published_at;
    req.expected_digest = expected_digest;
    req.range = range;
    req.headers = build_upstream_headers(&state.config, &headers);
    req.metadata_ttl_secs = None;
    req.is_immutable_blob = true;
    req.default_content_type = "application/gzip".to_string();

    if method == Method::HEAD {
        match state.proxy.head(req).await {
            Ok(meta) => head_response_from_meta(meta),
            Err(e) => error_response(e),
        }
    } else {
        match state.proxy.fetch_stream(req).await {
            Ok(resp) => stream_fetch_response(resp),
            Err(e) => error_response(e),
        }
    }
}

/// Validates and ASCII-lowercases a Cargo sparse index prefix path per RFC 2789:
/// - 1 char:  `1/<name>`
/// - 2 chars: `2/<name>`
/// - 3 chars: `3/<c0>/<name>`
/// - 4+ chars: `<c0><c1>/<c2><c3>/<name>`
pub fn normalize_and_validate_index_path(raw: &str) -> Result<(String, String), PkgwallError> {
    let trimmed = raw.strip_prefix('/').unwrap_or(raw);
    if trimmed.is_empty() || contains_unsafe_path_chars(trimmed) {
        return Err(PkgwallError::BadRequest(format!(
            "invalid cargo index path: {raw}"
        )));
    }

    let decoded = percent_decode_str(trimmed)
        .decode_utf8()
        .map_err(|_| PkgwallError::BadRequest(format!("non-utf8 cargo index path: {raw}")))?;
    if contains_unsafe_path_chars(&decoded) {
        return Err(PkgwallError::BadRequest(format!(
            "unsafe cargo index path: {raw}"
        )));
    }

    let segments: Vec<&str> = decoded.split('/').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return Err(PkgwallError::BadRequest(format!(
            "invalid path segment in cargo index path: {raw}"
        )));
    }

    let lower = decoded.to_ascii_lowercase();
    let crate_name = lower
        .rsplit('/')
        .next()
        .ok_or_else(|| PkgwallError::BadRequest(format!("missing crate name: {raw}")))?;

    validate_crate_name(crate_name)?;

    let expected = canonical_index_prefix(crate_name);
    if lower != expected {
        return Err(PkgwallError::BadRequest(format!(
            "cargo index path '{raw}' does not match RFC 2789 prefix '{expected}'"
        )));
    }

    Ok((expected, crate_name.to_string()))
}

pub fn canonical_index_prefix(lower_name: &str) -> String {
    match lower_name.len() {
        1 => format!("1/{lower_name}"),
        2 => format!("2/{lower_name}"),
        3 => format!("3/{}/{lower_name}", &lower_name[0..1]),
        _ => format!("{}/{}/{lower_name}", &lower_name[0..2], &lower_name[2..4]),
    }
}

fn validate_crate_name(name: &str) -> Result<(), PkgwallError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || !name.is_ascii()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(PkgwallError::BadRequest(format!(
            "invalid cargo crate name: {name}"
        )));
    }
    Ok(())
}

fn validate_version(version: &str) -> Result<(), PkgwallError> {
    if version.is_empty()
        || version == "."
        || version == ".."
        || contains_unsafe_path_chars(version)
        || version.contains('/')
        || version.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(PkgwallError::BadRequest(format!(
            "invalid cargo crate version: {version}"
        )));
    }
    Ok(())
}

fn contains_unsafe_path_chars(s: &str) -> bool {
    s.contains('\0') || s.contains('\\') || s.contains("..")
}

fn resolve_download_url(dl_template: &str, name: &str, version: &str) -> String {
    if dl_template.contains("{crate}") || dl_template.contains("{version}") {
        dl_template
            .replace("{crate}", name)
            .replace("{version}", version)
    } else {
        let base = dl_template.trim_end_matches('/');
        format!("{base}/{name}/{name}-{version}.crate")
    }
}

fn build_upstream_headers(config: &PkgwallConfig, incoming: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    if let Some(ref token) = config.upstreams.cargo.auth_token {
        if !token.is_empty() {
            if let Ok(val) = HeaderValue::from_str(&format!("Bearer {token}")) {
                out.insert(header::AUTHORIZATION, val);
                return out;
            }
        }
    }
    if let Some(auth) = incoming.get(header::AUTHORIZATION) {
        out.insert(header::AUTHORIZATION, auth.clone());
    }
    out
}

async fn filter_index_ndjson(
    state: &ProtocolState,
    fallback_name: &str,
    raw_bytes: &[u8],
    caller: Option<&RequestContext>,
) -> Result<(Bytes, bool), PkgwallError> {
    let text = std::str::from_utf8(raw_bytes).map_err(|e| PkgwallError::Upstream {
        status: 502,
        message: format!("cargo index is not valid UTF-8: {e}"),
    })?;

    let mut parsed_lines: Vec<Value> = Vec::new();
    let mut eval_indices: Vec<usize> = Vec::new();
    let mut eval_inputs: Vec<PackageEvaluationInput> = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|e| PkgwallError::Upstream {
            status: 502,
            message: format!("invalid NDJSON line in cargo index: {e}"),
        })?;

        if let Some(obj) = val.as_object() {
            let pkg_name = obj
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(fallback_name)
                .to_string();

            if let Some(vers) = obj.get("vers").and_then(|v| v.as_str()) {
                let cksum = obj
                    .get("cksum")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let pubtime = obj
                    .get("pubtime")
                    .and_then(|v| v.as_str())
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.with_timezone(&Utc));

                let mut eval_input = PackageEvaluationInput::new(Ecosystem::Cargo, &pkg_name, vers);
                eval_input.digest = cksum;
                eval_input.published_at = pubtime;
                apply_caller_context(&mut eval_input, caller);
                eval_indices.push(parsed_lines.len());
                eval_inputs.push(eval_input);
            }
        }
        parsed_lines.push(val);
    }

    let decisions = state.firewall.evaluate_batch(&eval_inputs).await?;
    let mut modified = false;

    for (idx, decision) in eval_indices.into_iter().zip(decisions) {
        if decision.outcome.is_blocked() {
            if let Some(obj) = parsed_lines[idx].as_object_mut() {
                let was_yanked = obj.get("yanked").and_then(|v| v.as_bool()).unwrap_or(false);
                if !was_yanked {
                    modified = true;
                }
                obj.insert("yanked".to_string(), Value::Bool(true));
            }
        }
    }

    if !modified {
        return Ok((Bytes::copy_from_slice(raw_bytes), false));
    }

    let mut out = String::with_capacity(raw_bytes.len());
    for val in &parsed_lines {
        let serialized = serde_json::to_string(val)
            .map_err(|e| PkgwallError::Internal(format!("failed to serialize index line: {e}")))?;
        out.push_str(&serialized);
        out.push('\n');
    }

    Ok((Bytes::from(out), true))
}

async fn lookup_cached_index_entry(
    state: &ProtocolState,
    name: &str,
    version: &str,
) -> (Option<BlobDigest>, Option<DateTime<Utc>>) {
    let lower = name.to_ascii_lowercase();
    let index_cache_path = format!("index/{}", canonical_index_prefix(&lower));
    let Ok(Some(artifact)) = state
        .metadata
        .get_artifact(Ecosystem::Cargo, &index_cache_path)
        .await
    else {
        return (None, None);
    };

    let Ok((_, mut stream)) = state.storage.get_stream(&artifact.digest, None).await else {
        return (None, None);
    };

    let mut buf = Vec::with_capacity(artifact.size.min(1024 * 1024) as usize);
    while let Some(chunk_res) = stream.next().await {
        match chunk_res {
            Ok(chunk) => {
                if buf.len() + chunk.len() > MAX_INDEX_BYTES {
                    return (None, None);
                }
                buf.extend_from_slice(&chunk);
            }
            Err(_) => return (None, None),
        }
    }

    let Ok(text) = std::str::from_utf8(&buf) else {
        return (None, None);
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val.get("vers").and_then(|v| v.as_str()) == Some(version) {
            let digest = val
                .get("cksum")
                .and_then(|v| v.as_str())
                .and_then(|s| BlobDigest::from_hex(s).ok());
            let pubtime = val
                .get("pubtime")
                .and_then(|v| v.as_str())
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc));
            return (digest, pubtime);
        }
    }

    (None, None)
}

fn head_response_from_meta(meta: FetchResponseMeta) -> Response {
    let status = StatusCode::from_u16(meta.status).unwrap_or(StatusCode::OK);
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, &meta.content_type)
        .header(
            HeaderName::from_static("x-pkgwall-cache"),
            meta.cache_status.as_str(),
        )
        .header(header::ACCEPT_RANGES, "bytes");

    if let Some(len) = meta.content_length {
        builder = builder.header(header::CONTENT_LENGTH, len.to_string());
    }
    if let Some(ref etag) = meta.etag {
        builder = builder.header(header::ETAG, etag);
    }
    if let Some(ref digest) = meta.digest {
        builder = builder.header(
            HeaderName::from_static("x-pkgwall-digest"),
            digest.prefixed(),
        );
    }
    if meta.status == 200 && meta.cache_status == CacheStatus::Bypass {
        // Explicit keepalive branch; headers already attached.
    }

    let mut response = builder
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    for (k, v) in &meta.extra_headers {
        if let Ok(val) = HeaderValue::from_bytes(v.as_bytes()) {
            response.headers_mut().insert(k.clone(), val);
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;
    use pkgwall_core::{
        AdvisoryRecord, AuditEvent, AuditQuery, BlobMeta, BlobStore, ByteStream, CacheStats,
        CachedArtifact, DecisionOutcome, FirewallDecision, FirewallEvaluator, MetadataStore,
        PolicyConfig, PolicyViolation, ProxyEngine, RawUpstreamResponse, Severity, Telemetry,
        ViolationCategory, WaiverRecord,
    };
    use std::collections::HashMap;
    use std::future::Future;
    use std::path::{Path as StdPath, PathBuf};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt;

    type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

    #[derive(Default)]
    struct MockBlobStore {
        blobs: Mutex<HashMap<String, (BlobMeta, Bytes)>>,
    }

    impl MockBlobStore {
        fn insert(&self, data: &[u8]) -> BlobDigest {
            let digest = BlobDigest::from_bytes(data);
            let meta = BlobMeta {
                digest: digest.clone(),
                size: data.len() as u64,
                sha1: None,
                md5: None,
                sha512: None,
                created_at: Utc::now(),
            };
            self.blobs.lock().unwrap().insert(
                digest.hex().to_string(),
                (meta, Bytes::copy_from_slice(data)),
            );
            digest
        }
    }

    impl BlobStore for MockBlobStore {
        fn exists<'life0, 'life1, 'async_trait>(
            &'life0 self,
            digest: &'life1 BlobDigest,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<bool>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let key = digest.hex().to_string();
            Box::pin(async move { Ok(self.blobs.lock().unwrap().contains_key(&key)) })
        }

        fn head<'life0, 'life1, 'async_trait>(
            &'life0 self,
            digest: &'life1 BlobDigest,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<Option<BlobMeta>>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let key = digest.hex().to_string();
            Box::pin(
                async move { Ok(self.blobs.lock().unwrap().get(&key).map(|(m, _)| m.clone())) },
            )
        }

        fn get_stream<'life0, 'life1, 'async_trait>(
            &'life0 self,
            digest: &'life1 BlobDigest,
            range: Option<ByteRange>,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<(BlobMeta, ByteStream)>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let key = digest.hex().to_string();
            let prefixed = digest.prefixed();
            Box::pin(async move {
                let guard = self.blobs.lock().unwrap();
                let (meta, data) = guard.get(&key).ok_or(PkgwallError::NotFound(prefixed))?;
                let sliced = if let Some(r) = range {
                    let (s, e, _) = r.resolve(data.len() as u64)?;
                    data.slice((s as usize)..=(e as usize))
                } else {
                    data.clone()
                };
                let st: ByteStream = Box::pin(stream::iter(vec![Ok(sliced)]));
                Ok((meta.clone(), st))
            })
        }

        fn put_stream<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _stream: ByteStream,
            _expected_digest: Option<&'life1 BlobDigest>,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<BlobMeta>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { unimplemented!() })
        }

        fn commit_temp_file<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _temp_path: &'life1 StdPath,
            _expected_digest: Option<&'life2 BlobDigest>,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<BlobMeta>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { unimplemented!() })
        }

        fn delete<'life0, 'life1, 'async_trait>(
            &'life0 self,
            digest: &'life1 BlobDigest,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<bool>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let key = digest.hex().to_string();
            Box::pin(async move { Ok(self.blobs.lock().unwrap().remove(&key).is_some()) })
        }

        fn list_digests<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<Vec<BlobMeta>>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                Ok(self
                    .blobs
                    .lock()
                    .unwrap()
                    .values()
                    .map(|(m, _)| m.clone())
                    .collect())
            })
        }

        fn total_bytes<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<u64>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                Ok(self
                    .blobs
                    .lock()
                    .unwrap()
                    .values()
                    .map(|(m, _)| m.size)
                    .sum())
            })
        }

        fn temp_dir(&self) -> PathBuf {
            PathBuf::from("/tmp")
        }
    }

    #[derive(Default)]
    struct MockMetadataStore {
        artifacts: Mutex<HashMap<(Ecosystem, String), CachedArtifact>>,
    }

    impl MetadataStore for MockMetadataStore {
        fn get_artifact<'life0, 'life1, 'async_trait>(
            &'life0 self,
            ecosystem: Ecosystem,
            path: &'life1 str,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<Option<CachedArtifact>>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let key = (ecosystem, path.to_string());
            Box::pin(async move { Ok(self.artifacts.lock().unwrap().get(&key).cloned()) })
        }

        fn upsert_artifact<'life0, 'life1, 'async_trait>(
            &'life0 self,
            artifact: &'life1 CachedArtifact,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let art = artifact.clone();
            Box::pin(async move {
                self.artifacts
                    .lock()
                    .unwrap()
                    .insert((art.ecosystem, art.path.clone()), art);
                Ok(())
            })
        }

        fn record_hit<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _ecosystem: Ecosystem,
            _path: &'life1 str,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }

        fn delete_artifact<'life0, 'life1, 'async_trait>(
            &'life0 self,
            ecosystem: Ecosystem,
            path: &'life1 str,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<bool>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let key = (ecosystem, path.to_string());
            Box::pin(async move { Ok(self.artifacts.lock().unwrap().remove(&key).is_some()) })
        }

        fn list_artifacts<'life0, 'async_trait>(
            &'life0 self,
            _ecosystem: Option<Ecosystem>,
            _limit: usize,
            _offset: usize,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<Vec<CachedArtifact>>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(vec![]) })
        }

        fn list_lru_artifacts<'life0, 'async_trait>(
            &'life0 self,
            _limit: usize,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<Vec<CachedArtifact>>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(vec![]) })
        }

        fn upsert_advisories<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _advisories: &'life1 [AdvisoryRecord],
        ) -> BoxFut<'async_trait, pkgwall_core::Result<usize>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(0) })
        }

        fn find_advisories<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _ecosystem: Ecosystem,
            _package_name: &'life1 str,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<Vec<AdvisoryRecord>>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(vec![]) })
        }

        fn advisory_count<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<u64>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(0) })
        }

        fn create_waiver<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _waiver: &'life1 WaiverRecord,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }

        fn list_waivers<'life0, 'async_trait>(
            &'life0 self,
            _include_revoked: bool,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<Vec<WaiverRecord>>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(vec![]) })
        }

        fn find_matching_waiver<'life0, 'life1, 'life2, 'life3, 'async_trait>(
            &'life0 self,
            _ecosystem: Ecosystem,
            _package_name: &'life1 str,
            _version: &'life2 str,
            _rule_id: Option<&'life3 str>,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<Option<WaiverRecord>>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(None) })
        }

        fn revoke_waiver<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _id: &'life1 str,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<bool>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(false) })
        }

        fn append_audit_event<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _event: &'life1 AuditEvent,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<i64>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(1) })
        }

        fn last_audit_hash<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<String>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(AuditEvent::GENESIS_HASH.to_string()) })
        }

        fn query_audit_events<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _query: &'life1 AuditQuery,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<Vec<AuditEvent>>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(vec![]) })
        }

        fn all_audit_events_ordered<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<Vec<AuditEvent>>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(vec![]) })
        }

        fn stats<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<CacheStats>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(CacheStats::default()) })
        }

        fn health_check<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<()>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
    }

    #[derive(Default)]
    struct MockFirewall {
        blocked: Mutex<HashMap<(String, String), DecisionOutcome>>,
        evaluated: Mutex<Vec<PackageEvaluationInput>>,
        recorded: Mutex<Vec<(PackageEvaluationInput, DecisionOutcome)>>,
        policy: PolicyConfig,
    }

    impl MockFirewall {
        fn block(&self, pkg: &str, ver: &str, outcome: DecisionOutcome) {
            self.blocked
                .lock()
                .unwrap()
                .insert((pkg.to_string(), ver.to_string()), outcome);
        }
    }

    impl FirewallEvaluator for MockFirewall {
        fn evaluate<'life0, 'life1, 'async_trait>(
            &'life0 self,
            input: &'life1 PackageEvaluationInput,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<FirewallDecision>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let inp = input.clone();
            Box::pin(async move {
                self.evaluated.lock().unwrap().push(inp.clone());
                let outcome = self
                    .blocked
                    .lock()
                    .unwrap()
                    .get(&(inp.package_name.clone(), inp.version.clone()))
                    .copied()
                    .unwrap_or(DecisionOutcome::Allow);
                let violations = if outcome.is_blocked() {
                    vec![PolicyViolation {
                        rule_id: "TEST-BLOCK".to_string(),
                        category: ViolationCategory::Quarantine,
                        severity: Severity::High,
                        message: "blocked by test policy".to_string(),
                        reference_url: None,
                        advisory_id: None,
                    }]
                } else {
                    vec![]
                };
                Ok(FirewallDecision {
                    outcome,
                    ecosystem: inp.ecosystem,
                    package_name: inp.package_name,
                    version: inp.version,
                    violations,
                    waiver_id: None,
                    evaluated_at: Utc::now(),
                })
            })
        }

        fn record_decision<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            input: &'life1 PackageEvaluationInput,
            decision: &'life2 FirewallDecision,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<AuditEvent>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            let inp = input.clone();
            let dec = decision.clone();
            Box::pin(async move {
                self.recorded
                    .lock()
                    .unwrap()
                    .push((inp.clone(), dec.outcome));
                Ok(AuditEvent {
                    seq: 1,
                    id: "evt-1".to_string(),
                    timestamp: Utc::now(),
                    ecosystem: inp.ecosystem,
                    package_name: inp.package_name,
                    version: Some(inp.version),
                    action: "pull".to_string(),
                    outcome: dec.outcome,
                    rule_ids: vec![],
                    reason: dec.summary(),
                    actor: None,
                    client_ip: None,
                    waiver_id: None,
                    digest: inp.digest,
                    prev_hash: AuditEvent::GENESIS_HASH.to_string(),
                    event_hash: "abc".to_string(),
                })
            })
        }

        fn policy(&self) -> std::sync::Arc<PolicyConfig> {
            std::sync::Arc::new(self.policy.clone())
        }
    }

    struct MockResponseEntry {
        data: Bytes,
        etag: Option<String>,
        cache_status: CacheStatus,
    }

    #[derive(Default)]
    struct MockProxy {
        responses: Mutex<HashMap<String, MockResponseEntry>>,
        requests: Mutex<Vec<FetchRequest>>,
    }

    impl MockProxy {
        fn insert(&self, url: &str, data: &[u8], etag: Option<&str>, cache_status: CacheStatus) {
            self.responses.lock().unwrap().insert(
                url.to_string(),
                MockResponseEntry {
                    data: Bytes::copy_from_slice(data),
                    etag: etag.map(str::to_string),
                    cache_status,
                },
            );
        }
    }

    impl ProxyEngine for MockProxy {
        fn fetch_stream<'life0, 'async_trait>(
            &'life0 self,
            req: FetchRequest,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<pkgwall_core::FetchResponse>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.requests.lock().unwrap().push(req.clone());
                let guard = self.responses.lock().unwrap();
                let entry = guard
                    .get(&req.upstream_url)
                    .ok_or_else(|| PkgwallError::NotFound(req.upstream_url.clone()))?;
                let total = entry.data.len() as u64;
                let (status, payload, range_resolved) = if let Some(r) = req.range {
                    let (s, e, _) = r.resolve(total)?;
                    (
                        206,
                        entry.data.slice((s as usize)..=(e as usize)),
                        Some((s, e)),
                    )
                } else {
                    (200, entry.data.clone(), None)
                };
                let meta = FetchResponseMeta {
                    status,
                    content_type: req.default_content_type.clone(),
                    content_length: Some(payload.len() as u64),
                    total_size: Some(total),
                    range_resolved,
                    etag: entry.etag.clone(),
                    digest: Some(BlobDigest::from_bytes(&entry.data)),
                    cache_status: entry.cache_status,
                    extra_headers: HeaderMap::new(),
                };
                let st: ByteStream = Box::pin(stream::iter(vec![Ok(payload)]));
                Ok(pkgwall_core::FetchResponse { meta, body: st })
            })
        }

        fn fetch_bytes<'life0, 'async_trait>(
            &'life0 self,
            req: FetchRequest,
            max_bytes: usize,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<(FetchResponseMeta, Bytes)>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.requests.lock().unwrap().push(req.clone());
                let guard = self.responses.lock().unwrap();
                let entry = guard
                    .get(&req.upstream_url)
                    .ok_or_else(|| PkgwallError::NotFound(req.upstream_url.clone()))?;
                if entry.data.len() > max_bytes {
                    return Err(PkgwallError::BadRequest("payload too large".to_string()));
                }
                let meta = FetchResponseMeta {
                    status: 200,
                    content_type: req.default_content_type.clone(),
                    content_length: Some(entry.data.len() as u64),
                    total_size: Some(entry.data.len() as u64),
                    range_resolved: None,
                    etag: entry.etag.clone(),
                    digest: Some(BlobDigest::from_bytes(&entry.data)),
                    cache_status: entry.cache_status,
                    extra_headers: HeaderMap::new(),
                };
                Ok((meta, entry.data.clone()))
            })
        }

        fn head<'life0, 'async_trait>(
            &'life0 self,
            req: FetchRequest,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<FetchResponseMeta>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.requests.lock().unwrap().push(req.clone());
                let guard = self.responses.lock().unwrap();
                let entry = guard
                    .get(&req.upstream_url)
                    .ok_or_else(|| PkgwallError::NotFound(req.upstream_url.clone()))?;
                Ok(FetchResponseMeta {
                    status: 200,
                    content_type: req.default_content_type.clone(),
                    content_length: Some(entry.data.len() as u64),
                    total_size: Some(entry.data.len() as u64),
                    range_resolved: None,
                    etag: entry.etag.clone(),
                    digest: Some(BlobDigest::from_bytes(&entry.data)),
                    cache_status: entry.cache_status,
                    extra_headers: HeaderMap::new(),
                })
            })
        }

        fn upstream_request_raw<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _method: Method,
            _url: &'life1 str,
            _headers: HeaderMap,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<RawUpstreamResponse>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { unimplemented!() })
        }

        fn is_airgapped(&self) -> bool {
            false
        }
    }

    struct TestHarness {
        storage: Arc<MockBlobStore>,
        metadata: Arc<MockMetadataStore>,
        proxy: Arc<MockProxy>,
        firewall: Arc<MockFirewall>,
        app: Router,
    }

    fn build_harness(mut cfg: PkgwallConfig) -> TestHarness {
        if cfg.server.public_url.is_none() {
            cfg.server.public_url = Some("https://pkg.internal:8443/".to_string());
        }
        let storage = Arc::new(MockBlobStore::default());
        let metadata = Arc::new(MockMetadataStore::default());
        let proxy = Arc::new(MockProxy::default());
        let firewall = Arc::new(MockFirewall::default());
        let state = ProtocolState::new(
            Arc::new(cfg),
            storage.clone(),
            metadata.clone(),
            proxy.clone(),
            firewall.clone(),
            Arc::new(Telemetry::new()),
        );
        let app = router().with_state(state);
        TestHarness {
            storage,
            metadata,
            proxy,
            firewall,
            app,
        }
    }

    async fn body_bytes(resp: Response) -> Bytes {
        axum::body::to_bytes(resp.into_body(), 10 * 1024 * 1024)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn config_json_returns_dl_and_api_urls() {
        let h = build_harness(PkgwallConfig::default());
        let req = axum::http::Request::builder()
            .uri("/index/config.json")
            .body(Body::empty())
            .unwrap();
        let resp = h.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        let bytes = body_bytes(resp).await;
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            json["dl"],
            "https://pkg.internal:8443/cargo/api/v1/crates/{crate}/{version}/download"
        );
        assert_eq!(json["api"], "https://pkg.internal:8443/cargo");
    }

    #[test]
    fn validates_rfc2789_index_paths_and_rejects_traversal() {
        assert_eq!(
            normalize_and_validate_index_path("1/A").unwrap(),
            ("1/a".to_string(), "a".to_string())
        );
        assert_eq!(
            normalize_and_validate_index_path("2/Ab").unwrap(),
            ("2/ab".to_string(), "ab".to_string())
        );
        assert_eq!(
            normalize_and_validate_index_path("3/F/Foo").unwrap(),
            ("3/f/foo".to_string(), "foo".to_string())
        );
        assert_eq!(
            normalize_and_validate_index_path("Se/Rd/Serde").unwrap(),
            ("se/rd/serde".to_string(), "serde".to_string())
        );
        assert_eq!(
            normalize_and_validate_index_path("my/-c/My-Crate").unwrap(),
            ("my/-c/my-crate".to_string(), "my-crate".to_string())
        );

        assert!(normalize_and_validate_index_path("../etc/passwd").is_err());
        assert!(normalize_and_validate_index_path("se/rd/../serde").is_err());
        assert!(normalize_and_validate_index_path("se/xx/serde").is_err());
        assert!(normalize_and_validate_index_path("2/serde").is_err());
        assert!(normalize_and_validate_index_path("se/rd/serde%00").is_err());
        assert!(normalize_and_validate_index_path("").is_err());
    }

    #[tokio::test]
    async fn sparse_index_yanks_blocked_versions_and_preserves_ndjson() {
        let h = build_harness(PkgwallConfig::default());
        let ndjson = concat!(
            r#"{"name":"serde","vers":"1.0.200","deps":[],"cksum":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","features":{},"yanked":false,"pubtime":"2024-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"name":"serde","vers":"1.0.201","deps":[],"cksum":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","features":{},"yanked":false,"pubtime":"2026-11-28T00:00:00Z"}"#,
            "\n"
        );
        h.proxy.insert(
            "https://index.crates.io/se/rd/serde",
            ndjson.as_bytes(),
            Some("\"upstream-etag-1\""),
            CacheStatus::Hit,
        );
        h.firewall
            .block("serde", "1.0.201", DecisionOutcome::Quarantine);

        let req = axum::http::Request::builder()
            .uri("/index/Se/Rd/Serde")
            .body(Body::empty())
            .unwrap();
        let resp = h.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(resp.headers().get("x-pkgwall-cache").unwrap(), "HIT");
        let etag = resp
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        let lines: Vec<Value> = body
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["vers"], "1.0.200");
        assert_eq!(lines[0]["yanked"], false);
        assert_eq!(lines[1]["vers"], "1.0.201");
        assert_eq!(lines[1]["yanked"], true);

        // Conditional If-None-Match returns 304 Not Modified with ETag
        let req_304 = axum::http::Request::builder()
            .uri("/index/se/rd/serde")
            .header(header::IF_NONE_MATCH, &etag)
            .body(Body::empty())
            .unwrap();
        let resp_304 = h.app.clone().oneshot(req_304).await.unwrap();
        assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            resp_304
                .headers()
                .get(header::ETAG)
                .unwrap()
                .to_str()
                .unwrap(),
            etag
        );
        assert!(body_bytes(resp_304).await.is_empty());
    }

    #[tokio::test]
    async fn sparse_index_if_none_match_preserves_upstream_etag_when_unmodified() {
        let h = build_harness(PkgwallConfig::default());
        let ndjson = r#"{"name":"foo","vers":"0.1.0","deps":[],"cksum":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","features":{},"yanked":false}"#;
        h.proxy.insert(
            "https://index.crates.io/3/f/foo",
            ndjson.as_bytes(),
            Some("\"etag-foo-1\""),
            CacheStatus::Miss,
        );

        let req = axum::http::Request::builder()
            .uri("/index/3/f/foo")
            .header(header::IF_NONE_MATCH, "W/\"etag-foo-1\"")
            .body(Body::empty())
            .unwrap();
        let resp = h.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(resp.headers().get(header::ETAG).unwrap(), "\"etag-foo-1\"");
    }

    #[tokio::test]
    async fn crate_download_blocks_quarantined_and_streams_allowed_with_range_and_digest() {
        let mut cfg = PkgwallConfig::default();
        cfg.upstreams.cargo.dl_url = "https://dl.example.com/{crate}/{version}.crate".to_string();
        cfg.upstreams.cargo.auth_token = Some("cargo-secret".to_string());
        let h = build_harness(cfg);

        let crate_bytes = b"0123456789abcdef-crate-tarball-payload";
        let digest = h.storage.insert(crate_bytes);

        // Pre-populate cached index so expected_digest and pubtime are known
        let index_line = format!(
            r#"{{"name":"demo","vers":"1.2.3","deps":[],"cksum":"{}","features":{{}},"yanked":false,"pubtime":"2024-05-01T12:00:00Z"}}"#,
            digest.hex()
        );
        let idx_digest = h.storage.insert(index_line.as_bytes());
        h.metadata
            .upsert_artifact(&CachedArtifact {
                id: "idx-demo".to_string(),
                ecosystem: Ecosystem::Cargo,
                package_name: "demo".to_string(),
                version: None,
                path: "index/de/mo/demo".to_string(),
                digest: idx_digest,
                size: index_line.len() as u64,
                content_type: "text/plain".to_string(),
                etag: None,
                upstream_url: None,
                published_at: None,
                license: None,
                fetched_at: Utc::now(),
                expires_at: None,
                last_accessed_at: Utc::now(),
                hit_count: 1,
                extra_json: None,
            })
            .await
            .unwrap();

        h.proxy.insert(
            "https://dl.example.com/demo/1.2.3.crate",
            crate_bytes,
            None,
            CacheStatus::Miss,
        );

        // Allowed download with Range header
        let req = axum::http::Request::builder()
            .uri("/api/v1/crates/demo/1.2.3/download")
            .header(header::RANGE, "bytes=0-9")
            .body(Body::empty())
            .unwrap();
        let resp = h.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers().get(header::CONTENT_RANGE).unwrap(),
            &format!("bytes 0-9/{}", crate_bytes.len())
        );
        assert_eq!(body_bytes(resp).await.as_ref(), b"0123456789");

        // Verify FetchRequest fields passed to proxy
        let proxy_reqs = h.proxy.requests.lock().unwrap().clone();
        let last = proxy_reqs.last().unwrap();
        assert!(last.is_immutable_blob);
        assert_eq!(last.metadata_ttl_secs, None);
        assert_eq!(last.expected_digest, Some(digest));
        assert_eq!(
            last.headers.get(header::AUTHORIZATION).unwrap(),
            "Bearer cargo-secret"
        );

        // Alternate /crates/{name}/{name}-{version}.crate route + HEAD
        let head_req = axum::http::Request::builder()
            .method(Method::HEAD)
            .uri("/crates/demo/demo-1.2.3.crate")
            .body(Body::empty())
            .unwrap();
        let head_resp = h.app.clone().oneshot(head_req).await.unwrap();
        assert_eq!(head_resp.status(), StatusCode::OK);
        assert_eq!(
            head_resp.headers().get(header::CONTENT_LENGTH).unwrap(),
            &crate_bytes.len().to_string()
        );
        assert!(body_bytes(head_resp).await.is_empty());

        // Blocked crate returns 403 FirewallBlocked
        h.firewall.block("evil", "0.1.0", DecisionOutcome::Block);
        let blocked_req = axum::http::Request::builder()
            .uri("/api/v1/crates/evil/0.1.0/download")
            .body(Body::empty())
            .unwrap();
        let blocked_resp = h.app.clone().oneshot(blocked_req).await.unwrap();
        assert_eq!(blocked_resp.status(), StatusCode::FORBIDDEN);
        let err_json: Value = serde_json::from_slice(&body_bytes(blocked_resp).await).unwrap();
        assert_eq!(err_json["error"], "supply_chain_firewall_blocked");
        assert_eq!(err_json["package"], "evil");
        assert_eq!(err_json["version"], "0.1.0");
    }

    #[test]
    fn default_dl_url_strips_trailing_slash() {
        assert_eq!(
            resolve_download_url("https://static.crates.io/crates/", "tokio", "1.43.0"),
            "https://static.crates.io/crates/tokio/tokio-1.43.0.crate"
        );
    }
}
