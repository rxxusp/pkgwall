use crate::{
    apply_caller_context, compute_etag, error_response, etag_matches, load_cached_artifact_bytes,
    stream_fetch_response, CachedRewrittenMeta, ProtocolState,
};
use axum::body::Body;
use axum::extract::{Extension, Path, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use bytes::Bytes;
use chrono::Utc;
use percent_encoding::percent_decode_str;
use pkgwall_core::{
    BlobDigest, ByteRange, CacheStatus, Ecosystem, FetchRequest, FetchResponseMeta,
    PackageEvaluationInput, PkgwallConfig, PkgwallError, RequestContext,
};
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use std::collections::HashSet;

/// Maximum size for `maven-metadata.xml` (16 MiB) and checksum files (4 KiB).
const MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: usize = 4 * 1024;

/// Builds the Maven 2 repository router (mounted under `/maven`).
pub fn router() -> Router<ProtocolState> {
    Router::new().route("/", get(root_bad_request)).route(
        "/{*path}",
        get(handle_maven_request).put(handle_maven_put_route),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChecksumKind {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

impl ChecksumKind {
    fn from_path(path: &str) -> Option<(&str, Self)> {
        if let Some(base) = path.strip_suffix(".md5") {
            Some((base, Self::Md5))
        } else if let Some(base) = path.strip_suffix(".sha1") {
            Some((base, Self::Sha1))
        } else if let Some(base) = path.strip_suffix(".sha256") {
            Some((base, Self::Sha256))
        } else if let Some(base) = path.strip_suffix(".sha512") {
            Some((base, Self::Sha512))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MavenPathKind<'a> {
    Checksum {
        base_path: &'a str,
        kind: ChecksumKind,
    },
    Metadata,
    Artifact {
        group_id: String,
        artifact_id: String,
        version: String,
        filename: String,
    },
}

pub(crate) async fn root_bad_request() -> Response {
    error_response(PkgwallError::BadRequest(
        "empty maven repository path".to_string(),
    ))
}

async fn handle_maven_put_route(
    State(state): State<ProtocolState>,
    caller: Option<Extension<RequestContext>>,
    Path(raw_path): Path<String>,
    body: Body,
) -> Response {
    crate::hosted::handle_maven_put(
        &state,
        &raw_path,
        body,
        caller.as_ref().map(|Extension(c)| c),
    )
    .await
}

/// Catch-all Maven 2 `GET` / `HEAD` handler.
async fn handle_maven_request(
    State(state): State<ProtocolState>,
    caller: Option<Extension<RequestContext>>,
    method: Method,
    headers: HeaderMap,
    Path(raw_path): Path<String>,
) -> Response {
    let clean_path = match validate_maven_path(&raw_path) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };

    let kind = match classify_maven_path(&clean_path) {
        Ok(k) => k,
        Err(e) => return error_response(e),
    };

    let upstream_headers = build_maven_upstream_headers(&state.config, &headers);
    let upstream_base = state.config.upstreams.maven.url.trim_end_matches('/');
    let upstream_url = format!("{upstream_base}/{clean_path}");
    let caller_ref = caller.as_ref().map(|Extension(c)| c);

    match kind {
        MavenPathKind::Checksum { base_path, kind } => {
            serve_checksum(
                state,
                method,
                &clean_path,
                base_path,
                kind,
                upstream_url,
                upstream_headers,
            )
            .await
        }
        MavenPathKind::Metadata => {
            serve_metadata(
                state,
                caller_ref,
                method,
                &headers,
                &clean_path,
                upstream_url,
                upstream_headers,
            )
            .await
        }
        MavenPathKind::Artifact {
            group_id,
            artifact_id,
            version,
            filename,
        } => {
            serve_artifact(
                state,
                caller_ref,
                method,
                &headers,
                &clean_path,
                upstream_url,
                upstream_headers,
                group_id,
                artifact_id,
                version,
                filename,
            )
            .await
        }
    }
}

/// Validates a Maven 2 relative path and rejects traversal, empty segments, and null bytes.
pub fn validate_maven_path(raw: &str) -> Result<String, PkgwallError> {
    let trimmed = raw.strip_prefix('/').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.ends_with('/') || contains_unsafe_chars(trimmed) {
        return Err(PkgwallError::BadRequest(format!(
            "invalid maven path: {raw}"
        )));
    }

    let mut clean_segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || contains_unsafe_chars(seg) {
            return Err(PkgwallError::BadRequest(format!(
                "invalid segment in maven path: {raw}"
            )));
        }
        let decoded = percent_decode_str(seg)
            .decode_utf8()
            .map_err(|_| PkgwallError::BadRequest(format!("non-utf8 maven path: {raw}")))?;
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded.contains('/')
            || contains_unsafe_chars(&decoded)
        {
            return Err(PkgwallError::BadRequest(format!(
                "unsafe decoded segment in maven path: {raw}"
            )));
        }
        clean_segments.push(decoded.into_owned());
    }

    Ok(clean_segments.join("/"))
}

fn contains_unsafe_chars(s: &str) -> bool {
    s.contains('\0') || s.contains('\\') || s.contains("..")
}

fn classify_maven_path(path: &str) -> Result<MavenPathKind<'_>, PkgwallError> {
    if let Some((base_path, kind)) = ChecksumKind::from_path(path) {
        if base_path.is_empty() {
            return Err(PkgwallError::BadRequest(format!(
                "invalid checksum path: {path}"
            )));
        }
        return Ok(MavenPathKind::Checksum { base_path, kind });
    }

    if path == "maven-metadata.xml" || path.ends_with("/maven-metadata.xml") {
        return Ok(MavenPathKind::Metadata);
    }

    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() < 4 {
        return Err(PkgwallError::BadRequest(format!(
            "maven artifact path must have <group>/<artifactId>/<version>/<filename>: {path}"
        )));
    }

    let n = segments.len();
    let group_id = segments[..n - 3].join(".");
    let artifact_id = segments[n - 3].to_string();
    let version = segments[n - 2].to_string();
    let filename = segments[n - 1].to_string();

    Ok(MavenPathKind::Artifact {
        group_id,
        artifact_id,
        version,
        filename,
    })
}

fn build_maven_upstream_headers(config: &PkgwallConfig, incoming: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    let maven = &config.upstreams.maven;

    if maven.username.is_some() || maven.password.is_some() {
        let user = maven.username.as_deref().unwrap_or("");
        let pass = maven.password.as_deref().unwrap_or("");
        let encoded = BASE64_STANDARD.encode(format!("{user}:{pass}"));
        if let Ok(val) = HeaderValue::from_str(&format!("Basic {encoded}")) {
            out.insert(header::AUTHORIZATION, val);
            return out;
        }
    }

    if let Some(ref token) = maven.auth_token {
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

async fn serve_checksum(
    state: ProtocolState,
    method: Method,
    clean_path: &str,
    base_path: &str,
    kind: ChecksumKind,
    upstream_url: String,
    upstream_headers: HeaderMap,
) -> Response {
    if let Ok(Some(artifact)) = state
        .metadata
        .get_artifact(Ecosystem::Maven, base_path)
        .await
    {
        if artifact.is_fresh(Utc::now()) {
            if let Ok(Some(blob_meta)) = state.storage.head(&artifact.digest).await {
                let maybe_hex = match kind {
                    ChecksumKind::Sha256 => Some(blob_meta.digest.hex().to_string()),
                    ChecksumKind::Sha1 => blob_meta.sha1,
                    ChecksumKind::Md5 => blob_meta.md5,
                    ChecksumKind::Sha512 => blob_meta.sha512,
                };
                if let Some(hex_digest) = maybe_hex {
                    let _ = state.metadata.record_hit(Ecosystem::Maven, base_path).await;
                    state
                        .telemetry
                        .record_request(Ecosystem::Maven, CacheStatus::Hit);
                    let len = hex_digest.len();
                    let body = if method == Method::HEAD {
                        Body::empty()
                    } else {
                        state.telemetry.record_bytes_served(len as u64);
                        Body::from(hex_digest)
                    };
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "text/plain")
                        .header(header::CONTENT_LENGTH, len.to_string())
                        .header(
                            HeaderName::from_static("x-pkgwall-cache"),
                            CacheStatus::Hit.as_str(),
                        )
                        .body(body)
                        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
                }
            }
        }
    }

    let is_immutable = !is_snapshot_path(base_path) && !base_path.ends_with("maven-metadata.xml");
    let pkg_name = infer_gav_from_path(base_path).unwrap_or_else(|| base_path.to_string());

    let mut req = FetchRequest::new(Ecosystem::Maven, clean_path, upstream_url, pkg_name);
    req.headers = upstream_headers;
    req.is_immutable_blob = is_immutable;
    req.metadata_ttl_secs = if is_immutable {
        None
    } else {
        Some(state.config.upstreams.maven.metadata_ttl_secs)
    };
    req.stale_while_revalidate_secs = state.config.upstreams.maven.stale_while_revalidate_secs;
    req.default_content_type = "text/plain".to_string();

    if method == Method::HEAD {
        return match state.proxy.head(req).await {
            Ok(meta) => head_response_from_meta(meta),
            Err(e) => error_response(e),
        };
    }

    match state.proxy.fetch_bytes(req, MAX_CHECKSUM_BYTES).await {
        Ok((meta, bytes)) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/plain")
            .header(header::CONTENT_LENGTH, bytes.len().to_string())
            .header(
                HeaderName::from_static("x-pkgwall-cache"),
                meta.cache_status.as_str(),
            )
            .body(Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(e) => error_response(e),
    }
}

async fn serve_metadata(
    state: ProtocolState,
    caller: Option<&RequestContext>,
    method: Method,
    headers: &HeaderMap,
    clean_path: &str,
    upstream_url: String,
    upstream_headers: HeaderMap,
) -> Response {
    let fallback_gav = infer_gav_from_metadata_path(clean_path);
    let pkg_name = fallback_gav
        .clone()
        .unwrap_or_else(|| "maven-metadata".to_string());

    let (meta, raw_xml) = if let Some((art, bytes)) =
        load_cached_artifact_bytes(&state, Ecosystem::Maven, clean_path, MAX_METADATA_BYTES).await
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
            let mut req = FetchRequest::new(Ecosystem::Maven, clean_path, upstream_url, pkg_name);
            req.headers = upstream_headers;
            req.is_immutable_blob = false;
            req.metadata_ttl_secs = Some(state.config.upstreams.maven.metadata_ttl_secs);
            req.stale_while_revalidate_secs =
                state.config.upstreams.maven.stale_while_revalidate_secs;
            req.default_content_type = "application/xml; charset=utf-8".to_string();
            match state.proxy.fetch_bytes(req, MAX_METADATA_BYTES).await {
                Ok(res) => res,
                Err(e) => return error_response(e),
            }
        }
    } else {
        let mut req = FetchRequest::new(Ecosystem::Maven, clean_path, upstream_url, pkg_name);
        req.headers = upstream_headers;
        req.is_immutable_blob = false;
        req.metadata_ttl_secs = Some(state.config.upstreams.maven.metadata_ttl_secs);
        req.stale_while_revalidate_secs = state.config.upstreams.maven.stale_while_revalidate_secs;
        req.default_content_type = "application/xml; charset=utf-8".to_string();
        match state.proxy.fetch_bytes(req, MAX_METADATA_BYTES).await {
            Ok(res) => res,
            Err(e) => return error_response(e),
        }
    };

    let policy_gen = state.firewall.policy_generation();
    let raw_digest_hex = meta
        .digest
        .as_ref()
        .map(|d| d.hex().to_string())
        .unwrap_or_else(|| BlobDigest::from_bytes(&raw_xml).hex().to_string());
    let rewrite_key = format!("maven:{clean_path}:{policy_gen}:{raw_digest_hex}");

    let (filtered_xml, etag) =
        if let Some(cached) = state.rewritten_meta_cache.get(&rewrite_key) {
            (cached.payload.clone(), cached.etag.clone())
        } else {
            let (bytes, modified) =
                match filter_maven_metadata_xml(&state, &raw_xml, fallback_gav.as_deref(), caller)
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
                    content_type: "application/xml; charset=utf-8".to_string(),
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

    let len = filtered_xml.len();
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(filtered_xml)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::ETAG, &etag)
        .header(
            HeaderName::from_static("x-pkgwall-cache"),
            meta.cache_status.as_str(),
        )
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[allow(clippy::too_many_arguments)]
async fn serve_artifact(
    state: ProtocolState,
    caller: Option<&RequestContext>,
    method: Method,
    headers: &HeaderMap,
    clean_path: &str,
    upstream_url: String,
    upstream_headers: HeaderMap,
    group_id: String,
    artifact_id: String,
    version: String,
    filename: String,
) -> Response {
    let range = match headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        Some(raw) => match ByteRange::parse_header(raw, None) {
            Ok(r) => Some(r),
            Err(e) => return error_response(e),
        },
        None => None,
    };

    let gav = format!("{group_id}:{artifact_id}");
    let mut eval_input = PackageEvaluationInput::new(Ecosystem::Maven, &gav, &version);
    apply_caller_context(&mut eval_input, caller);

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

    let is_snapshot = version.ends_with("-SNAPSHOT");
    let content_type = maven_content_type(&filename);

    let mut req = FetchRequest::new(Ecosystem::Maven, clean_path, upstream_url, &gav);
    req.version = Some(version);
    req.headers = upstream_headers;
    req.range = range;
    req.is_immutable_blob = !is_snapshot;
    req.metadata_ttl_secs = if is_snapshot {
        Some(state.config.upstreams.maven.metadata_ttl_secs)
    } else {
        None
    };
    req.stale_while_revalidate_secs = state.config.upstreams.maven.stale_while_revalidate_secs;
    req.default_content_type = content_type.to_string();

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

#[derive(Debug, Default)]
struct ParsedMavenMetadata {
    group_id: Option<String>,
    artifact_id: Option<String>,
    top_version: Option<String>,
    latest: Option<String>,
    release: Option<String>,
    versions: Vec<String>,
}

fn parse_maven_metadata(xml_bytes: &[u8]) -> Result<ParsedMavenMetadata, PkgwallError> {
    let mut reader = Reader::from_reader(xml_bytes);
    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut parsed = ParsedMavenMetadata::default();
    let mut current_text = String::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => {
                let name = e.name().as_ref().to_owned();
                stack.push(name);
                current_text.clear();
            }
            Ok(Event::Empty(_)) => {
                // Empty self-closing elements have no text content to collect.
            }
            Ok(Event::Text(e)) => {
                let text = e.xml_content(quick_xml::XmlVersion::default());
                current_text.push_str(&text);
            }
            Ok(Event::CData(e)) => {
                current_text.push_str(e.as_ref());
            }
            Ok(Event::End(_)) => {
                let val = current_text.trim().to_string();
                let path: Vec<&str> = stack.iter().map(String::as_str).collect();
                match path.as_slice() {
                    ["metadata", "groupId"] if !val.is_empty() => {
                        parsed.group_id = Some(val);
                    }
                    ["metadata", "artifactId"] if !val.is_empty() => {
                        parsed.artifact_id = Some(val);
                    }
                    ["metadata", "version"] if !val.is_empty() => {
                        parsed.top_version = Some(val);
                    }
                    ["metadata", "versioning", "latest"] if !val.is_empty() => {
                        parsed.latest = Some(val);
                    }
                    ["metadata", "versioning", "release"] if !val.is_empty() => {
                        parsed.release = Some(val);
                    }
                    ["metadata", "versioning", "versions", "version"] if !val.is_empty() => {
                        parsed.versions.push(val);
                    }
                    _ => {}
                }
                stack.pop();
                current_text.clear();
            }
            Ok(_) => {}
            Err(e) => {
                return Err(PkgwallError::Upstream {
                    status: 502,
                    message: format!("malformed maven-metadata.xml: {e}"),
                });
            }
        }
        buf.clear();
    }

    Ok(parsed)
}

async fn filter_maven_metadata_xml(
    state: &ProtocolState,
    raw_xml: &[u8],
    fallback_gav: Option<&str>,
    caller: Option<&RequestContext>,
) -> Result<(Bytes, bool), PkgwallError> {
    let parsed = parse_maven_metadata(raw_xml)?;

    let gav = match (&parsed.group_id, &parsed.artifact_id) {
        (Some(g), Some(a)) => format!("{g}:{a}"),
        _ => match fallback_gav {
            Some(g) => g.to_string(),
            None => return Ok((Bytes::copy_from_slice(raw_xml), false)),
        },
    };

    if parsed.versions.is_empty() {
        if let Some(ref snap_ver) = parsed.top_version {
            let mut input = PackageEvaluationInput::new(Ecosystem::Maven, &gav, snap_ver);
            apply_caller_context(&mut input, caller);
            let decision = state.firewall.evaluate(&input).await?;
            if decision.outcome.is_blocked() {
                return Err(PkgwallError::FirewallBlocked {
                    decision: Box::new(decision),
                });
            }
        }
        return Ok((Bytes::copy_from_slice(raw_xml), false));
    }

    let mut inputs = Vec::with_capacity(parsed.versions.len());
    for ver in &parsed.versions {
        let mut input = PackageEvaluationInput::new(Ecosystem::Maven, &gav, ver);
        apply_caller_context(&mut input, caller);
        inputs.push(input);
    }

    let decisions = state.firewall.evaluate_batch(&inputs).await?;
    let mut blocked_versions = HashSet::new();
    let mut allowed_versions = Vec::with_capacity(parsed.versions.len());

    for (ver, decision) in parsed.versions.iter().zip(decisions) {
        if decision.outcome.is_blocked() {
            blocked_versions.insert(ver.clone());
        } else {
            allowed_versions.push(ver.clone());
        }
    }

    if blocked_versions.is_empty() {
        return Ok((Bytes::copy_from_slice(raw_xml), false));
    }

    let new_latest: Option<String> = match parsed.latest.as_ref() {
        Some(orig) if !blocked_versions.contains(orig) => Some(orig.clone()),
        _ => allowed_versions.last().cloned(),
    };

    let new_release: Option<String> = match parsed.release.as_ref() {
        Some(orig) if !blocked_versions.contains(orig) => Some(orig.clone()),
        _ => allowed_versions
            .iter()
            .rev()
            .find(|v| !v.ends_with("-SNAPSHOT"))
            .cloned(),
    };

    let rewritten = rewrite_maven_metadata_xml(
        raw_xml,
        &blocked_versions,
        new_latest.as_deref(),
        new_release.as_deref(),
    )?;

    Ok((Bytes::from(rewritten), true))
}

fn rewrite_maven_metadata_xml(
    raw_xml: &[u8],
    blocked_versions: &HashSet<String>,
    new_latest: Option<&str>,
    new_release: Option<&str>,
) -> Result<Vec<u8>, PkgwallError> {
    let mut reader = Reader::from_reader(raw_xml);
    let mut writer = Writer::new(Vec::with_capacity(raw_xml.len()));
    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();

    // Buffered state when inside <version>, <latest>, or <release>
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CaptureKind {
        Version,
        Latest,
        Release,
    }
    let mut capturing: Option<(CaptureKind, String)> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => {
                let name = e.name().as_ref().to_owned();
                stack.push(name);
                let path: Vec<&str> = stack.iter().map(String::as_str).collect();
                match path.as_slice() {
                    ["metadata", "versioning", "versions", "version"] => {
                        capturing = Some((CaptureKind::Version, String::new()));
                    }
                    ["metadata", "versioning", "latest"] => {
                        capturing = Some((CaptureKind::Latest, String::new()));
                    }
                    ["metadata", "versioning", "release"] => {
                        capturing = Some((CaptureKind::Release, String::new()));
                    }
                    _ => {
                        writer
                            .write_event(Event::Start(e.into_owned()))
                            .map_err(xml_write_err)?;
                    }
                }
            }
            Ok(Event::Text(e)) => {
                if let Some((_, ref mut text_buf)) = capturing {
                    let t = e.xml_content(quick_xml::XmlVersion::default());
                    text_buf.push_str(&t);
                } else {
                    writer
                        .write_event(Event::Text(e.into_owned()))
                        .map_err(xml_write_err)?;
                }
            }
            Ok(Event::CData(e)) => {
                if let Some((_, ref mut text_buf)) = capturing {
                    text_buf.push_str(e.as_ref());
                } else {
                    writer
                        .write_event(Event::CData(e.into_owned()))
                        .map_err(xml_write_err)?;
                }
            }
            Ok(Event::End(e)) => {
                if let Some((kind, text_val)) = capturing.take() {
                    match kind {
                        CaptureKind::Version => {
                            let ver = text_val.trim();
                            if !blocked_versions.contains(ver) {
                                write_simple_tag(&mut writer, "version", ver)?;
                            }
                        }
                        CaptureKind::Latest => {
                            if let Some(val) = new_latest {
                                write_simple_tag(&mut writer, "latest", val)?;
                            }
                        }
                        CaptureKind::Release => {
                            if let Some(val) = new_release {
                                write_simple_tag(&mut writer, "release", val)?;
                            }
                        }
                    }
                } else {
                    writer
                        .write_event(Event::End(e.into_owned()))
                        .map_err(xml_write_err)?;
                }
                stack.pop();
            }
            Ok(ev) => {
                if capturing.is_none() {
                    writer.write_event(ev.into_owned()).map_err(xml_write_err)?;
                }
            }
            Err(e) => {
                return Err(PkgwallError::Upstream {
                    status: 502,
                    message: format!("malformed maven-metadata.xml: {e}"),
                });
            }
        }
        buf.clear();
    }

    Ok(writer.into_inner())
}

fn write_simple_tag(
    writer: &mut Writer<Vec<u8>>,
    tag: &str,
    value: &str,
) -> Result<(), PkgwallError> {
    writer
        .write_event(Event::Start(BytesStart::new(tag)))
        .map_err(xml_write_err)?;
    writer
        .write_event(Event::Text(BytesText::new(value)))
        .map_err(xml_write_err)?;
    writer
        .write_event(Event::End(BytesEnd::new(tag)))
        .map_err(xml_write_err)?;
    Ok(())
}

fn xml_write_err(err: std::io::Error) -> PkgwallError {
    PkgwallError::Internal(format!("failed to serialize maven-metadata.xml: {err}"))
}

fn infer_gav_from_path(path: &str) -> Option<String> {
    if path.ends_with("maven-metadata.xml") {
        return infer_gav_from_metadata_path(path);
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() >= 4 {
        let n = segments.len();
        return Some(format!(
            "{}:{}",
            segments[..n - 3].join("."),
            segments[n - 3]
        ));
    }
    None
}

fn infer_gav_from_metadata_path(path: &str) -> Option<String> {
    let segments: Vec<&str> = path.split('/').collect();
    let n = segments.len();
    if n < 3 {
        return None;
    }
    let parent = segments[n - 2];
    if parent.ends_with("-SNAPSHOT") && n >= 4 {
        Some(format!(
            "{}:{}",
            segments[..n - 3].join("."),
            segments[n - 3]
        ))
    } else {
        Some(format!("{}:{}", segments[..n - 2].join("."), parent))
    }
}

fn is_snapshot_path(path: &str) -> bool {
    let segments: Vec<&str> = path.split('/').collect();
    segments.len() >= 2 && segments[segments.len() - 2].ends_with("-SNAPSHOT")
}

pub fn maven_content_type(filename: &str) -> &'static str {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".pom") || lower.ends_with(".xml") {
        "application/xml"
    } else if lower.ends_with(".jar")
        || lower.ends_with(".aar")
        || lower.ends_with(".war")
        || lower.ends_with(".ear")
        || lower.ends_with(".ejb")
        || lower.ends_with(".klib")
    {
        "application/java-archive"
    } else if lower.ends_with(".module") {
        "application/json"
    } else if lower.ends_with(".asc") {
        "text/plain"
    } else {
        "application/octet-stream"
    }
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
    use md5::Md5;
    use pkgwall_core::{
        AdvisoryRecord, AuditEvent, AuditQuery, BlobMeta, BlobStore, ByteStream, CacheStats,
        CachedArtifact, DecisionOutcome, FirewallDecision, FirewallEvaluator, MetadataStore,
        PolicyConfig, PolicyViolation, ProxyEngine, RawUpstreamResponse, Severity, Telemetry,
        ViolationCategory, WaiverRecord,
    };
    use sha1::Sha1;
    use sha2::{Digest, Sha512};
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
        fn insert_with_all_hashes(&self, data: &[u8]) -> BlobMeta {
            let digest = BlobDigest::from_bytes(data);
            let sha1 = hex::encode(Sha1::digest(data));
            let md5 = hex::encode(Md5::digest(data));
            let sha512 = hex::encode(Sha512::digest(data));
            let meta = BlobMeta {
                digest: digest.clone(),
                size: data.len() as u64,
                sha1: Some(sha1),
                md5: Some(md5),
                sha512: Some(sha512),
                created_at: Utc::now(),
            };
            self.blobs.lock().unwrap().insert(
                digest.hex().to_string(),
                (meta.clone(), Bytes::copy_from_slice(data)),
            );
            meta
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
            Box::pin(async { Ok(vec![]) })
        }

        fn total_bytes<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<u64>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(0) })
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
            _ecosystem: Ecosystem,
            _path: &'life1 str,
        ) -> BoxFut<'async_trait, pkgwall_core::Result<bool>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(false) })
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
        recorded: Mutex<Vec<(PackageEvaluationInput, DecisionOutcome)>>,
        policy: PolicyConfig,
    }

    impl MockFirewall {
        fn block(&self, gav: &str, ver: &str, outcome: DecisionOutcome) {
            self.blocked
                .lock()
                .unwrap()
                .insert((gav.to_string(), ver.to_string()), outcome);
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
                let outcome = self
                    .blocked
                    .lock()
                    .unwrap()
                    .get(&(inp.package_name.clone(), inp.version.clone()))
                    .copied()
                    .unwrap_or(DecisionOutcome::Allow);
                let violations = if outcome.is_blocked() {
                    vec![PolicyViolation {
                        rule_id: "MAVEN-BLOCK".to_string(),
                        category: ViolationCategory::Advisory,
                        severity: Severity::Critical,
                        message: "blocked maven version".to_string(),
                        reference_url: None,
                        advisory_id: Some("CVE-2021-44228".to_string()),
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
                    id: "evt-maven-1".to_string(),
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
                    event_hash: "def".to_string(),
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

    fn build_harness(cfg: PkgwallConfig) -> TestHarness {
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
    async fn rejects_path_traversal_and_invalid_paths() {
        let h = build_harness(PkgwallConfig::default());

        for bad in [
            "/",
            "/../../etc/passwd",
            "/com/example/%2e%2e/secret.jar",
            "/com//example/1.0/a.jar",
            "/only/two",
        ] {
            let req = axum::http::Request::builder()
                .uri(bad)
                .body(Body::empty())
                .unwrap();
            let resp = h.app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "path {bad} should 400"
            );
        }
    }

    #[tokio::test]
    async fn cached_checksum_serves_hit_without_hitting_upstream_and_falls_back_on_miss() {
        let h = build_harness(PkgwallConfig::default());
        let jar_bytes = b"PK\x03\x04fake-jar-content";
        let blob_meta = h.storage.insert_with_all_hashes(jar_bytes);

        let jar_path = "com/example/my-lib/1.0.0/my-lib-1.0.0.jar";
        h.metadata
            .upsert_artifact(&CachedArtifact {
                id: "art-1".to_string(),
                ecosystem: Ecosystem::Maven,
                package_name: "com.example:my-lib".to_string(),
                version: Some("1.0.0".to_string()),
                path: jar_path.to_string(),
                digest: blob_meta.digest.clone(),
                size: jar_bytes.len() as u64,
                content_type: "application/java-archive".to_string(),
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

        for (suffix, expected) in [
            (".sha256", blob_meta.digest.hex().to_string()),
            (".sha1", blob_meta.sha1.unwrap()),
            (".md5", blob_meta.md5.unwrap()),
            (".sha512", blob_meta.sha512.unwrap()),
        ] {
            let req = axum::http::Request::builder()
                .uri(format!("/{jar_path}{suffix}"))
                .body(Body::empty())
                .unwrap();
            let resp = h.app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers().get(header::CONTENT_TYPE).unwrap(),
                "text/plain"
            );
            assert_eq!(resp.headers().get("x-pkgwall-cache").unwrap(), "HIT");
            assert_eq!(body_bytes(resp).await.as_ref(), expected.as_bytes());
        }

        // Proxy was never invoked for cached checksums!
        assert!(h.proxy.requests.lock().unwrap().is_empty());

        // Uncached artifact checksum falls back to upstream via proxy.fetch_bytes
        let uncached_sha1 =
            "https://repo1.maven.org/maven2/com/example/other/2.0.0/other-2.0.0.jar.sha1";
        h.proxy
            .insert(uncached_sha1, b"deadbeef01234567", None, CacheStatus::Miss);
        let req = axum::http::Request::builder()
            .uri("/com/example/other/2.0.0/other-2.0.0.jar.sha1")
            .body(Body::empty())
            .unwrap();
        let resp = h.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("x-pkgwall-cache").unwrap(), "MISS");
        assert_eq!(body_bytes(resp).await.as_ref(), b"deadbeef01234567");
    }

    #[tokio::test]
    async fn metadata_xml_filters_blocked_versions_and_recalculates_latest_and_release() {
        let h = build_harness(PkgwallConfig::default());
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>org.apache.logging.log4j</groupId>
  <artifactId>log4j-core</artifactId>
  <versioning>
    <latest>2.15.0-SNAPSHOT</latest>
    <release>2.14.1</release>
    <versions>
      <version>2.13.3</version>
      <version>2.14.0</version>
      <version>2.14.1</version>
      <version>2.15.0-SNAPSHOT</version>
    </versions>
    <lastUpdated>20211210000000</lastUpdated>
  </versioning>
</metadata>"#;

        h.proxy.insert(
            "https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/maven-metadata.xml",
            xml.as_bytes(),
            Some("\"upstream-meta-1\""),
            CacheStatus::Hit,
        );
        h.firewall.block(
            "org.apache.logging.log4j:log4j-core",
            "2.14.1",
            DecisionOutcome::Block,
        );
        h.firewall.block(
            "org.apache.logging.log4j:log4j-core",
            "2.15.0-SNAPSHOT",
            DecisionOutcome::Quarantine,
        );

        let req = axum::http::Request::builder()
            .uri("/org/apache/logging/log4j/log4j-core/maven-metadata.xml")
            .body(Body::empty())
            .unwrap();
        let resp = h.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/xml; charset=utf-8"
        );
        assert_eq!(resp.headers().get("x-pkgwall-cache").unwrap(), "HIT");
        let etag = resp
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let body = body_bytes(resp).await;
        let parsed = parse_maven_metadata(&body).unwrap();
        assert_eq!(parsed.group_id.as_deref(), Some("org.apache.logging.log4j"));
        assert_eq!(parsed.artifact_id.as_deref(), Some("log4j-core"));
        assert_eq!(parsed.versions, vec!["2.13.3", "2.14.0"]);
        assert_eq!(parsed.latest.as_deref(), Some("2.14.0"));
        assert_eq!(parsed.release.as_deref(), Some("2.14.0"));

        // Verify If-None-Match works on filtered metadata
        let req_304 = axum::http::Request::builder()
            .uri("/org/apache/logging/log4j/log4j-core/maven-metadata.xml")
            .header(header::IF_NONE_MATCH, &etag)
            .body(Body::empty())
            .unwrap();
        let resp_304 = h.app.clone().oneshot(req_304).await.unwrap();
        assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);
    }

    #[tokio::test]
    async fn artifact_auth_injection_content_types_snapshot_ttl_range_and_firewall_block() {
        let mut cfg = PkgwallConfig::default();
        cfg.upstreams.maven.username = Some("mvn-user".to_string());
        cfg.upstreams.maven.password = Some("mvn-pass".to_string());
        cfg.upstreams.maven.metadata_ttl_secs = 120;
        let h = build_harness(cfg);

        let jar_bytes = b"0123456789abcdef-jar";
        let pom_bytes = b"<project><modelVersion>4.0.0</modelVersion></project>";
        let snap_bytes = b"snapshot-jar-bytes";

        h.proxy.insert(
            "https://repo1.maven.org/maven2/com/acme/widget/1.0.0/widget-1.0.0.jar",
            jar_bytes,
            None,
            CacheStatus::Miss,
        );
        h.proxy.insert(
            "https://repo1.maven.org/maven2/com/acme/widget/1.0.0/widget-1.0.0.pom",
            pom_bytes,
            None,
            CacheStatus::Hit,
        );
        h.proxy.insert(
            "https://repo1.maven.org/maven2/com/acme/widget/2.0.0-SNAPSHOT/widget-2.0.0-20261128.010203-1.jar",
            snap_bytes,
            None,
            CacheStatus::Miss,
        );

        // 1. Release JAR with Range header + Basic Auth injection
        let jar_req = axum::http::Request::builder()
            .uri("/com/acme/widget/1.0.0/widget-1.0.0.jar")
            .header(header::RANGE, "bytes=0-3")
            .body(Body::empty())
            .unwrap();
        let jar_resp = h.app.clone().oneshot(jar_req).await.unwrap();
        assert_eq!(jar_resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            jar_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/java-archive"
        );
        assert_eq!(body_bytes(jar_resp).await.as_ref(), b"0123");

        // 2. Release POM Content-Type + immutable check
        let pom_req = axum::http::Request::builder()
            .uri("/com/acme/widget/1.0.0/widget-1.0.0.pom")
            .body(Body::empty())
            .unwrap();
        let pom_resp = h.app.clone().oneshot(pom_req).await.unwrap();
        assert_eq!(pom_resp.status(), StatusCode::OK);
        assert_eq!(
            pom_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/xml"
        );

        // 3. Snapshot JAR uses metadata_ttl_secs & is_immutable_blob = false
        let snap_req = axum::http::Request::builder()
            .uri("/com/acme/widget/2.0.0-SNAPSHOT/widget-2.0.0-20261128.010203-1.jar")
            .body(Body::empty())
            .unwrap();
        let snap_resp = h.app.clone().oneshot(snap_req).await.unwrap();
        assert_eq!(snap_resp.status(), StatusCode::OK);

        let reqs = h.proxy.requests.lock().unwrap().clone();
        assert_eq!(reqs.len(), 3);
        let expected_auth = format!("Basic {}", BASE64_STANDARD.encode("mvn-user:mvn-pass"));
        assert_eq!(
            reqs[0].headers.get(header::AUTHORIZATION).unwrap(),
            expected_auth.as_str()
        );
        assert!(reqs[0].is_immutable_blob);
        assert_eq!(reqs[0].metadata_ttl_secs, None);
        assert!(!reqs[2].is_immutable_blob);
        assert_eq!(reqs[2].metadata_ttl_secs, Some(120));

        // 4. Blocked artifact returns 403 FirewallBlocked & records decision
        h.firewall
            .block("com.acme:evil", "6.6.6", DecisionOutcome::Block);
        let blocked_req = axum::http::Request::builder()
            .uri("/com/acme/evil/6.6.6/evil-6.6.6.jar")
            .body(Body::empty())
            .unwrap();
        let blocked_resp = h.app.clone().oneshot(blocked_req).await.unwrap();
        assert_eq!(blocked_resp.status(), StatusCode::FORBIDDEN);
        let err_json: serde_json::Value =
            serde_json::from_slice(&body_bytes(blocked_resp).await).unwrap();
        assert_eq!(err_json["error"], "supply_chain_firewall_blocked");
        assert_eq!(err_json["package"], "com.acme:evil");
        assert_eq!(err_json["version"], "6.6.6");
        assert!(h
            .firewall
            .recorded
            .lock()
            .unwrap()
            .iter()
            .any(
                |(inp, out)| inp.package_name == "com.acme:evil" && *out == DecisionOutcome::Block
            ));
    }

    #[tokio::test]
    async fn bearer_and_client_auth_forwarding_and_head_and_content_types() {
        // Bearer auth from config
        let mut cfg = PkgwallConfig::default();
        cfg.upstreams.maven.auth_token = Some("mvn-bearer-123".to_string());
        let h = build_harness(cfg);
        h.proxy.insert(
            "https://repo1.maven.org/maven2/com/acme/app/1.0.0/app-1.0.0.module",
            b"{}",
            None,
            CacheStatus::Hit,
        );
        let req = axum::http::Request::builder()
            .method(Method::HEAD)
            .uri("/com/acme/app/1.0.0/app-1.0.0.module")
            .body(Body::empty())
            .unwrap();
        let resp = h.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert!(body_bytes(resp).await.is_empty());
        assert_eq!(
            h.proxy.requests.lock().unwrap()[0]
                .headers
                .get(header::AUTHORIZATION)
                .unwrap(),
            "Bearer mvn-bearer-123"
        );

        // Client auth forwarded when upstream auth is unset
        let h2 = build_harness(PkgwallConfig::default());
        h2.proxy.insert(
            "https://repo1.maven.org/maven2/com/acme/app/1.0.0/app-1.0.0.jar.asc",
            b"-----BEGIN PGP SIGNATURE-----",
            None,
            CacheStatus::Miss,
        );
        let req2 = axum::http::Request::builder()
            .uri("/com/acme/app/1.0.0/app-1.0.0.jar.asc")
            .header(header::AUTHORIZATION, "Bearer client-tok")
            .body(Body::empty())
            .unwrap();
        let resp2 = h2.app.clone().oneshot(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        assert_eq!(
            resp2.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain"
        );
        assert_eq!(
            h2.proxy.requests.lock().unwrap()[0]
                .headers
                .get(header::AUTHORIZATION)
                .unwrap(),
            "Bearer client-tok"
        );
    }
}
