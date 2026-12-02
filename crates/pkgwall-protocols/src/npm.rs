use crate::{
    apply_caller_context, bounded_insert, compute_etag, error_response, etag_matches,
    hosted::handle_npm_publish, load_cached_artifact_bytes, stream_fetch_response,
    CachedRewrittenMeta, NpmVersionMetaEntry, ProtocolState,
};
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use base64::Engine as _;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use percent_encoding::percent_decode_str;
use pkgwall_core::{
    ByteRange, CacheStatus, Ecosystem, FetchRequest, PackageEvaluationInput, PkgwallError,
    ProvenanceBundle, ProvenanceFormat, RequestContext,
};
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

const MAX_PACKUMENT_BYTES: usize = 64 * 1024 * 1024;
const NPM_INSTALL_ACCEPT: &str = "application/vnd.npm.install-v1+json";
const MAX_META_CACHE_ENTRIES: usize = 20_000;

fn cache_version_meta(
    state: &ProtocolState,
    package_name: &str,
    version: &str,
    meta: NpmVersionMetaEntry,
) {
    bounded_insert(
        &state.npm_version_meta,
        MAX_META_CACHE_ENTRIES,
        (package_name.to_string(), version.to_string()),
        meta,
    );
}

pub fn router() -> Router<ProtocolState> {
    Router::new()
        .route("/", get(npm_root).head(npm_root))
        .route(
            "/{*path}",
            get(handle_npm_route)
                .head(handle_npm_route)
                .put(handle_npm_put),
        )
}

pub(crate) async fn npm_root() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"registry":"pkgwall-npm"}"#,
    )
        .into_response()
}

#[derive(Debug, PartialEq, Eq)]
enum NpmRoute {
    Packument {
        package_name: String,
    },
    Tarball {
        package_name: String,
        filename: String,
        version: String,
    },
}

fn validate_package_name(raw: &str) -> std::result::Result<String, String> {
    let decoded = percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| "invalid UTF-8 in npm package name".to_string())?
        .trim_matches('/')
        .to_string();

    if decoded.is_empty() || decoded.contains('\0') || decoded.contains("..") {
        return Err(format!("invalid npm package name: {raw}"));
    }

    if decoded.starts_with('@') {
        let (scope, name) = decoded
            .split_once('/')
            .ok_or_else(|| format!("invalid scoped npm package name: {decoded}"))?;
        if scope.len() <= 1 || name.is_empty() || name.contains('/') || scope.contains('\\') {
            return Err(format!("invalid scoped npm package name: {decoded}"));
        }
    } else if decoded.contains('/') || decoded.contains('\\') {
        return Err(format!("invalid unscoped npm package name: {decoded}"));
    }

    Ok(decoded)
}

/// Extracts `(package_name, version)` from `<unscoped_name>-<version>.tgz`.
pub fn extract_version_from_tarball(package_name: &str, filename: &str) -> Option<String> {
    if !filename.ends_with(".tgz") || filename.contains('/') || filename.contains("..") {
        return None;
    }
    let stem = filename.strip_suffix(".tgz")?;
    let unscoped = package_name
        .rsplit_once('/')
        .map(|(_, n)| n)
        .unwrap_or(package_name);

    let prefix = format!("{unscoped}-");
    if let Some(ver) = stem.strip_prefix(&prefix) {
        if !ver.is_empty() {
            return Some(ver.to_string());
        }
    }

    // Fallback: locate `-<digit>` boundary if filename differs slightly from package name.
    for (idx, _) in stem.match_indices('-') {
        let candidate = &stem[idx + 1..];
        if candidate.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return Some(candidate.to_string());
        }
    }
    None
}

fn parse_npm_uri(uri_path: &str) -> std::result::Result<NpmRoute, String> {
    let trimmed = uri_path.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains("..") {
        return Err("invalid npm path".to_string());
    }

    if let Some((pkg_raw, file_raw)) = trimmed.split_once("/-/") {
        let package_name = validate_package_name(pkg_raw)?;
        let filename = percent_decode_str(file_raw.trim_end_matches('/'))
            .decode_utf8()
            .map_err(|_| "invalid UTF-8 in tarball filename".to_string())?
            .to_string();
        if filename.is_empty() || filename.contains('/') || filename.contains("..") {
            return Err(format!("invalid tarball filename: {file_raw}"));
        }
        let version = extract_version_from_tarball(&package_name, &filename)
            .ok_or_else(|| format!("cannot extract version from tarball filename: {filename}"))?;
        return Ok(NpmRoute::Tarball {
            package_name,
            filename,
            version,
        });
    }

    let package_name = validate_package_name(trimmed)?;
    Ok(NpmRoute::Packument { package_name })
}

fn apply_npm_upstream_auth(
    req_headers: &mut HeaderMap,
    client_headers: &HeaderMap,
    state: &ProtocolState,
) {
    let cfg = &state.config.upstreams.npm;
    if let (Some(user), Some(pass)) = (&cfg.username, &cfg.password) {
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        if let Ok(val) = HeaderValue::from_str(&format!("Basic {encoded}")) {
            req_headers.insert(header::AUTHORIZATION, val);
        }
    } else if let Some(ref token) = cfg.auth_token {
        if let Ok(val) = HeaderValue::from_str(&format!("Bearer {token}")) {
            req_headers.insert(header::AUTHORIZATION, val);
        }
    } else if let Some(auth) = client_headers.get(header::AUTHORIZATION) {
        req_headers.insert(header::AUTHORIZATION, auth.clone());
    }
}

fn wants_abbreviated_metadata(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| s.contains(NPM_INSTALL_ACCEPT))
}

async fn handle_npm_route(
    State(state): State<ProtocolState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    ctx: Option<axum::Extension<RequestContext>>,
) -> Response {
    let route = match parse_npm_uri(uri.path()) {
        Ok(r) => r,
        Err(msg) => return error_response(PkgwallError::BadRequest(msg)),
    };
    let caller = ctx.as_ref().map(|axum::Extension(c)| c);

    match route {
        NpmRoute::Packument { package_name } => {
            handle_packument(&state, method, &package_name, &headers, caller).await
        }
        NpmRoute::Tarball {
            package_name,
            filename,
            version,
        } => {
            handle_tarball(
                &state,
                method,
                &package_name,
                &filename,
                &version,
                &headers,
                caller,
            )
            .await
        }
    }
}

async fn handle_npm_put(
    State(state): State<ProtocolState>,
    uri: Uri,
    ctx: Option<axum::Extension<RequestContext>>,
    body: Body,
) -> Response {
    let trimmed = uri.path().trim_start_matches('/');
    let package_name = match validate_package_name(trimmed) {
        Ok(n) => n,
        Err(msg) => return error_response(PkgwallError::BadRequest(msg)),
    };
    let caller = ctx.as_ref().map(|axum::Extension(c)| c);
    handle_npm_publish(&state, &package_name, body, caller).await
}

fn extract_license(ver_obj: &Map<String, Value>) -> Option<String> {
    match ver_obj.get("license") {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(Value::Object(obj)) => obj
            .get("type")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        Some(Value::Array(arr)) => {
            let parts: Vec<String> = arr
                .iter()
                .filter_map(|item| match item {
                    Value::String(s) => Some(s.trim().to_string()),
                    Value::Object(o) => o
                        .get("type")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_string()),
                    _ => None,
                })
                .filter(|s| !s.is_empty())
                .collect();
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(" OR "))
            }
        }
        _ => None,
    }
}

fn extract_provenance(ver_obj: &Map<String, Value>) -> Option<ProvenanceBundle> {
    let attestations = ver_obj.get("dist")?.get("attestations")?;
    if attestations.is_null() {
        return None;
    }
    Some(ProvenanceBundle {
        format: ProvenanceFormat::NpmAttestation,
        payload: Vec::new(),
        signature: Vec::new(),
        public_key_pem: None,
        cert_pem: None,
        rekor_log_id: None,
        raw_json: Some(attestations.to_string()),
    })
}

fn tarball_filename_from_url(tarball_url: &str, package_name: &str, version: &str) -> String {
    if let Some(last) = tarball_url
        .split('?')
        .next()
        .unwrap_or(tarball_url)
        .rsplit('/')
        .next()
    {
        if !last.is_empty() {
            return last.to_string();
        }
    }
    let unscoped = package_name
        .rsplit_once('/')
        .map(|(_, n)| n)
        .unwrap_or(package_name);
    format!("{unscoped}-{version}.tgz")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NpmSemver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreId {
    Num(u64),
    Alpha(String),
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Num(a), Self::Num(b)) => a.cmp(b),
            (Self::Num(_), Self::Alpha(_)) => Ordering::Less,
            (Self::Alpha(_), Self::Num(_)) => Ordering::Greater,
            (Self::Alpha(a), Self::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for NpmSemver {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for NpmSemver {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_npm_semver(raw: &str) -> Option<NpmSemver> {
    let stripped = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let no_build = stripped.split('+').next()?;
    let (core, pre_str) = match no_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (no_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let pre = match pre_str {
        Some(p) if !p.is_empty() => p
            .split('.')
            .map(|id| match id.parse::<u64>() {
                Ok(n) => PreId::Num(n),
                Err(_) => PreId::Alpha(id.to_string()),
            })
            .collect(),
        _ => Vec::new(),
    };
    Some(NpmSemver {
        major,
        minor,
        patch,
        pre,
    })
}

fn pick_highest_allowed_version(allowed: &HashSet<String>) -> Option<String> {
    let mut parsed: Vec<(Option<NpmSemver>, &String)> =
        allowed.iter().map(|v| (parse_npm_semver(v), v)).collect();

    // Prefer highest stable release if any exist.
    let best_stable = parsed
        .iter()
        .filter_map(|(sv, raw)| sv.as_ref().filter(|s| s.pre.is_empty()).map(|s| (s, *raw)))
        .max_by(|(a, _), (b, _)| a.cmp(b))
        .map(|(_, raw)| raw.clone());
    if best_stable.is_some() {
        return best_stable;
    }

    parsed.sort_by(|(a_sv, a_raw), (b_sv, b_raw)| match (a_sv, b_sv) {
        (Some(a), Some(b)) => a.cmp(b),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => a_raw.cmp(b_raw),
    });
    parsed.pop().map(|(_, raw)| raw.clone())
}

async fn handle_packument(
    state: &ProtocolState,
    method: Method,
    package_name: &str,
    headers: &HeaderMap,
    caller: Option<&RequestContext>,
) -> Response {
    let upstream_base = state.config.upstreams.npm.url.trim_end_matches('/');
    let upstream_url = format!("{upstream_base}/{package_name}");
    let abbreviated = wants_abbreviated_metadata(headers);
    let cache_path = if abbreviated {
        format!("npm/{package_name}/packument.install-v1.json")
    } else {
        format!("npm/{package_name}/packument.json")
    };

    // Serve hosted immutable local packument directly if present without expiration.
    let (cache_status, upstream_digest, body_bytes, upstream_ct) = if let Some((art, bytes)) =
        load_cached_artifact_bytes(state, Ecosystem::Npm, &cache_path, MAX_PACKUMENT_BYTES).await
    {
        if art.expires_at.is_none() {
            (
                CacheStatus::Hit,
                Some(art.digest.hex().to_string()),
                bytes,
                art.content_type,
            )
        } else {
            let mut req =
                FetchRequest::new(Ecosystem::Npm, &cache_path, &upstream_url, package_name);
            req.metadata_ttl_secs = Some(state.config.upstreams.npm.metadata_ttl_secs);
            req.stale_while_revalidate_secs =
                state.config.upstreams.npm.stale_while_revalidate_secs;
            req.is_immutable_blob = false;
            req.default_content_type = if abbreviated {
                NPM_INSTALL_ACCEPT.to_string()
            } else {
                "application/json".to_string()
            };
            if abbreviated {
                req.headers
                    .insert(header::ACCEPT, HeaderValue::from_static(NPM_INSTALL_ACCEPT));
            } else if let Some(accept) = headers.get(header::ACCEPT) {
                req.headers.insert(header::ACCEPT, accept.clone());
            } else {
                req.headers
                    .insert(header::ACCEPT, HeaderValue::from_static("application/json"));
            }
            apply_npm_upstream_auth(&mut req.headers, headers, state);
            let (meta, b) = match state.proxy.fetch_bytes(req, MAX_PACKUMENT_BYTES).await {
                Ok(res) => res,
                Err(e) => return error_response(e),
            };
            (
                meta.cache_status,
                meta.digest.map(|d| d.hex().to_string()),
                b,
                meta.content_type,
            )
        }
    } else {
        let mut req = FetchRequest::new(Ecosystem::Npm, &cache_path, &upstream_url, package_name);
        req.metadata_ttl_secs = Some(state.config.upstreams.npm.metadata_ttl_secs);
        req.stale_while_revalidate_secs = state.config.upstreams.npm.stale_while_revalidate_secs;
        req.is_immutable_blob = false;
        req.default_content_type = if abbreviated {
            NPM_INSTALL_ACCEPT.to_string()
        } else {
            "application/json".to_string()
        };
        if abbreviated {
            req.headers
                .insert(header::ACCEPT, HeaderValue::from_static(NPM_INSTALL_ACCEPT));
        } else if let Some(accept) = headers.get(header::ACCEPT) {
            req.headers.insert(header::ACCEPT, accept.clone());
        } else {
            req.headers
                .insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        }
        apply_npm_upstream_auth(&mut req.headers, headers, state);
        let (meta, b) = match state.proxy.fetch_bytes(req, MAX_PACKUMENT_BYTES).await {
            Ok(res) => res,
            Err(e) => return error_response(e),
        };
        (
            meta.cache_status,
            meta.digest.map(|d| d.hex().to_string()),
            b,
            meta.content_type,
        )
    };

    let base_url = state.base_url(headers);
    let content_type = if abbreviated {
        NPM_INSTALL_ACCEPT.to_string()
    } else if upstream_ct.is_empty() {
        "application/json".to_string()
    } else {
        upstream_ct
    };

    let raw_hash = upstream_digest.unwrap_or_else(|| {
        pkgwall_core::BlobDigest::from_bytes(&body_bytes)
            .hex()
            .to_string()
    });
    let policy_gen = state.firewall.policy_generation();
    let policy = state.firewall.policy();
    // Skip rewritten cache when quarantine is enabled (time-sensitive age) or waivers/advisories exist
    let can_use_rewritten_cache = !policy.quarantine.enabled
        && state.metadata.advisory_count().await.unwrap_or(0) == 0
        && state
            .metadata
            .list_waivers(false)
            .await
            .map(|w| w.is_empty())
            .unwrap_or(false);
    let rewritten_key = format!("{cache_path}|{raw_hash}|{policy_gen}|{base_url}|{abbreviated}");

    if can_use_rewritten_cache {
        if let Some(cached) = state.rewritten_meta_cache.get(&rewritten_key) {
            if let Some(inm) = headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
            {
                if etag_matches(inm, &cached.etag) {
                    return Response::builder()
                        .status(StatusCode::NOT_MODIFIED)
                        .header(header::ETAG, &cached.etag)
                        .header(
                            HeaderName::from_static("x-pkgwall-cache"),
                            cache_status.as_str(),
                        )
                        .body(Body::empty())
                        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
                }
            }
            let len = cached.payload.len();
            let body = if method == Method::HEAD {
                Body::empty()
            } else {
                Body::from(cached.payload.clone())
            };
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, &cached.content_type)
                .header(header::CONTENT_LENGTH, len.to_string())
                .header(header::ETAG, &cached.etag)
                .header(
                    HeaderName::from_static("x-pkgwall-cache"),
                    cache_status.as_str(),
                )
                .body(body)
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
    }

    let mut doc: Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(e) => {
            return error_response(PkgwallError::Upstream {
                status: 502,
                message: format!("invalid npm packument JSON: {e}"),
            });
        }
    };

    let time_map: HashMap<String, DateTime<Utc>> = doc
        .get("time")
        .and_then(|t| t.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| {
                    v.as_str()
                        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                        .map(|dt| (k.clone(), dt.with_timezone(&Utc)))
                })
                .collect()
        })
        .unwrap_or_default();

    let mut allowed_versions = HashSet::new();
    let mut blocked_versions = HashSet::new();

    if let Some(versions_obj) = doc.get_mut("versions").and_then(|v| v.as_object_mut()) {
        let keys: Vec<String> = versions_obj.keys().cloned().collect();
        let mut eval_inputs = Vec::with_capacity(keys.len());
        let mut eval_keys = Vec::with_capacity(keys.len());

        for ver in &keys {
            let Some(ver_obj) = versions_obj.get(ver).and_then(|v| v.as_object()) else {
                continue;
            };
            let mut eval_input = PackageEvaluationInput::new(Ecosystem::Npm, package_name, ver);
            eval_input.published_at = time_map.get(ver).copied();
            eval_input.license = extract_license(ver_obj);
            eval_input.provenance_bundle = extract_provenance(ver_obj);
            apply_caller_context(&mut eval_input, caller);

            cache_version_meta(
                state,
                package_name,
                ver,
                NpmVersionMetaEntry {
                    published_at: eval_input.published_at,
                    license: eval_input.license.clone(),
                    provenance_bundle: eval_input.provenance_bundle.clone(),
                },
            );

            eval_keys.push(ver.clone());
            eval_inputs.push(eval_input);
        }

        let decisions = match state.firewall.evaluate_batch(&eval_inputs).await {
            Ok(d) => d,
            Err(e) => return error_response(e),
        };

        for (ver, decision) in eval_keys.into_iter().zip(decisions) {
            if decision.outcome.is_blocked() {
                versions_obj.remove(&ver);
                blocked_versions.insert(ver);
                continue;
            }
            allowed_versions.insert(ver.clone());
            if let Some(ver_obj) = versions_obj.get_mut(&ver).and_then(|v| v.as_object_mut()) {
                if let Some(dist_obj) = ver_obj.get_mut("dist").and_then(|d| d.as_object_mut()) {
                    let orig_tarball = dist_obj
                        .get("tarball")
                        .and_then(|t| t.as_str())
                        .unwrap_or("");
                    let filename = tarball_filename_from_url(orig_tarball, package_name, &ver);
                    let rewritten = format!("{base_url}/npm/{package_name}/-/{filename}");
                    dist_obj.insert("tarball".to_string(), Value::String(rewritten));
                }
            }
        }
    }

    let highest_allowed = pick_highest_allowed_version(&allowed_versions);
    if let Some(dist_tags) = doc.get_mut("dist-tags").and_then(|d| d.as_object_mut()) {
        let tag_keys: Vec<String> = dist_tags.keys().cloned().collect();
        for tag in tag_keys {
            let target = dist_tags
                .get(&tag)
                .and_then(|v| v.as_str())
                .map(str::to_string);
            if let Some(target_ver) = target {
                if !allowed_versions.contains(&target_ver)
                    && (blocked_versions.contains(&target_ver) || !allowed_versions.is_empty())
                {
                    if let Some(ref replacement) = highest_allowed {
                        dist_tags.insert(tag, Value::String(replacement.clone()));
                    } else {
                        dist_tags.remove(&tag);
                    }
                }
            }
        }
    }

    let serialized = match serde_json::to_vec(&doc) {
        Ok(b) => Bytes::from(b),
        Err(e) => return error_response(PkgwallError::Internal(e.to_string())),
    };
    let etag = compute_etag(&serialized);

    if can_use_rewritten_cache {
        state.cache_rewritten_meta(
            rewritten_key,
            CachedRewrittenMeta {
                payload: serialized.clone(),
                content_type: content_type.clone(),
                etag: etag.clone(),
            },
        );
    }

    if let Some(inm) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        if etag_matches(inm, &etag) {
            return Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(header::ETAG, &etag)
                .header(
                    HeaderName::from_static("x-pkgwall-cache"),
                    cache_status.as_str(),
                )
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
    }

    let len = serialized.len();
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(serialized)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::ETAG, &etag)
        .header(
            HeaderName::from_static("x-pkgwall-cache"),
            cache_status.as_str(),
        )
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn lookup_npm_version_meta(
    state: &ProtocolState,
    package_name: &str,
    version: &str,
    client_headers: &HeaderMap,
) -> NpmVersionMetaEntry {
    if let Some(entry) = state
        .npm_version_meta
        .get(&(package_name.to_string(), version.to_string()))
    {
        return entry.value().clone();
    }

    // Fallback 1: check cached packument in CAS.
    for cache_path in [
        format!("npm/{package_name}/packument.json"),
        format!("npm/{package_name}/packument.install-v1.json"),
    ] {
        if let Ok(Some(artifact)) = state
            .metadata
            .get_artifact(Ecosystem::Npm, &cache_path)
            .await
        {
            if let Ok((_, mut stream)) = state.storage.get_stream(&artifact.digest, None).await {
                let mut buf = Vec::with_capacity(artifact.size.min(1024 * 1024) as usize);
                let mut ok = true;
                while let Some(chunk_res) = stream.next().await {
                    match chunk_res {
                        Ok(chunk) if buf.len() + chunk.len() <= MAX_PACKUMENT_BYTES => {
                            buf.extend_from_slice(&chunk);
                        }
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    if let Some(meta) =
                        extract_version_meta_from_packument(state, &buf, package_name, version)
                    {
                        return meta;
                    }
                }
            }
        }
    }

    // Fallback 2: if quarantine is enabled and we're online, best-effort fetch full packument.
    if state.firewall.policy().quarantine.enabled && !state.proxy.is_airgapped() {
        let upstream_base = state.config.upstreams.npm.url.trim_end_matches('/');
        let upstream_url = format!("{upstream_base}/{package_name}");
        let mut req = FetchRequest::new(
            Ecosystem::Npm,
            format!("npm/{package_name}/packument.json"),
            upstream_url,
            package_name,
        );
        req.metadata_ttl_secs = Some(state.config.upstreams.npm.metadata_ttl_secs);
        req.stale_while_revalidate_secs = state.config.upstreams.npm.stale_while_revalidate_secs;
        req.is_immutable_blob = false;
        req.default_content_type = "application/json".to_string();
        req.headers
            .insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        apply_npm_upstream_auth(&mut req.headers, client_headers, state);
        if let Ok((_, body_bytes)) = state.proxy.fetch_bytes(req, MAX_PACKUMENT_BYTES).await {
            if let Some(meta) =
                extract_version_meta_from_packument(state, &body_bytes, package_name, version)
            {
                return meta;
            }
        }
    }

    NpmVersionMetaEntry::default()
}

fn extract_version_meta_from_packument(
    state: &ProtocolState,
    bytes: &[u8],
    package_name: &str,
    target_version: &str,
) -> Option<NpmVersionMetaEntry> {
    let doc: Value = serde_json::from_slice(bytes).ok()?;
    let published_at = doc
        .get("time")
        .and_then(|t| t.get(target_version))
        .and_then(|v| v.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));

    let ver_obj = doc
        .get("versions")
        .and_then(|v| v.get(target_version))
        .and_then(|v| v.as_object());
    let license = ver_obj.and_then(extract_license);
    let provenance_bundle = ver_obj.and_then(extract_provenance);

    let meta = NpmVersionMetaEntry {
        published_at,
        license,
        provenance_bundle,
    };
    cache_version_meta(state, package_name, target_version, meta.clone());
    Some(meta)
}

async fn handle_tarball(
    state: &ProtocolState,
    method: Method,
    package_name: &str,
    filename: &str,
    version: &str,
    headers: &HeaderMap,
    caller: Option<&RequestContext>,
) -> Response {
    let ver_meta = lookup_npm_version_meta(state, package_name, version, headers).await;
    let mut eval_input = PackageEvaluationInput::new(Ecosystem::Npm, package_name, version);
    eval_input.published_at = ver_meta.published_at;
    eval_input.license = ver_meta.license;
    eval_input.provenance_bundle = ver_meta.provenance_bundle;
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

    let upstream_base = state.config.upstreams.npm.url.trim_end_matches('/');
    let upstream_url = format!("{upstream_base}/{package_name}/-/{filename}");
    let cache_path = format!("npm/{package_name}/-/{filename}");

    let range = match headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        Some(raw) => match ByteRange::parse_header(raw, None) {
            Ok(r) => Some(r),
            Err(e) => return error_response(e),
        },
        None => None,
    };

    let mut req = FetchRequest::new(Ecosystem::Npm, cache_path, upstream_url, package_name);
    req.version = Some(version.to_string());
    req.is_immutable_blob = true;
    req.metadata_ttl_secs = None;
    req.range = range;
    req.default_content_type = "application/gzip".to_string();
    apply_npm_upstream_auth(&mut req.headers, headers, state);

    if method == Method::HEAD {
        match state.proxy.head(req).await {
            Ok(meta) => {
                let mut builder = Response::builder()
                    .status(StatusCode::from_u16(meta.status).unwrap_or(StatusCode::OK))
                    .header(header::CONTENT_TYPE, &meta.content_type)
                    .header(header::ACCEPT_RANGES, "bytes")
                    .header(
                        HeaderName::from_static("x-pkgwall-cache"),
                        meta.cache_status.as_str(),
                    );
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
                return builder
                    .body(Body::empty())
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }
            Err(e) => return error_response(e),
        }
    }

    match state.proxy.fetch_stream(req).await {
        Ok(resp) => stream_fetch_response(resp),
        Err(e) => error_response(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::Request;
    use bytes::Bytes;
    use futures_util::stream;
    use pkgwall_core::{
        AdvisoryRecord, AuditEvent, AuditQuery, BlobDigest, BlobMeta, BlobStore, ByteStream,
        CacheStats, CacheStatus, CachedArtifact, DecisionOutcome, FetchResponse, FetchResponseMeta,
        FirewallDecision, FirewallEvaluator, MetadataStore, PkgwallConfig, PolicyConfig,
        PolicyViolation, ProxyEngine, RawUpstreamResponse, Result as CoreResult, Severity,
        Telemetry, ViolationCategory, WaiverRecord,
    };
    use std::future::Future;
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt;

    struct MockBlobStore;

    impl BlobStore for MockBlobStore {
        fn exists<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _digest: &'life1 BlobDigest,
        ) -> Pin<Box<dyn Future<Output = CoreResult<bool>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(false) })
        }
        fn head<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _digest: &'life1 BlobDigest,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Option<BlobMeta>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(None) })
        }
        fn get_stream<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _digest: &'life1 BlobDigest,
            _range: Option<ByteRange>,
        ) -> Pin<Box<dyn Future<Output = CoreResult<(BlobMeta, ByteStream)>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(PkgwallError::NotFound("unused".into())) })
        }
        fn put_stream<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _stream: ByteStream,
            _expected_digest: Option<&'life1 BlobDigest>,
        ) -> Pin<Box<dyn Future<Output = CoreResult<BlobMeta>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(PkgwallError::Internal("unused".into())) })
        }
        fn commit_temp_file<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _temp_path: &'life1 Path,
            _expected_digest: Option<&'life2 BlobDigest>,
        ) -> Pin<Box<dyn Future<Output = CoreResult<BlobMeta>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(PkgwallError::Internal("unused".into())) })
        }
        fn delete<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _digest: &'life1 BlobDigest,
        ) -> Pin<Box<dyn Future<Output = CoreResult<bool>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(false) })
        }
        fn list_digests<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Vec<BlobMeta>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn total_bytes<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = CoreResult<u64>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(0) })
        }
        fn temp_dir(&self) -> PathBuf {
            std::env::temp_dir()
        }
    }

    struct MockMetadataStore;

    impl MetadataStore for MockMetadataStore {
        fn get_artifact<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _ecosystem: Ecosystem,
            _path: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Option<CachedArtifact>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(None) })
        }
        fn upsert_artifact<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _artifact: &'life1 CachedArtifact,
        ) -> Pin<Box<dyn Future<Output = CoreResult<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(()) })
        }
        fn record_hit<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _ecosystem: Ecosystem,
            _path: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = CoreResult<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(()) })
        }
        fn delete_artifact<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _ecosystem: Ecosystem,
            _path: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = CoreResult<bool>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(false) })
        }
        fn list_artifacts<'life0, 'async_trait>(
            &'life0 self,
            _ecosystem: Option<Ecosystem>,
            _limit: usize,
            _offset: usize,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Vec<CachedArtifact>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn list_lru_artifacts<'life0, 'async_trait>(
            &'life0 self,
            _limit: usize,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Vec<CachedArtifact>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn upsert_advisories<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _advisories: &'life1 [AdvisoryRecord],
        ) -> Pin<Box<dyn Future<Output = CoreResult<usize>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(0) })
        }
        fn find_advisories<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _ecosystem: Ecosystem,
            _package_name: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Vec<AdvisoryRecord>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn advisory_count<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = CoreResult<u64>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(0) })
        }
        fn create_waiver<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _waiver: &'life1 WaiverRecord,
        ) -> Pin<Box<dyn Future<Output = CoreResult<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(()) })
        }
        fn list_waivers<'life0, 'async_trait>(
            &'life0 self,
            _include_revoked: bool,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Vec<WaiverRecord>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn find_matching_waiver<'life0, 'life1, 'life2, 'life3, 'async_trait>(
            &'life0 self,
            _ecosystem: Ecosystem,
            _package_name: &'life1 str,
            _version: &'life2 str,
            _rule_id: Option<&'life3 str>,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Option<WaiverRecord>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(None) })
        }
        fn revoke_waiver<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _id: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = CoreResult<bool>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(false) })
        }
        fn append_audit_event<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _event: &'life1 AuditEvent,
        ) -> Pin<Box<dyn Future<Output = CoreResult<i64>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(1) })
        }
        fn last_audit_hash<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = CoreResult<String>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(AuditEvent::GENESIS_HASH.to_string()) })
        }
        fn query_audit_events<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _query: &'life1 AuditQuery,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Vec<AuditEvent>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn all_audit_events_ordered<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Vec<AuditEvent>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn stats<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = CoreResult<CacheStats>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(CacheStats::default()) })
        }
        fn health_check<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = CoreResult<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(()) })
        }
    }

    struct MockFirewall {
        policy: PolicyConfig,
        blocked: HashSet<(String, String)>,
        seen_inputs: Mutex<Vec<PackageEvaluationInput>>,
    }

    impl MockFirewall {
        fn new(blocked: Vec<(&str, &str)>) -> Self {
            Self {
                policy: PolicyConfig::default(),
                blocked: blocked
                    .into_iter()
                    .map(|(p, v)| (p.to_string(), v.to_string()))
                    .collect(),
                seen_inputs: Mutex::new(Vec::new()),
            }
        }
    }

    impl FirewallEvaluator for MockFirewall {
        fn evaluate<'life0, 'life1, 'async_trait>(
            &'life0 self,
            input: &'life1 PackageEvaluationInput,
        ) -> Pin<Box<dyn Future<Output = CoreResult<FirewallDecision>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.seen_inputs.lock().unwrap().push(input.clone());
                if self
                    .blocked
                    .contains(&(input.package_name.clone(), input.version.clone()))
                    || input.license.as_deref() == Some("GPL-3.0-only")
                {
                    Ok(FirewallDecision {
                        outcome: DecisionOutcome::Quarantine,
                        ecosystem: input.ecosystem,
                        package_name: input.package_name.clone(),
                        version: input.version.clone(),
                        violations: vec![PolicyViolation {
                            rule_id: "quarantine.cooldown".to_string(),
                            category: ViolationCategory::Quarantine,
                            severity: Severity::High,
                            message: "version in cooldown or denied".to_string(),
                            reference_url: None,
                            advisory_id: None,
                        }],
                        waiver_id: None,
                        evaluated_at: Utc::now(),
                    })
                } else {
                    Ok(FirewallDecision::allow(
                        input.ecosystem,
                        input.package_name.clone(),
                        input.version.clone(),
                    ))
                }
            })
        }

        fn record_decision<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            input: &'life1 PackageEvaluationInput,
            decision: &'life2 FirewallDecision,
        ) -> Pin<Box<dyn Future<Output = CoreResult<AuditEvent>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                Ok(AuditEvent {
                    seq: 1,
                    id: "evt-1".to_string(),
                    timestamp: Utc::now(),
                    ecosystem: decision.ecosystem,
                    package_name: decision.package_name.clone(),
                    version: Some(decision.version.clone()),
                    action: "pull".to_string(),
                    outcome: decision.outcome,
                    rule_ids: vec![],
                    reason: decision.summary(),
                    actor: None,
                    client_ip: None,
                    waiver_id: None,
                    digest: input.digest.clone(),
                    prev_hash: AuditEvent::GENESIS_HASH.to_string(),
                    event_hash: "abc".to_string(),
                })
            })
        }

        fn policy(&self) -> Arc<PolicyConfig> {
            Arc::new(self.policy.clone())
        }
    }

    struct MockProxy {
        responses: Mutex<HashMap<String, (String, Bytes)>>,
        requests: Mutex<Vec<FetchRequest>>,
    }

    impl MockProxy {
        fn new() -> Self {
            Self {
                responses: Mutex::new(HashMap::new()),
                requests: Mutex::new(Vec::new()),
            }
        }
    }

    impl ProxyEngine for MockProxy {
        fn fetch_stream<'life0, 'async_trait>(
            &'life0 self,
            req: FetchRequest,
        ) -> Pin<Box<dyn Future<Output = CoreResult<FetchResponse>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.requests.lock().unwrap().push(req.clone());
                let (ct, bytes) = self
                    .responses
                    .lock()
                    .unwrap()
                    .get(&req.upstream_url)
                    .cloned()
                    .ok_or_else(|| PkgwallError::NotFound(req.upstream_url.clone()))?;
                let len = bytes.len() as u64;
                let digest = BlobDigest::from_bytes(&bytes);
                let s: ByteStream = Box::pin(stream::iter(vec![Ok(bytes)]));
                Ok(FetchResponse {
                    meta: FetchResponseMeta {
                        status: 200,
                        content_type: ct,
                        content_length: Some(len),
                        total_size: Some(len),
                        range_resolved: None,
                        etag: Some("\"etag-1\"".to_string()),
                        digest: Some(digest),
                        cache_status: CacheStatus::Miss,
                        extra_headers: HeaderMap::new(),
                    },
                    body: s,
                })
            })
        }

        fn fetch_bytes<'life0, 'async_trait>(
            &'life0 self,
            req: FetchRequest,
            _max_bytes: usize,
        ) -> Pin<
            Box<dyn Future<Output = CoreResult<(FetchResponseMeta, Bytes)>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.requests.lock().unwrap().push(req.clone());
                let (ct, bytes) = self
                    .responses
                    .lock()
                    .unwrap()
                    .get(&req.upstream_url)
                    .cloned()
                    .ok_or_else(|| PkgwallError::NotFound(req.upstream_url.clone()))?;
                Ok((
                    FetchResponseMeta {
                        status: 200,
                        content_type: ct,
                        content_length: Some(bytes.len() as u64),
                        total_size: Some(bytes.len() as u64),
                        range_resolved: None,
                        etag: Some("\"pack-etag\"".to_string()),
                        digest: None,
                        cache_status: CacheStatus::Miss,
                        extra_headers: HeaderMap::new(),
                    },
                    bytes,
                ))
            })
        }

        fn head<'life0, 'async_trait>(
            &'life0 self,
            req: FetchRequest,
        ) -> Pin<Box<dyn Future<Output = CoreResult<FetchResponseMeta>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.requests.lock().unwrap().push(req.clone());
                let (ct, bytes) = self
                    .responses
                    .lock()
                    .unwrap()
                    .get(&req.upstream_url)
                    .cloned()
                    .ok_or_else(|| PkgwallError::NotFound(req.upstream_url.clone()))?;
                Ok(FetchResponseMeta {
                    status: 200,
                    content_type: ct,
                    content_length: Some(bytes.len() as u64),
                    total_size: Some(bytes.len() as u64),
                    range_resolved: None,
                    etag: None,
                    digest: None,
                    cache_status: CacheStatus::Hit,
                    extra_headers: HeaderMap::new(),
                })
            })
        }

        fn upstream_request_raw<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _method: Method,
            _url: &'life1 str,
            _headers: HeaderMap,
        ) -> Pin<Box<dyn Future<Output = CoreResult<RawUpstreamResponse>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(PkgwallError::Internal("unused".into())) })
        }

        fn is_airgapped(&self) -> bool {
            false
        }
    }

    fn test_state(
        cfg: PkgwallConfig,
        proxy: Arc<MockProxy>,
        fw: Arc<MockFirewall>,
    ) -> ProtocolState {
        ProtocolState::new(
            Arc::new(cfg),
            Arc::new(MockBlobStore),
            Arc::new(MockMetadataStore),
            proxy,
            fw,
            Arc::new(Telemetry::new()),
        )
    }

    #[test]
    fn test_parse_npm_uri_variants_and_tarball_versions() {
        assert_eq!(
            parse_npm_uri("/lodash").unwrap(),
            NpmRoute::Packument {
                package_name: "lodash".into()
            }
        );
        assert_eq!(
            parse_npm_uri("/@scope/my-pkg").unwrap(),
            NpmRoute::Packument {
                package_name: "@scope/my-pkg".into()
            }
        );
        assert_eq!(
            parse_npm_uri("/@scope%2fmy-pkg").unwrap(),
            NpmRoute::Packument {
                package_name: "@scope/my-pkg".into()
            }
        );
        assert_eq!(
            parse_npm_uri("/@scope%2Fmy-pkg").unwrap(),
            NpmRoute::Packument {
                package_name: "@scope/my-pkg".into()
            }
        );
        assert_eq!(
            parse_npm_uri("/@scope%2fmy-pkg/-/my-pkg-1.2.3-beta.1.tgz").unwrap(),
            NpmRoute::Tarball {
                package_name: "@scope/my-pkg".into(),
                filename: "my-pkg-1.2.3-beta.1.tgz".into(),
                version: "1.2.3-beta.1".into()
            }
        );
        assert!(parse_npm_uri("/@scope").is_err());
        assert!(parse_npm_uri("/a/b/c").is_err());
    }

    #[tokio::test]
    async fn test_packument_filters_blocked_updates_dist_tags_and_rewrites_tarballs() {
        let mut cfg = PkgwallConfig::default();
        cfg.server.public_url = Some("https://pkgwall.internal".to_string());
        cfg.upstreams.npm.auth_token = Some("npm-secret".to_string());

        let packument = serde_json::json!({
            "_id": "@acme/widget",
            "name": "@acme/widget",
            "dist-tags": {
                "latest": "2.0.0",
                "next": "2.0.0"
            },
            "time": {
                "1.0.0": "2024-01-01T00:00:00Z",
                "1.5.0": "2025-01-01T00:00:00Z",
                "2.0.0": "2026-11-28T20:00:00Z"
            },
            "versions": {
                "1.0.0": {
                    "name": "@acme/widget",
                    "version": "1.0.0",
                    "license": "MIT",
                    "dist": {
                        "integrity": "sha512-aaa",
                        "shasum": "111",
                        "tarball": "https://registry.npmjs.org/@acme/widget/-/widget-1.0.0.tgz"
                    }
                },
                "1.5.0": {
                    "name": "@acme/widget",
                    "version": "1.5.0",
                    "license": { "type": "Apache-2.0" },
                    "dist": {
                        "integrity": "sha512-bbb",
                        "shasum": "222",
                        "attestations": { "url": "https://registry.npmjs.org/-/npm/v1/attestations/@acme/widget@1.5.0" },
                        "tarball": "https://registry.npmjs.org/@acme/widget/-/widget-1.5.0.tgz"
                    }
                },
                "2.0.0": {
                    "name": "@acme/widget",
                    "version": "2.0.0",
                    "license": "MIT",
                    "dist": {
                        "integrity": "sha512-ccc",
                        "shasum": "333",
                        "tarball": "https://registry.npmjs.org/@acme/widget/-/widget-2.0.0.tgz"
                    }
                }
            }
        });

        let proxy = Arc::new(MockProxy::new());
        proxy.responses.lock().unwrap().insert(
            "https://registry.npmjs.org/@acme/widget".to_string(),
            (
                NPM_INSTALL_ACCEPT.to_string(),
                Bytes::from(packument.to_string()),
            ),
        );
        let fw = Arc::new(MockFirewall::new(vec![("@acme/widget", "2.0.0")]));
        let app = router().with_state(test_state(cfg, proxy.clone(), fw.clone()));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/@acme%2fwidget")
                    .header(header::ACCEPT, NPM_INSTALL_ACCEPT)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            NPM_INSTALL_ACCEPT
        );
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 1024 * 64).await.unwrap()).unwrap();

        assert_eq!(body["_id"], "@acme/widget");
        assert!(body["versions"].get("2.0.0").is_none());
        assert_eq!(body["dist-tags"]["latest"], "1.5.0");
        assert_eq!(body["dist-tags"]["next"], "1.5.0");
        assert_eq!(
            body["versions"]["1.5.0"]["dist"]["tarball"],
            "https://pkgwall.internal/npm/@acme/widget/-/widget-1.5.0.tgz"
        );
        assert_eq!(body["versions"]["1.5.0"]["dist"]["integrity"], "sha512-bbb");
        assert_eq!(body["versions"]["1.5.0"]["dist"]["shasum"], "222");

        // Verify upstream auth & firewall inputs (published_at + license + provenance)
        let reqs = proxy.requests.lock().unwrap();
        assert_eq!(
            reqs[0].headers.get(header::AUTHORIZATION).unwrap(),
            "Bearer npm-secret"
        );
        assert_eq!(
            reqs[0].headers.get(header::ACCEPT).unwrap(),
            NPM_INSTALL_ACCEPT
        );

        let inputs = fw.seen_inputs.lock().unwrap();
        let v150 = inputs.iter().find(|i| i.version == "1.5.0").unwrap();
        assert!(v150.published_at.is_some());
        assert_eq!(v150.license.as_deref(), Some("Apache-2.0"));
        assert!(v150.provenance_bundle.is_some());
    }

    #[tokio::test]
    async fn test_tarball_firewall_block_and_stream_allow() {
        let proxy = Arc::new(MockProxy::new());
        proxy.responses.lock().unwrap().insert(
            "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz".to_string(),
            (
                "application/gzip".to_string(),
                Bytes::from_static(b"tgz-bytes"),
            ),
        );
        let fw = Arc::new(MockFirewall::new(vec![("lodash", "4.17.20")]));
        let app = router().with_state(test_state(PkgwallConfig::default(), proxy.clone(), fw));

        // Blocked version -> 403
        let blocked = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/lodash/-/lodash-4.17.20.tgz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
        let err_json: Value =
            serde_json::from_slice(&to_bytes(blocked.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(err_json["error"], "supply_chain_firewall_blocked");

        // Allowed version -> 200 streaming + HEAD
        let ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/lodash/-/lodash-4.17.21.tgz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(
            to_bytes(ok.into_body(), 1024).await.unwrap().as_ref(),
            b"tgz-bytes"
        );

        let head = app
            .oneshot(
                Request::builder()
                    .method("HEAD")
                    .uri("/lodash/-/lodash-4.17.21.tgz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers().get(header::CONTENT_LENGTH).unwrap(), "9");
    }

    #[tokio::test]
    async fn test_npm_basic_auth_and_all_versions_blocked_clears_dist_tags() {
        let mut cfg = PkgwallConfig::default();
        cfg.upstreams.npm.username = Some("ci-user".to_string());
        cfg.upstreams.npm.password = Some("ci-pass".to_string());

        let packument = serde_json::json!({
            "_id": "evilpkg",
            "name": "evilpkg",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "evilpkg",
                    "version": "1.0.0",
                    "license": "GPL-3.0-only",
                    "dist": {
                        "tarball": "https://registry.npmjs.org/evilpkg/-/evilpkg-1.0.0.tgz"
                    }
                }
            }
        });

        let proxy = Arc::new(MockProxy::new());
        proxy.responses.lock().unwrap().insert(
            "https://registry.npmjs.org/evilpkg".to_string(),
            (
                "application/json".to_string(),
                Bytes::from(packument.to_string()),
            ),
        );
        let fw = Arc::new(MockFirewall::new(vec![]));
        let app = router().with_state(test_state(cfg, proxy.clone(), fw));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/evilpkg")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let doc: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert!(doc["versions"].as_object().unwrap().is_empty());
        assert!(doc["dist-tags"].as_object().unwrap().is_empty());
        let auth = proxy.requests.lock().unwrap()[0]
            .headers
            .get(header::AUTHORIZATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(auth.starts_with("Basic "));
    }
}
