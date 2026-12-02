use crate::{
    apply_caller_context, error_response, load_cached_artifact_bytes, stream_fetch_response,
    ProtocolState,
};
use axum::body::Body;
use axum::extract::{Extension, Path, RawQuery, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use base64::Engine as _;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use pkgwall_core::{
    BlobDigest, ByteRange, CacheStatus, Ecosystem, FetchRequest, FetchResponse, FetchResponseMeta,
    PackageEvaluationInput, PkgwallError, RequestContext, UpstreamEndpointConfig,
};
use serde::Deserialize;
use std::time::{Duration, Instant};
use url::Url;

const OCI_API_VERSION: &str = "registry/2.0";
const HEADER_API_VERSION: &str = "docker-distribution-api-version";
const HEADER_CONTENT_DIGEST: &str = "docker-content-digest";
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONFIG_BLOB_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

pub fn router() -> Router<ProtocolState> {
    Router::new()
        .route("/", get(v2_ping).head(v2_ping_head))
        .route(
            "/{*tail}",
            get(handle_oci_route)
                .head(handle_oci_route)
                .post(handle_oci_write_route)
                .patch(handle_oci_write_route)
                .put(handle_oci_write_route),
        )
}

pub(crate) async fn v2_ping() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (HeaderName::from_static(HEADER_API_VERSION), OCI_API_VERSION),
            (header::CONTENT_LENGTH, "2"),
        ],
        "{}",
    )
        .into_response()
}

pub(crate) async fn v2_ping_head() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (HeaderName::from_static(HEADER_API_VERSION), OCI_API_VERSION),
            (header::CONTENT_LENGTH, "2"),
        ],
        Body::empty(),
    )
        .into_response()
}

#[derive(Debug, PartialEq, Eq)]
enum OciRoute {
    Manifest { repo: String, reference: String },
    Blob { repo: String, digest: String },
    Referrers { repo: String, digest: String },
    BlobUploadStart { repo: String },
    BlobUploadSession { repo: String, uuid: String },
}

fn parse_oci_tail(tail: &str) -> std::result::Result<OciRoute, String> {
    let trimmed = tail.trim_matches('/');
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("empty or invalid OCI path".to_string());
    }
    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.len() < 3
        || segments
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return Err(format!("invalid OCI repository path: {tail}"));
    }

    let n = segments.len();
    if n >= 4 && segments[n - 3] == "blobs" && segments[n - 2] == "uploads" {
        return Ok(OciRoute::BlobUploadSession {
            repo: segments[..n - 3].join("/"),
            uuid: segments[n - 1].to_string(),
        });
    }
    if segments[n - 2] == "blobs" && segments[n - 1] == "uploads" {
        return Ok(OciRoute::BlobUploadStart {
            repo: segments[..n - 2].join("/"),
        });
    }

    let last = segments[n - 1];
    let kind = segments[n - 2];
    let repo = segments[..n - 2].join("/");

    match kind {
        "manifests" => Ok(OciRoute::Manifest {
            repo,
            reference: last.to_string(),
        }),
        "blobs" => Ok(OciRoute::Blob {
            repo,
            digest: last.to_string(),
        }),
        "referrers" => Ok(OciRoute::Referrers {
            repo,
            digest: last.to_string(),
        }),
        _ => Err(format!("unsupported OCI path: {tail}")),
    }
}

fn oci_error_response(
    status: StatusCode,
    code: &str,
    message: &str,
    detail: Option<serde_json::Value>,
) -> Response {
    let mut err_obj = serde_json::json!({
        "code": code,
        "message": message,
    });
    if let Some(d) = detail {
        if let Some(map) = err_obj.as_object_mut() {
            map.insert("detail".to_string(), d);
        }
    }
    let body = serde_json::json!({ "errors": [err_obj] });
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (HeaderName::from_static(HEADER_API_VERSION), OCI_API_VERSION),
        ],
        body.to_string(),
    )
        .into_response()
}

fn resolve_registry<'a>(
    state: &'a ProtocolState,
    repo: &str,
) -> (&'a str, Option<&'a UpstreamEndpointConfig>, String) {
    if let Some((prefix, rest)) = repo.split_once('/') {
        if !rest.is_empty() {
            if let Some(cfg) = state.config.upstreams.oci.registries.get(prefix) {
                return (cfg.url.trim_end_matches('/'), Some(cfg), rest.to_string());
            }
        }
    }
    (
        state
            .config
            .upstreams
            .oci
            .default_registry
            .trim_end_matches('/'),
        None,
        repo.to_string(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearerChallenge {
    pub realm: String,
    pub service: Option<String>,
    pub scope: Option<String>,
}

impl BearerChallenge {
    fn cache_key(&self) -> String {
        format!(
            "{}|{}|{}",
            self.realm,
            self.service.as_deref().unwrap_or(""),
            self.scope.as_deref().unwrap_or("")
        )
    }

    fn token_url(&self) -> std::result::Result<String, String> {
        let mut url =
            Url::parse(&self.realm).map_err(|e| format!("invalid bearer realm URL: {e}"))?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(ref service) = self.service {
                pairs.append_pair("service", service);
            }
            if let Some(ref scope) = self.scope {
                pairs.append_pair("scope", scope);
            }
        }
        Ok(url.to_string())
    }
}

/// Parses an HTTP `WWW-Authenticate: Bearer ...` challenge header accurately,
/// supporting quoted strings, escaped quotes, commas inside quotes, and optional fields.
pub fn parse_bearer_challenge(header_value: &str) -> Option<BearerChallenge> {
    let trimmed = header_value.trim();
    if trimmed.len() < 7 {
        return None;
    }
    let prefix = &trimmed[..6];
    if !prefix.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let rest = trimmed[6..].trim_start();
    if rest.is_empty() {
        return None;
    }

    let mut realm: Option<String> = None;
    let mut service: Option<String> = None;
    let mut scope: Option<String> = None;

    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        let key = rest[key_start..i].trim().to_ascii_lowercase();
        if i >= bytes.len() || bytes[i] != b'=' {
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        let value = if i < bytes.len() && bytes[i] == b'"' {
            i += 1; // skip opening '"'
            let mut val = String::new();
            let mut escaped = false;
            while i < bytes.len() {
                let ch = rest[i..].chars().next()?;
                i += ch.len_utf8();
                if escaped {
                    val.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    break;
                } else {
                    val.push(ch);
                }
            }
            val
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            rest[val_start..i].trim().to_string()
        };

        match key.as_str() {
            "realm" => realm = Some(value),
            "service" => service = Some(value),
            "scope" => scope = Some(value),
            _ => {}
        }
    }

    let realm = realm.filter(|r| !r.is_empty())?;
    Some(BearerChallenge {
        realm,
        service,
        scope,
    })
}

fn parse_bearer_challenge_from_text(text: &str) -> Option<BearerChallenge> {
    if let Some(c) = parse_bearer_challenge(text) {
        return Some(c);
    }
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(idx) = trimmed.to_ascii_lowercase().find("bearer ") {
            if let Some(c) = parse_bearer_challenge(&trimmed[idx..]) {
                return Some(c);
            }
        }
    }
    None
}

#[derive(Debug, Deserialize)]
struct OciTokenResponse {
    token: Option<String>,
    access_token: Option<String>,
    expires_in: Option<u64>,
}

fn apply_registry_auth(headers: &mut HeaderMap, cfg: Option<&UpstreamEndpointConfig>) {
    let Some(cfg) = cfg else {
        return;
    };
    if let (Some(user), Some(pass)) = (&cfg.username, &cfg.password) {
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        if let Ok(val) = HeaderValue::from_str(&format!("Basic {encoded}")) {
            headers.insert(header::AUTHORIZATION, val);
        }
    } else if let Some(ref token) = cfg.auth_token {
        if let Ok(val) = HeaderValue::from_str(&format!("Bearer {token}")) {
            headers.insert(header::AUTHORIZATION, val);
        }
    }
}

fn is_airgapped(state: &ProtocolState) -> bool {
    state.proxy.is_airgapped() || state.config.server.airgapped
}

async fn resolve_bearer_token(
    state: &ProtocolState,
    upstream_url: &str,
    base_headers: &HeaderMap,
    registry_cfg: Option<&UpstreamEndpointConfig>,
    err_msg: &str,
    allow_get_probe: bool,
    rejected_cache_key: Option<&str>,
) -> std::result::Result<(String, String), Box<Response>> {
    if let Some(key) = rejected_cache_key {
        state.oci_token_cache.remove(key);
    }

    let mut challenge = parse_bearer_challenge_from_text(err_msg);

    if challenge.is_none() {
        if is_airgapped(state) {
            return Err(Box::new(error_response(PkgwallError::AirGappedBlocked {
                url: upstream_url.to_string(),
            })));
        }

        let probe = state
            .proxy
            .upstream_request_raw(Method::HEAD, upstream_url, base_headers.clone())
            .await;

        let mut header_challenge = match probe {
            Ok(raw) => raw
                .headers
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_bearer_challenge),
            Err(e) => return Err(Box::new(error_response(e))),
        };

        if header_challenge.is_none() && allow_get_probe {
            let probe_get = state
                .proxy
                .upstream_request_raw(Method::GET, upstream_url, base_headers.clone())
                .await;
            if let Ok(raw) = probe_get {
                header_challenge = raw
                    .headers
                    .get(header::WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_bearer_challenge);
            }
        }
        challenge = header_challenge;
    }

    let Some(challenge) = challenge else {
        return Err(Box::new(oci_error_response(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "upstream registry authentication required",
            None,
        )));
    };

    let cache_key = challenge.cache_key();
    if rejected_cache_key != Some(cache_key.as_str()) {
        if let Some(entry) = state.oci_token_cache.get(&cache_key) {
            let (ref cached_tok, expires_at) = *entry;
            if expires_at > Instant::now() {
                return Ok((cache_key, cached_tok.clone()));
            }
        }
    }

    if is_airgapped(state) {
        return Err(Box::new(error_response(PkgwallError::AirGappedBlocked {
            url: challenge.realm,
        })));
    }

    let token_url = match challenge.token_url() {
        Ok(u) => u,
        Err(msg) => {
            return Err(Box::new(oci_error_response(
                StatusCode::BAD_GATEWAY,
                "UNKNOWN",
                &msg,
                None,
            )));
        }
    };

    let mut auth_headers = HeaderMap::new();
    apply_registry_auth(&mut auth_headers, registry_cfg);

    let token_resp = match state
        .proxy
        .upstream_request_raw(Method::GET, &token_url, auth_headers)
        .await
    {
        Ok(r) => r,
        Err(e) => return Err(Box::new(error_response(e))),
    };

    if !(200..300).contains(&token_resp.status) {
        return Err(Box::new(oci_error_response(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            &format!("token endpoint returned HTTP {}", token_resp.status),
            None,
        )));
    }

    let parsed: OciTokenResponse = match serde_json::from_slice(&token_resp.body) {
        Ok(p) => p,
        Err(e) => {
            return Err(Box::new(oci_error_response(
                StatusCode::BAD_GATEWAY,
                "UNKNOWN",
                &format!("invalid token endpoint JSON: {e}"),
                None,
            )));
        }
    };

    let token = parsed
        .token
        .or(parsed.access_token)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            Box::new(oci_error_response(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "token response missing token/access_token",
                None,
            ))
        })?;

    let raw_ttl = parsed.expires_in.unwrap_or(300).max(1);
    let safe_ttl = if raw_ttl > 10 { raw_ttl - 5 } else { raw_ttl };
    let expires_at = Instant::now() + Duration::from_secs(safe_ttl);
    state
        .oci_token_cache
        .insert(cache_key.clone(), (token.clone(), expires_at));

    Ok((cache_key, token))
}

fn query_param(raw_query: Option<&str>, key: &str) -> Option<String> {
    let q = raw_query?;
    url::form_urlencoded::parse(q.as_bytes())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

async fn handle_oci_route(
    State(state): State<ProtocolState>,
    caller: Option<Extension<RequestContext>>,
    method: Method,
    Path(tail): Path<String>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let route = match parse_oci_tail(&tail) {
        Ok(r) => r,
        Err(msg) => {
            return oci_error_response(StatusCode::NOT_FOUND, "NAME_UNKNOWN", &msg, None);
        }
    };
    let caller_ref = caller.as_ref().map(|Extension(c)| c);

    match route {
        OciRoute::Manifest { repo, reference } => {
            handle_manifest(&state, caller_ref, method, &repo, &reference, &headers).await
        }
        OciRoute::Blob { repo, digest } => {
            handle_blob(&state, method, &repo, &digest, &headers).await
        }
        OciRoute::Referrers { repo, digest } => {
            let artifact_type = query_param(raw_query.as_deref(), "artifactType");
            handle_referrers(
                &state,
                method,
                &repo,
                &digest,
                artifact_type.as_deref(),
                &headers,
            )
            .await
        }
        OciRoute::BlobUploadStart { .. } | OciRoute::BlobUploadSession { .. } => {
            oci_error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "UNSUPPORTED",
                "method not allowed for upload endpoint",
                None,
            )
        }
    }
}

async fn handle_oci_write_route(
    State(state): State<ProtocolState>,
    caller: Option<Extension<RequestContext>>,
    method: Method,
    Path(tail): Path<String>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let route = match parse_oci_tail(&tail) {
        Ok(r) => r,
        Err(msg) => {
            return oci_error_response(StatusCode::NOT_FOUND, "NAME_UNKNOWN", &msg, None);
        }
    };
    let caller_ref = caller.as_ref().map(|Extension(c)| c);
    let digest_q = query_param(raw_query.as_deref(), "digest");

    match (method.clone(), route) {
        (Method::POST, OciRoute::BlobUploadStart { repo }) => {
            crate::hosted::handle_oci_blob_upload_start(
                &state,
                &repo,
                digest_q.as_deref(),
                body,
                caller_ref,
            )
            .await
        }
        (Method::PATCH, OciRoute::BlobUploadSession { repo, uuid }) => {
            crate::hosted::handle_oci_blob_upload_patch(&state, &repo, &uuid, body).await
        }
        (Method::PUT, OciRoute::BlobUploadSession { repo, uuid }) => {
            crate::hosted::handle_oci_blob_upload_put(
                &state,
                &repo,
                &uuid,
                digest_q.as_deref(),
                body,
                caller_ref,
            )
            .await
        }
        (Method::PUT, OciRoute::Manifest { repo, reference }) => {
            crate::hosted::handle_oci_manifest_put(
                &state, &repo, &reference, &headers, body, caller_ref,
            )
            .await
        }
        _ => oci_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            &format!("unsupported write method {method} on OCI endpoint"),
            None,
        ),
    }
}

fn build_manifest_request(
    state: &ProtocolState,
    repo: &str,
    reference: &str,
    upstream_url: &str,
    client_headers: &HeaderMap,
    registry_cfg: Option<&UpstreamEndpointConfig>,
) -> std::result::Result<FetchRequest, Box<Response>> {
    let mut req = FetchRequest::new(
        Ecosystem::Oci,
        format!("oci/{repo}/manifests/{reference}"),
        upstream_url,
        repo,
    );
    req.version = Some(reference.to_string());
    req.default_content_type = "application/vnd.oci.image.manifest.v1+json".to_string();

    if reference.starts_with("sha256:") {
        let digest = BlobDigest::from_hex(reference).map_err(|_| {
            Box::new(oci_error_response(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                &format!("invalid manifest digest: {reference}"),
                None,
            ))
        })?;
        req.expected_digest = Some(digest);
        req.is_immutable_blob = true;
        req.metadata_ttl_secs = None;
    } else {
        req.is_immutable_blob = false;
        req.metadata_ttl_secs = Some(state.config.upstreams.oci.manifest_ttl_secs);
        req.stale_while_revalidate_secs = state.config.upstreams.oci.stale_while_revalidate_secs;
    }

    let accept_values: Vec<&HeaderValue> = client_headers.get_all(header::ACCEPT).iter().collect();
    if accept_values.is_empty() {
        if let Ok(val) = HeaderValue::from_str(DEFAULT_MANIFEST_ACCEPT) {
            req.headers.insert(header::ACCEPT, val);
        }
    } else {
        for v in accept_values {
            req.headers.append(header::ACCEPT, v.clone());
        }
    }

    if let Some(auth) = client_headers.get(header::AUTHORIZATION) {
        req.headers.insert(header::AUTHORIZATION, auth.clone());
    }
    apply_registry_auth(&mut req.headers, registry_cfg);

    Ok(req)
}

async fn fetch_manifest_with_auth(
    state: &ProtocolState,
    method: &Method,
    req: &mut FetchRequest,
    registry_cfg: Option<&UpstreamEndpointConfig>,
) -> std::result::Result<(FetchResponseMeta, Option<Bytes>), Box<Response>> {
    let base_headers = req.headers.clone();
    let mut last_cache_key: Option<String> = None;

    for attempt in 0..2 {
        let res = if *method == Method::HEAD {
            state.proxy.head(req.clone()).await.map(|m| (m, None))
        } else {
            state
                .proxy
                .fetch_bytes(req.clone(), MAX_MANIFEST_BYTES)
                .await
                .map(|(m, b)| (m, Some(b)))
        };

        match res {
            Ok(ok) => return Ok(ok),
            Err(PkgwallError::Upstream {
                status: 401,
                message,
            }) if attempt == 0 => {
                let (cache_key, token) = resolve_bearer_token(
                    state,
                    &req.upstream_url,
                    &base_headers,
                    registry_cfg,
                    &message,
                    true,
                    last_cache_key.as_deref(),
                )
                .await?;
                last_cache_key = Some(cache_key);
                if let Ok(val) = HeaderValue::from_str(&format!("Bearer {token}")) {
                    req.headers.insert(header::AUTHORIZATION, val);
                }
            }
            Err(e) => return Err(Box::new(error_response(e))),
        }
    }

    Err(Box::new(oci_error_response(
        StatusCode::UNAUTHORIZED,
        "UNAUTHORIZED",
        "upstream registry rejected bearer token",
        None,
    )))
}

async fn handle_manifest(
    state: &ProtocolState,
    caller: Option<&RequestContext>,
    method: Method,
    repo: &str,
    reference: &str,
    headers: &HeaderMap,
) -> Response {
    let manifest_cache_path = format!("oci/{repo}/manifests/{reference}");
    let (registry_base, registry_cfg, upstream_repo) = resolve_registry(state, repo);
    let upstream_url = format!("{registry_base}/v2/{upstream_repo}/manifests/{reference}");

    let (meta, maybe_bytes, expected_digest_from_req) = if let Some((art, bytes)) =
        load_cached_artifact_bytes(
            state,
            Ecosystem::Oci,
            &manifest_cache_path,
            MAX_MANIFEST_BYTES,
        )
        .await
    {
        if art.expires_at.is_none() {
            let meta = FetchResponseMeta {
                status: 200,
                content_type: art.content_type,
                content_length: Some(bytes.len() as u64),
                total_size: Some(bytes.len() as u64),
                range_resolved: None,
                etag: Some(format!("\"{}\"", art.digest.prefixed())),
                cache_status: CacheStatus::Hit,
                digest: Some(art.digest.clone()),
                extra_headers: HeaderMap::new(),
            };
            let body_opt = if method == Method::HEAD {
                None
            } else {
                Some(bytes)
            };
            (meta, body_opt, Some(art.digest))
        } else {
            let mut req = match build_manifest_request(
                state,
                repo,
                reference,
                &upstream_url,
                headers,
                registry_cfg,
            ) {
                Ok(r) => r,
                Err(resp) => return *resp,
            };
            let exp = req.expected_digest.clone();
            let (m, b) =
                match fetch_manifest_with_auth(state, &method, &mut req, registry_cfg).await {
                    Ok(res) => res,
                    Err(resp) => return *resp,
                };
            (m, b, exp)
        }
    } else {
        let mut req = match build_manifest_request(
            state,
            repo,
            reference,
            &upstream_url,
            headers,
            registry_cfg,
        ) {
            Ok(r) => r,
            Err(resp) => return *resp,
        };
        let exp = req.expected_digest.clone();
        let (m, b) = match fetch_manifest_with_auth(state, &method, &mut req, registry_cfg).await {
            Ok(res) => res,
            Err(resp) => return *resp,
        };
        (m, b, exp)
    };

    let computed_digest = match &maybe_bytes {
        Some(bytes) => Some(BlobDigest::from_bytes(bytes)),
        None => meta.digest.clone().or(expected_digest_from_req),
    };

    let mut eval_input = PackageEvaluationInput::new(Ecosystem::Oci, repo, reference);
    eval_input.digest = computed_digest.as_ref().map(BlobDigest::prefixed);
    apply_caller_context(&mut eval_input, caller);

    if let Some(ref bytes) = maybe_bytes {
        enrich_eval_from_manifest(state, repo, bytes, headers, registry_cfg, &mut eval_input).await;
    }

    let decision = match state.firewall.evaluate(&eval_input).await {
        Ok(d) => d,
        Err(e) => return error_response(e),
    };
    if let Err(e) = state.firewall.record_decision(&eval_input, &decision).await {
        return error_response(e);
    }
    if decision.outcome.is_blocked() {
        let detail = serde_json::json!({
            "outcome": decision.outcome,
            "ecosystem": decision.ecosystem,
            "package": decision.package_name,
            "version": decision.version,
            "violations": decision.violations,
        });
        return oci_error_response(
            StatusCode::FORBIDDEN,
            "DENIED",
            &format!(
                "supply-chain firewall blocked oci:{repo}@{reference}: {}",
                decision.summary()
            ),
            Some(detail),
        );
    }

    let content_type = if meta.content_type.is_empty() {
        "application/vnd.oci.image.manifest.v1+json".to_string()
    } else {
        meta.content_type.clone()
    };

    let mut builder = Response::builder()
        .status(StatusCode::from_u16(meta.status).unwrap_or(StatusCode::OK))
        .header(header::CONTENT_TYPE, content_type)
        .header(HeaderName::from_static(HEADER_API_VERSION), OCI_API_VERSION)
        .header(
            HeaderName::from_static("x-pkgwall-cache"),
            meta.cache_status.as_str(),
        );

    if let Some(ref digest) = computed_digest {
        let prefixed = digest.prefixed();
        builder = builder
            .header(HeaderName::from_static(HEADER_CONTENT_DIGEST), &prefixed)
            .header(header::ETAG, format!("\"{prefixed}\""))
            .header(HeaderName::from_static("x-pkgwall-digest"), &prefixed);
    } else if let Some(ref etag) = meta.etag {
        builder = builder.header(header::ETAG, etag);
    }

    let body = match maybe_bytes {
        Some(bytes) => {
            builder = builder.header(header::CONTENT_LENGTH, bytes.len().to_string());
            Body::from(bytes)
        }
        None => {
            if let Some(len) = meta.content_length {
                builder = builder.header(header::CONTENT_LENGTH, len.to_string());
            }
            Body::empty()
        }
    };

    builder
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn enrich_eval_from_manifest(
    state: &ProtocolState,
    repo: &str,
    manifest_bytes: &[u8],
    headers: &HeaderMap,
    registry_cfg: Option<&UpstreamEndpointConfig>,
    eval_input: &mut PackageEvaluationInput,
) {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(manifest_bytes) else {
        return;
    };

    if let Some(ann) = val.get("annotations").and_then(|v| v.as_object()) {
        if let Some(created) = ann
            .get("org.opencontainers.image.created")
            .and_then(|v| v.as_str())
        {
            if let Ok(dt) = DateTime::parse_from_rfc3339(created) {
                eval_input.published_at = Some(dt.with_timezone(&Utc));
            }
        }
        if let Some(lic) = ann
            .get("org.opencontainers.image.licenses")
            .and_then(|v| v.as_str())
        {
            let trimmed = lic.trim();
            if !trimmed.is_empty() {
                eval_input.license = Some(trimmed.to_string());
            }
        }
    }

    let policy = state.firewall.policy();
    let need_config = (policy.quarantine.enabled && eval_input.published_at.is_none())
        || (policy.license.enabled && eval_input.license.is_none());
    if !need_config {
        return;
    }

    let Some(cfg_obj) = val.get("config").and_then(|v| v.as_object()) else {
        return;
    };
    let size = cfg_obj.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
    if size == 0 || size > MAX_CONFIG_BLOB_BYTES as u64 {
        return;
    }
    let Some(cfg_digest_str) = cfg_obj.get("digest").and_then(|v| v.as_str()) else {
        return;
    };
    let Ok(cfg_digest) = BlobDigest::from_hex(cfg_digest_str) else {
        return;
    };

    let cache_path = format!("oci/{repo}/blobs/{}", cfg_digest.prefixed());
    let cfg_bytes = if let Some((_art, cached)) =
        load_cached_artifact_bytes(state, Ecosystem::Oci, &cache_path, MAX_CONFIG_BLOB_BYTES).await
    {
        cached
    } else {
        let (registry_base, _, upstream_repo) = resolve_registry(state, repo);
        let cfg_url = format!(
            "{registry_base}/v2/{upstream_repo}/blobs/{}",
            cfg_digest.prefixed()
        );
        let mut req = FetchRequest::new(Ecosystem::Oci, &cache_path, cfg_url, repo);
        req.expected_digest = Some(cfg_digest);
        req.is_immutable_blob = true;
        req.metadata_ttl_secs = None;
        req.default_content_type = "application/vnd.oci.image.config.v1+json".to_string();
        if let Some(auth) = headers.get(header::AUTHORIZATION) {
            req.headers.insert(header::AUTHORIZATION, auth.clone());
        }
        apply_registry_auth(&mut req.headers, registry_cfg);
        match state.proxy.fetch_bytes(req, MAX_CONFIG_BLOB_BYTES).await {
            Ok((_, bytes)) => bytes,
            Err(_) => return,
        }
    };

    let Ok(cfg_val) = serde_json::from_slice::<serde_json::Value>(&cfg_bytes) else {
        return;
    };
    if eval_input.published_at.is_none() {
        if let Some(created) = cfg_val.get("created").and_then(|v| v.as_str()) {
            if let Ok(dt) = DateTime::parse_from_rfc3339(created) {
                eval_input.published_at = Some(dt.with_timezone(&Utc));
            }
        }
    }
    if eval_input.license.is_none() {
        if let Some(lic) = cfg_val
            .pointer("/config/Labels/org.opencontainers.image.licenses")
            .and_then(|v| v.as_str())
        {
            let trimmed = lic.trim();
            if !trimmed.is_empty() {
                eval_input.license = Some(trimmed.to_string());
            }
        }
    }
}

async fn handle_referrers(
    state: &ProtocolState,
    method: Method,
    repo: &str,
    digest_str: &str,
    artifact_type: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let Ok(digest) = BlobDigest::from_hex(digest_str) else {
        return oci_error_response(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            &format!("invalid referrer subject digest: {digest_str}"),
            None,
        );
    };
    let normalized_digest = digest.prefixed();

    let mut manifests: Vec<serde_json::Value> = Vec::new();
    let mut seen_digests = std::collections::HashSet::new();

    if let Some(local) = state
        .oci_referrers
        .get(&(repo.to_string(), normalized_digest.clone()))
    {
        for desc in local.value() {
            seen_digests.insert(desc.digest.clone());
            if let Ok(val) = serde_json::to_value(desc) {
                manifests.push(val);
            }
        }
    }

    if !is_airgapped(state) {
        let (registry_base, registry_cfg, upstream_repo) = resolve_registry(state, repo);
        let upstream_url =
            format!("{registry_base}/v2/{upstream_repo}/referrers/{normalized_digest}");
        let mut req = FetchRequest::new(
            Ecosystem::Oci,
            format!("oci/{repo}/referrers/{normalized_digest}"),
            upstream_url,
            repo,
        );
        req.is_immutable_blob = false;
        req.metadata_ttl_secs = Some(state.config.upstreams.oci.manifest_ttl_secs);
        req.stale_while_revalidate_secs = state.config.upstreams.oci.stale_while_revalidate_secs;
        req.default_content_type = "application/vnd.oci.image.index.v1+json".to_string();
        if let Some(auth) = headers.get(header::AUTHORIZATION) {
            req.headers.insert(header::AUTHORIZATION, auth.clone());
        }
        apply_registry_auth(&mut req.headers, registry_cfg);

        if let Ok((_, raw_bytes)) = state.proxy.fetch_bytes(req, MAX_MANIFEST_BYTES).await {
            if let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&raw_bytes) {
                if let Some(arr) = doc.get("manifests").and_then(|v| v.as_array()) {
                    for desc in arr {
                        let d = desc.get("digest").and_then(|v| v.as_str());
                        if d.is_none_or(|s| seen_digests.insert(s.to_string())) {
                            manifests.push(desc.clone());
                        }
                    }
                }
            }
        }
    }

    if let Some(filter_type) = artifact_type {
        manifests.retain(|m| m.get("artifactType").and_then(|v| v.as_str()) == Some(filter_type));
    }

    let index_json = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": manifests,
    });
    let Ok(body_bytes) = serde_json::to_vec(&index_json) else {
        return oci_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "UNKNOWN",
            "failed to serialize OCI referrers index",
            None,
        );
    };

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "application/vnd.oci.image.index.v1+json",
        )
        .header(header::CONTENT_LENGTH, body_bytes.len().to_string())
        .header(HeaderName::from_static(HEADER_API_VERSION), OCI_API_VERSION);
    if artifact_type.is_some() {
        builder = builder.header(
            HeaderName::from_static("oci-filters-applied"),
            "artifactType",
        );
    }

    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(body_bytes)
    };
    builder
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle_blob(
    state: &ProtocolState,
    method: Method,
    repo: &str,
    digest_str: &str,
    headers: &HeaderMap,
) -> Response {
    if !digest_str.starts_with("sha256:") {
        return oci_error_response(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            &format!("unsupported or invalid digest algorithm: {digest_str}"),
            None,
        );
    }
    let digest = match BlobDigest::from_hex(digest_str) {
        Ok(d) => d,
        Err(_) => {
            return oci_error_response(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                &format!("invalid sha256 digest: {digest_str}"),
                None,
            );
        }
    };

    let known_size = state
        .storage
        .head(&digest)
        .await
        .ok()
        .flatten()
        .map(|m| m.size);
    let range = match headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        Some(raw_range) => match ByteRange::parse_header(raw_range, known_size) {
            Ok(r) => Some(r),
            Err(e) => return error_response(e),
        },
        None => None,
    };

    let (registry_base, registry_cfg, upstream_repo) = resolve_registry(state, repo);
    let upstream_url = format!(
        "{registry_base}/v2/{upstream_repo}/blobs/{}",
        digest.prefixed()
    );

    let mut req = FetchRequest::new(
        Ecosystem::Oci,
        format!("oci/{repo}/blobs/{}", digest.prefixed()),
        &upstream_url,
        repo,
    );
    req.version = Some(digest.prefixed());
    req.expected_digest = Some(digest.clone());
    req.is_immutable_blob = true;
    req.metadata_ttl_secs = None;
    req.range = range;
    req.default_content_type = "application/octet-stream".to_string();

    if let Some(auth) = headers.get(header::AUTHORIZATION) {
        req.headers.insert(header::AUTHORIZATION, auth.clone());
    }
    apply_registry_auth(&mut req.headers, registry_cfg);

    let base_headers = req.headers.clone();
    let mut last_cache_key: Option<String> = None;

    if method == Method::HEAD {
        for attempt in 0..2 {
            match state.proxy.head(req.clone()).await {
                Ok(meta) => {
                    let mut builder = Response::builder()
                        .status(StatusCode::from_u16(meta.status).unwrap_or(StatusCode::OK))
                        .header(header::CONTENT_TYPE, &meta.content_type)
                        .header(HeaderName::from_static(HEADER_API_VERSION), OCI_API_VERSION)
                        .header(
                            HeaderName::from_static(HEADER_CONTENT_DIGEST),
                            digest.prefixed(),
                        )
                        .header(header::ACCEPT_RANGES, "bytes")
                        .header(
                            HeaderName::from_static("x-pkgwall-cache"),
                            meta.cache_status.as_str(),
                        )
                        .header(
                            HeaderName::from_static("x-pkgwall-digest"),
                            digest.prefixed(),
                        );
                    if let Some(len) = meta.content_length {
                        builder = builder.header(header::CONTENT_LENGTH, len.to_string());
                    }
                    if let Some(ref etag) = meta.etag {
                        builder = builder.header(header::ETAG, etag);
                    } else {
                        builder =
                            builder.header(header::ETAG, format!("\"{}\"", digest.prefixed()));
                    }
                    return builder
                        .body(Body::empty())
                        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
                }
                Err(PkgwallError::Upstream {
                    status: 401,
                    message,
                }) if attempt == 0 => {
                    let (cache_key, token) = match resolve_bearer_token(
                        state,
                        &req.upstream_url,
                        &base_headers,
                        registry_cfg,
                        &message,
                        false,
                        last_cache_key.as_deref(),
                    )
                    .await
                    {
                        Ok(t) => t,
                        Err(resp) => return *resp,
                    };
                    last_cache_key = Some(cache_key);
                    if let Ok(val) = HeaderValue::from_str(&format!("Bearer {token}")) {
                        req.headers.insert(header::AUTHORIZATION, val);
                    }
                }
                Err(e) => return error_response(e),
            }
        }
        return oci_error_response(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "upstream registry rejected bearer token",
            None,
        );
    }

    for attempt in 0..2 {
        match state.proxy.fetch_stream(req.clone()).await {
            Ok(resp) => {
                let mut response = stream_fetch_response(FetchResponse {
                    meta: FetchResponseMeta {
                        etag: resp
                            .meta
                            .etag
                            .or_else(|| Some(format!("\"{}\"", digest.prefixed()))),
                        digest: resp.meta.digest.or_else(|| Some(digest.clone())),
                        ..resp.meta
                    },
                    body: resp.body,
                });
                if let Ok(val) = HeaderValue::from_str(&digest.prefixed()) {
                    response
                        .headers_mut()
                        .insert(HeaderName::from_static(HEADER_CONTENT_DIGEST), val);
                }
                response.headers_mut().insert(
                    HeaderName::from_static(HEADER_API_VERSION),
                    HeaderValue::from_static(OCI_API_VERSION),
                );
                return response;
            }
            Err(PkgwallError::Upstream {
                status: 401,
                message,
            }) if attempt == 0 => {
                let (cache_key, token) = match resolve_bearer_token(
                    state,
                    &req.upstream_url,
                    &base_headers,
                    registry_cfg,
                    &message,
                    false,
                    last_cache_key.as_deref(),
                )
                .await
                {
                    Ok(t) => t,
                    Err(resp) => return *resp,
                };
                last_cache_key = Some(cache_key);
                if let Ok(val) = HeaderValue::from_str(&format!("Bearer {token}")) {
                    req.headers.insert(header::AUTHORIZATION, val);
                }
            }
            Err(e) => return error_response(e),
        }
    }

    oci_error_response(
        StatusCode::UNAUTHORIZED,
        "UNAUTHORIZED",
        "upstream registry rejected bearer token",
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::Request;
    use chrono::Utc;
    use futures_util::stream;
    use pkgwall_core::{
        AdvisoryRecord, AuditEvent, AuditQuery, BlobMeta, BlobStore, ByteStream, CacheStats,
        CacheStatus, CachedArtifact, DecisionOutcome, FirewallDecision, FirewallEvaluator,
        MetadataStore, PkgwallConfig, PolicyConfig, PolicyViolation, ProxyEngine,
        RawUpstreamResponse, Result as CoreResult, Severity, Telemetry, ViolationCategory,
        WaiverRecord,
    };
    use std::collections::HashMap;
    use std::future::Future;
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt;

    struct MockBlobStore {
        blobs: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl MockBlobStore {
        fn new() -> Self {
            Self {
                blobs: Mutex::new(HashMap::new()),
            }
        }
    }

    impl BlobStore for MockBlobStore {
        fn exists<'life0, 'life1, 'async_trait>(
            &'life0 self,
            digest: &'life1 BlobDigest,
        ) -> Pin<Box<dyn Future<Output = CoreResult<bool>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(self.blobs.lock().unwrap().contains_key(digest.hex())) })
        }

        fn head<'life0, 'life1, 'async_trait>(
            &'life0 self,
            digest: &'life1 BlobDigest,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Option<BlobMeta>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let guard = self.blobs.lock().unwrap();
                Ok(guard.get(digest.hex()).map(|data| BlobMeta {
                    digest: digest.clone(),
                    size: data.len() as u64,
                    sha1: None,
                    md5: None,
                    sha512: None,
                    created_at: Utc::now(),
                }))
            })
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
        blocked_repos: Vec<String>,
        recorded: Mutex<Vec<(String, String, DecisionOutcome)>>,
    }

    impl MockFirewall {
        fn new(blocked_repos: Vec<String>) -> Self {
            Self {
                policy: PolicyConfig::default(),
                blocked_repos,
                recorded: Mutex::new(Vec::new()),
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
                if self.blocked_repos.iter().any(|r| r == &input.package_name) {
                    Ok(FirewallDecision {
                        outcome: DecisionOutcome::Block,
                        ecosystem: input.ecosystem,
                        package_name: input.package_name.clone(),
                        version: input.version.clone(),
                        violations: vec![PolicyViolation {
                            rule_id: "malware.known_malicious".to_string(),
                            category: ViolationCategory::Malware,
                            severity: Severity::Critical,
                            message: "blocked malicious image".to_string(),
                            reference_url: None,
                            advisory_id: Some("MAL-2026-0001".to_string()),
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
                self.recorded.lock().unwrap().push((
                    input.package_name.clone(),
                    input.version.clone(),
                    decision.outcome,
                ));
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

        fn policy(&self) -> std::sync::Arc<PolicyConfig> {
            std::sync::Arc::new(self.policy.clone())
        }
    }

    #[derive(Clone)]
    struct MockResource {
        content_type: String,
        bytes: Bytes,
        require_bearer: Option<String>,
        challenge: Option<String>,
    }

    struct MockProxy {
        airgapped: bool,
        resources: Mutex<HashMap<String, MockResource>>,
        token_responses: Mutex<HashMap<String, (u16, String)>>,
        raw_calls: Mutex<Vec<(Method, String, HeaderMap)>>,
        fetch_calls: Mutex<Vec<FetchRequest>>,
    }

    impl MockProxy {
        fn new(airgapped: bool) -> Self {
            Self {
                airgapped,
                resources: Mutex::new(HashMap::new()),
                token_responses: Mutex::new(HashMap::new()),
                raw_calls: Mutex::new(Vec::new()),
                fetch_calls: Mutex::new(Vec::new()),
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
                self.fetch_calls.lock().unwrap().push(req.clone());
                let res = self
                    .resources
                    .lock()
                    .unwrap()
                    .get(&req.upstream_url)
                    .cloned()
                    .ok_or_else(|| PkgwallError::NotFound(req.upstream_url.clone()))?;

                if let Some(ref expected_tok) = res.require_bearer {
                    let auth = req
                        .headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != format!("Bearer {expected_tok}") {
                        return Err(PkgwallError::Upstream {
                            status: 401,
                            message: "unauthorized".to_string(),
                        });
                    }
                }

                let digest = BlobDigest::from_bytes(&res.bytes);
                let total = res.bytes.len() as u64;
                let (status, payload, range_resolved) = if let Some(r) = req.range {
                    let (start, end, _len) = r.resolve(total)?;
                    let slice = res.bytes.slice(start as usize..=end as usize);
                    (206, slice, Some((start, end)))
                } else {
                    (200, res.bytes.clone(), None)
                };

                let len = payload.len() as u64;
                let s: ByteStream = Box::pin(stream::iter(vec![Ok(payload)]));
                Ok(FetchResponse {
                    meta: FetchResponseMeta {
                        status,
                        content_type: res.content_type,
                        content_length: Some(len),
                        total_size: Some(total),
                        range_resolved,
                        etag: Some(format!("\"{}\"", digest.prefixed())),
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
                self.fetch_calls.lock().unwrap().push(req.clone());
                let res = self
                    .resources
                    .lock()
                    .unwrap()
                    .get(&req.upstream_url)
                    .cloned()
                    .ok_or_else(|| PkgwallError::NotFound(req.upstream_url.clone()))?;

                if let Some(ref expected_tok) = res.require_bearer {
                    let auth = req
                        .headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != format!("Bearer {expected_tok}") {
                        return Err(PkgwallError::Upstream {
                            status: 401,
                            message: "unauthorized".to_string(),
                        });
                    }
                }

                let digest = BlobDigest::from_bytes(&res.bytes);
                Ok((
                    FetchResponseMeta {
                        status: 200,
                        content_type: res.content_type,
                        content_length: Some(res.bytes.len() as u64),
                        total_size: Some(res.bytes.len() as u64),
                        range_resolved: None,
                        etag: Some(format!("\"{}\"", digest.prefixed())),
                        digest: Some(digest),
                        cache_status: CacheStatus::Hit,
                        extra_headers: HeaderMap::new(),
                    },
                    res.bytes,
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
                self.fetch_calls.lock().unwrap().push(req.clone());
                let res = self
                    .resources
                    .lock()
                    .unwrap()
                    .get(&req.upstream_url)
                    .cloned()
                    .ok_or_else(|| PkgwallError::NotFound(req.upstream_url.clone()))?;
                if let Some(ref expected_tok) = res.require_bearer {
                    let auth = req
                        .headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != format!("Bearer {expected_tok}") {
                        return Err(PkgwallError::Upstream {
                            status: 401,
                            message: "unauthorized".to_string(),
                        });
                    }
                }
                let digest = BlobDigest::from_bytes(&res.bytes);
                Ok(FetchResponseMeta {
                    status: 200,
                    content_type: res.content_type,
                    content_length: Some(res.bytes.len() as u64),
                    total_size: Some(res.bytes.len() as u64),
                    range_resolved: None,
                    etag: Some(format!("\"{}\"", digest.prefixed())),
                    digest: Some(digest),
                    cache_status: CacheStatus::Hit,
                    extra_headers: HeaderMap::new(),
                })
            })
        }

        fn upstream_request_raw<'life0, 'life1, 'async_trait>(
            &'life0 self,
            method: Method,
            url: &'life1 str,
            headers: HeaderMap,
        ) -> Pin<Box<dyn Future<Output = CoreResult<RawUpstreamResponse>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                if self.airgapped {
                    return Err(PkgwallError::AirGappedBlocked {
                        url: url.to_string(),
                    });
                }
                self.raw_calls.lock().unwrap().push((
                    method.clone(),
                    url.to_string(),
                    headers.clone(),
                ));

                if let Some((status, body)) = self.token_responses.lock().unwrap().get(url).cloned()
                {
                    return Ok(RawUpstreamResponse {
                        status,
                        headers: HeaderMap::new(),
                        body: Bytes::from(body),
                    });
                }

                if let Some(res) = self.resources.lock().unwrap().get(url).cloned() {
                    if res.require_bearer.is_some() {
                        let mut resp_headers = HeaderMap::new();
                        if let Some(ref ch) = res.challenge {
                            resp_headers.insert(
                                header::WWW_AUTHENTICATE,
                                HeaderValue::from_str(ch).unwrap(),
                            );
                        }
                        return Ok(RawUpstreamResponse {
                            status: 401,
                            headers: resp_headers,
                            body: Bytes::new(),
                        });
                    }
                    return Ok(RawUpstreamResponse {
                        status: 200,
                        headers: HeaderMap::new(),
                        body: res.bytes,
                    });
                }

                Ok(RawUpstreamResponse {
                    status: 404,
                    headers: HeaderMap::new(),
                    body: Bytes::new(),
                })
            })
        }

        fn is_airgapped(&self) -> bool {
            self.airgapped
        }
    }

    fn test_state(
        config: PkgwallConfig,
        proxy: Arc<MockProxy>,
        firewall: Arc<MockFirewall>,
    ) -> ProtocolState {
        ProtocolState::new(
            Arc::new(config),
            Arc::new(MockBlobStore::new()),
            Arc::new(MockMetadataStore),
            proxy,
            firewall,
            Arc::new(Telemetry::new()),
        )
    }

    #[test]
    fn test_parse_bearer_challenge_with_commas_and_quotes() {
        let h = r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull,push""#;
        let parsed = parse_bearer_challenge(h).expect("should parse challenge");
        assert_eq!(parsed.realm, "https://auth.docker.io/token");
        assert_eq!(parsed.service.as_deref(), Some("registry.docker.io"));
        assert_eq!(
            parsed.scope.as_deref(),
            Some("repository:library/alpine:pull,push")
        );
        let url = parsed.token_url().unwrap();
        assert!(url.starts_with("https://auth.docker.io/token?"));
        assert!(url.contains("service=registry.docker.io"));
        assert!(url.contains("scope=repository%3Alibrary%2Falpine%3Apull%2Cpush"));
    }

    #[test]
    fn test_parse_bearer_challenge_optional_fields() {
        let h = r#"bearer realm="https://ghcr.io/token""#;
        let parsed = parse_bearer_challenge(h).unwrap();
        assert_eq!(parsed.realm, "https://ghcr.io/token");
        assert_eq!(parsed.service, None);
        assert_eq!(parsed.scope, None);
    }

    #[test]
    fn test_parse_oci_tail_routes() {
        assert_eq!(
            parse_oci_tail("library/alpine/manifests/latest").unwrap(),
            OciRoute::Manifest {
                repo: "library/alpine".into(),
                reference: "latest".into()
            }
        );
        assert_eq!(
            parse_oci_tail("myorg/team/app/blobs/sha256:abc").unwrap(),
            OciRoute::Blob {
                repo: "myorg/team/app".into(),
                digest: "sha256:abc".into()
            }
        );
        assert!(parse_oci_tail("library/alpine/tags/list").is_err());
        assert!(parse_oci_tail("../etc/passwd/manifests/latest").is_err());
    }

    #[tokio::test]
    async fn test_v2_ping_get_and_head() {
        let proxy = Arc::new(MockProxy::new(false));
        let fw = Arc::new(MockFirewall::new(vec![]));
        let app = router().with_state(test_state(PkgwallConfig::default(), proxy, fw));

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(HEADER_API_VERSION)
                .unwrap()
                .to_str()
                .unwrap(),
            "registry/2.0"
        );
        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(body.as_ref(), b"{}");

        let head_resp = app
            .oneshot(
                Request::builder()
                    .method("HEAD")
                    .uri("/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(head_resp.status(), StatusCode::OK);
        assert_eq!(
            head_resp
                .headers()
                .get(HEADER_API_VERSION)
                .unwrap()
                .to_str()
                .unwrap(),
            "registry/2.0"
        );
    }

    #[tokio::test]
    async fn test_invalid_path_returns_name_unknown_json() {
        let proxy = Arc::new(MockProxy::new(false));
        let fw = Arc::new(MockFirewall::new(vec![]));
        let app = router().with_state(test_state(PkgwallConfig::default(), proxy, fw));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/library/alpine/tags/list")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["errors"][0]["code"], "NAME_UNKNOWN");
    }

    #[tokio::test]
    async fn test_manifest_bearer_auth_and_cache_reuse() {
        let mut cfg = PkgwallConfig::default();
        cfg.upstreams.oci.registries.insert(
            "ghcr.io".to_string(),
            UpstreamEndpointConfig {
                url: "https://ghcr.io".to_string(),
                username: Some("robot".to_string()),
                password: Some("secret".to_string()),
                ..UpstreamEndpointConfig::default()
            },
        );

        let proxy = Arc::new(MockProxy::new(false));
        let manifest_bytes = Bytes::from_static(
            br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json"}"#,
        );
        let expected_digest = BlobDigest::from_bytes(&manifest_bytes);
        proxy.resources.lock().unwrap().insert(
            "https://ghcr.io/v2/myorg/team/app/manifests/v1.0".to_string(),
            MockResource {
                content_type: "application/vnd.oci.image.index.v1+json".to_string(),
                bytes: manifest_bytes.clone(),
                require_bearer: Some("tok-123".to_string()),
                challenge: Some(r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:myorg/team/app:pull""#.to_string()),
            },
        );
        proxy.token_responses.lock().unwrap().insert(
            "https://ghcr.io/token?service=ghcr.io&scope=repository%3Amyorg%2Fteam%2Fapp%3Apull"
                .to_string(),
            (200, r#"{"token":"tok-123","expires_in":300}"#.to_string()),
        );

        let fw = Arc::new(MockFirewall::new(vec![]));
        let state = test_state(cfg, proxy.clone(), fw.clone());
        let app = router().with_state(state.clone());

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ghcr.io/myorg/team/app/manifests/v1.0")
                    .header(header::ACCEPT, "application/vnd.oci.image.index.v1+json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/vnd.oci.image.index.v1+json"
        );
        assert_eq!(
            resp.headers()
                .get(HEADER_CONTENT_DIGEST)
                .unwrap()
                .to_str()
                .unwrap(),
            expected_digest.prefixed()
        );
        assert_eq!(
            resp.headers().get(header::ETAG).unwrap().to_str().unwrap(),
            format!("\"{}\"", expected_digest.prefixed())
        );
        assert_eq!(
            to_bytes(resp.into_body(), 4096).await.unwrap(),
            manifest_bytes
        );

        // Verify token endpoint received Basic credentials
        {
            let raw_calls = proxy.raw_calls.lock().unwrap();
            let token_call = raw_calls
                .iter()
                .find(|(_, u, _)| u.starts_with("https://ghcr.io/token"))
                .unwrap();
            assert!(token_call
                .2
                .get(header::AUTHORIZATION)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("Basic "));
        }

        // Second request reuses cached token from state.oci_token_cache (no second token call!)
        let resp2 = app
            .oneshot(
                Request::builder()
                    .uri("/ghcr.io/myorg/team/app/manifests/v1.0")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let token_call_count = proxy
            .raw_calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, u, _)| u.starts_with("https://ghcr.io/token"))
            .count();
        assert_eq!(token_call_count, 1);
    }

    #[tokio::test]
    async fn test_manifest_firewall_blocked_returns_403_oci_json() {
        let proxy = Arc::new(MockProxy::new(false));
        proxy.resources.lock().unwrap().insert(
            "https://registry-1.docker.io/v2/library/evil/manifests/latest".to_string(),
            MockResource {
                content_type: "application/vnd.oci.image.manifest.v1+json".to_string(),
                bytes: Bytes::from_static(b"{}"),
                require_bearer: None,
                challenge: None,
            },
        );
        let fw = Arc::new(MockFirewall::new(vec!["library/evil".to_string()]));
        let app = router().with_state(test_state(PkgwallConfig::default(), proxy, fw.clone()));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/library/evil/manifests/latest")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["errors"][0]["code"], "DENIED");
        assert_eq!(
            body["errors"][0]["detail"]["violations"][0]["rule_id"],
            "malware.known_malicious"
        );
        assert_eq!(fw.recorded.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_blob_streaming_range_and_digest_validation() {
        let proxy = Arc::new(MockProxy::new(false));
        let blob = Bytes::from_static(b"0123456789abcdef");
        let digest = BlobDigest::from_bytes(&blob);
        proxy.resources.lock().unwrap().insert(
            format!(
                "https://registry-1.docker.io/v2/library/alpine/blobs/{}",
                digest.prefixed()
            ),
            MockResource {
                content_type: "application/octet-stream".to_string(),
                bytes: blob.clone(),
                require_bearer: None,
                challenge: None,
            },
        );
        let fw = Arc::new(MockFirewall::new(vec![]));
        let app = router().with_state(test_state(PkgwallConfig::default(), proxy.clone(), fw));

        // Invalid digest rejected
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/library/alpine/blobs/md5:1234")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        // Range request returns 206
        let ranged = app
            .oneshot(
                Request::builder()
                    .uri(format!("/library/alpine/blobs/{}", digest.prefixed()))
                    .header(header::RANGE, "bytes=4-7")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ranged.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            ranged.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes 4-7/16"
        );
        assert_eq!(
            ranged
                .headers()
                .get(HEADER_CONTENT_DIGEST)
                .unwrap()
                .to_str()
                .unwrap(),
            digest.prefixed()
        );
        assert_eq!(
            to_bytes(ranged.into_body(), 1024).await.unwrap().as_ref(),
            b"4567"
        );

        let fetch_calls = proxy.fetch_calls.lock().unwrap();
        assert!(fetch_calls[0].is_immutable_blob);
        assert_eq!(fetch_calls[0].metadata_ttl_secs, None);
        assert_eq!(fetch_calls[0].expected_digest, Some(digest));
    }

    #[tokio::test]
    async fn test_airgapped_never_calls_token_endpoint() {
        let proxy = Arc::new(MockProxy::new(true));
        proxy.resources.lock().unwrap().insert(
            "https://registry-1.docker.io/v2/library/alpine/manifests/latest".to_string(),
            MockResource {
                content_type: "application/vnd.oci.image.manifest.v1+json".to_string(),
                bytes: Bytes::from_static(b"{}"),
                require_bearer: Some("tok".to_string()),
                challenge: Some(r#"Bearer realm="https://auth.docker.io/token""#.to_string()),
            },
        );
        let mut cfg = PkgwallConfig::default();
        cfg.server.airgapped = true;
        let fw = Arc::new(MockFirewall::new(vec![]));
        let app = router().with_state(test_state(cfg, proxy.clone(), fw));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/library/alpine/manifests/latest")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(proxy.raw_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_manifest_by_digest_immutable_and_head() {
        let proxy = Arc::new(MockProxy::new(false));
        let manifest_bytes = Bytes::from_static(
            br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}"#,
        );
        let digest = BlobDigest::from_bytes(&manifest_bytes);
        proxy.resources.lock().unwrap().insert(
            format!(
                "https://registry-1.docker.io/v2/library/alpine/manifests/{}",
                digest.prefixed()
            ),
            MockResource {
                content_type: "application/vnd.oci.image.manifest.v1+json".to_string(),
                bytes: manifest_bytes,
                require_bearer: None,
                challenge: None,
            },
        );
        let fw = Arc::new(MockFirewall::new(vec![]));
        let app = router().with_state(test_state(PkgwallConfig::default(), proxy.clone(), fw));

        let head_resp = app
            .oneshot(
                Request::builder()
                    .method("HEAD")
                    .uri(format!("/library/alpine/manifests/{}", digest.prefixed()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(head_resp.status(), StatusCode::OK);
        assert_eq!(
            head_resp
                .headers()
                .get(HEADER_CONTENT_DIGEST)
                .unwrap()
                .to_str()
                .unwrap(),
            digest.prefixed()
        );
        let calls = proxy.fetch_calls.lock().unwrap();
        assert!(calls[0].is_immutable_blob);
        assert_eq!(calls[0].expected_digest, Some(digest));
        assert_eq!(calls[0].metadata_ttl_secs, None);
    }
}
