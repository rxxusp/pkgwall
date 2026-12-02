//! Go Module Proxy (`GOPROXY`) adapter mounted at `/go`.
//!
//! Supports `/go/<module>/@v/list`, `/@latest`, `/@v/<version>.info`, `/@v/<version>.mod`,
//! `/@v/<version>.zip`, `/go/sumdb/<...>`, and hosted `PUT /go/<module>/@v/<version>.<ext>`.

use crate::{
    apply_caller_context, bounded_insert, compute_etag, error_response, etag_matches,
    hosted::{check_push_enabled, store_hosted_bytes},
    load_cached_artifact_bytes, stream_fetch_response, ProtocolState,
};
use axum::body::{to_bytes, Body};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use pkgwall_core::{
    ByteRange, CacheStatus, Ecosystem, FetchRequest, PackageEvaluationInput, PkgwallError,
    RequestContext,
};
use serde_json::Value;

const MAX_GO_META_BYTES: usize = 16 * 1024 * 1024;
const MAX_GO_UPLOAD_BYTES: usize = 256 * 1024 * 1024;
const MAX_GO_INFO_CACHE: usize = 10_000;

pub fn router() -> Router<ProtocolState> {
    Router::new()
        .route("/sumdb/{*rest}", get(handle_sumdb).head(handle_sumdb))
        .route(
            "/{*path}",
            get(handle_go_get).head(handle_go_get).put(handle_go_put),
        )
}

#[derive(Debug, PartialEq, Eq)]
enum GoRoute {
    List {
        escaped_module: String,
        module_name: String,
    },
    Latest {
        escaped_module: String,
        module_name: String,
    },
    Info {
        escaped_module: String,
        module_name: String,
        version: String,
    },
    Mod {
        escaped_module: String,
        module_name: String,
        version: String,
    },
    Zip {
        escaped_module: String,
        module_name: String,
        version: String,
    },
}

/// Decodes GOPROXY `!x` -> `X` uppercase escaping for module/version paths.
pub fn unescape_go_path(escaped: &str) -> Result<String, PkgwallError> {
    let mut out = String::with_capacity(escaped.len());
    let mut chars = escaped.chars();
    while let Some(c) = chars.next() {
        if c == '!' {
            let next = chars.next().ok_or_else(|| {
                PkgwallError::BadRequest(format!("dangling '!' in Go module path: {escaped}"))
            })?;
            if !next.is_ascii_lowercase() {
                return Err(PkgwallError::BadRequest(format!(
                    "invalid '!{next}' escape in Go module path: {escaped}"
                )));
            }
            out.push(next.to_ascii_uppercase());
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_go_route(raw_path: &str) -> Result<GoRoute, PkgwallError> {
    let trimmed = raw_path.trim_matches('/');
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return Err(PkgwallError::BadRequest(format!(
            "invalid Go proxy path: {raw_path}"
        )));
    }

    if let Some(module_raw) = trimmed.strip_suffix("/@latest") {
        if module_raw.is_empty() {
            return Err(PkgwallError::BadRequest("empty Go module path".into()));
        }
        return Ok(GoRoute::Latest {
            escaped_module: module_raw.to_string(),
            module_name: unescape_go_path(module_raw)?,
        });
    }

    let (escaped_module, tail) = trimmed.split_once("/@v/").ok_or_else(|| {
        PkgwallError::BadRequest(format!("unsupported Go proxy endpoint: {raw_path}"))
    })?;
    if escaped_module.is_empty() || tail.is_empty() || tail.contains('/') {
        return Err(PkgwallError::BadRequest(format!(
            "invalid Go proxy endpoint: {raw_path}"
        )));
    }
    let module_name = unescape_go_path(escaped_module)?;

    if tail == "list" {
        return Ok(GoRoute::List {
            escaped_module: escaped_module.to_string(),
            module_name,
        });
    }
    if let Some(ver) = tail.strip_suffix(".info") {
        let version = unescape_go_path(ver)?;
        return Ok(GoRoute::Info {
            escaped_module: escaped_module.to_string(),
            module_name,
            version,
        });
    }
    if let Some(ver) = tail.strip_suffix(".mod") {
        let version = unescape_go_path(ver)?;
        return Ok(GoRoute::Mod {
            escaped_module: escaped_module.to_string(),
            module_name,
            version,
        });
    }
    if let Some(ver) = tail.strip_suffix(".zip") {
        let version = unescape_go_path(ver)?;
        return Ok(GoRoute::Zip {
            escaped_module: escaped_module.to_string(),
            module_name,
            version,
        });
    }

    Err(PkgwallError::BadRequest(format!(
        "unsupported Go proxy file: {raw_path}"
    )))
}

fn apply_go_auth(req_headers: &mut HeaderMap, client_headers: &HeaderMap, state: &ProtocolState) {
    if let Some(ref tok) = state.config.upstreams.go.auth_token {
        if !tok.is_empty() {
            if let Ok(val) = HeaderValue::from_str(&format!("Bearer {tok}")) {
                req_headers.insert(header::AUTHORIZATION, val);
                return;
            }
        }
    }
    if let Some(auth) = client_headers.get(header::AUTHORIZATION) {
        req_headers.insert(header::AUTHORIZATION, auth.clone());
    }
}

async fn handle_sumdb(
    State(state): State<ProtocolState>,
    method: Method,
    Path(rest): Path<String>,
) -> Response {
    let clean = rest.trim_start_matches('/');
    if clean.is_empty() || clean.contains("..") || clean.contains('\\') || clean.contains('\0') {
        return error_response(PkgwallError::BadRequest(format!(
            "invalid sumdb path: {rest}"
        )));
    }
    let upstream_base = state.config.upstreams.go.sumdb_url.trim_end_matches('/');
    let upstream_url = format!("{upstream_base}/{clean}");
    let cache_path = format!("go/sumdb/{clean}");
    let is_immutable = clean.contains("/tile/") || clean.contains("/lookup/");

    let mut req = FetchRequest::new(Ecosystem::Go, cache_path, upstream_url, "sumdb");
    req.is_immutable_blob = is_immutable;
    req.metadata_ttl_secs = if is_immutable {
        None
    } else {
        Some(state.config.upstreams.go.metadata_ttl_secs)
    };
    req.stale_while_revalidate_secs = state.config.upstreams.go.stale_while_revalidate_secs;
    req.default_content_type = "text/plain; charset=utf-8".to_string();

    if method == Method::HEAD {
        match state.proxy.head(req).await {
            Ok(meta) => Response::builder()
                .status(StatusCode::from_u16(meta.status).unwrap_or(StatusCode::OK))
                .header(header::CONTENT_TYPE, &meta.content_type)
                .header(
                    HeaderName::from_static("x-pkgwall-cache"),
                    meta.cache_status.as_str(),
                )
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
            Err(e) => error_response(e),
        }
    } else {
        match state.proxy.fetch_stream(req).await {
            Ok(resp) => stream_fetch_response(resp),
            Err(e) => error_response(e),
        }
    }
}

async fn handle_go_get(
    State(state): State<ProtocolState>,
    method: Method,
    headers: HeaderMap,
    ctx: Option<axum::Extension<RequestContext>>,
    Path(raw_path): Path<String>,
) -> Response {
    let route = match parse_go_route(&raw_path) {
        Ok(r) => r,
        Err(e) => return error_response(e),
    };
    let caller = ctx.as_ref().map(|axum::Extension(c)| c);

    match route {
        GoRoute::List {
            escaped_module,
            module_name,
        } => {
            serve_go_list(
                &state,
                method,
                &headers,
                &escaped_module,
                &module_name,
                caller,
            )
            .await
        }
        GoRoute::Latest {
            escaped_module,
            module_name,
        } => {
            serve_go_latest(
                &state,
                method,
                &headers,
                &escaped_module,
                &module_name,
                caller,
            )
            .await
        }
        GoRoute::Info {
            escaped_module,
            module_name,
            version,
        } => {
            serve_go_info(
                &state,
                method,
                &headers,
                &escaped_module,
                &module_name,
                &version,
                caller,
            )
            .await
        }
        GoRoute::Mod {
            escaped_module,
            module_name,
            version,
        } => {
            serve_go_artifact(
                &state,
                method,
                &headers,
                &escaped_module,
                &module_name,
                &version,
                "mod",
                "text/plain; charset=utf-8",
                caller,
            )
            .await
        }
        GoRoute::Zip {
            escaped_module,
            module_name,
            version,
        } => {
            serve_go_artifact(
                &state,
                method,
                &headers,
                &escaped_module,
                &module_name,
                &version,
                "zip",
                "application/zip",
                caller,
            )
            .await
        }
    }
}

async fn serve_go_list(
    state: &ProtocolState,
    method: Method,
    headers: &HeaderMap,
    escaped_module: &str,
    module_name: &str,
    caller: Option<&RequestContext>,
) -> Response {
    let upstream_base = state.config.upstreams.go.url.trim_end_matches('/');
    let upstream_url = format!("{upstream_base}/{escaped_module}/@v/list");
    let cache_path = format!("go/{escaped_module}/@v/list");

    let (cache_status, body_bytes) = if let Some((art, bytes)) =
        load_cached_artifact_bytes(state, Ecosystem::Go, &cache_path, MAX_GO_META_BYTES).await
    {
        if art.expires_at.is_none() || art.is_fresh(Utc::now()) {
            (CacheStatus::Hit, bytes)
        } else {
            let mut req = FetchRequest::new(Ecosystem::Go, &cache_path, &upstream_url, module_name);
            req.metadata_ttl_secs = Some(state.config.upstreams.go.metadata_ttl_secs);
            req.stale_while_revalidate_secs = state.config.upstreams.go.stale_while_revalidate_secs;
            req.default_content_type = "text/plain; charset=utf-8".to_string();
            apply_go_auth(&mut req.headers, headers, state);
            match state.proxy.fetch_bytes(req, MAX_GO_META_BYTES).await {
                Ok((m, b)) => (m.cache_status, b),
                Err(e) => return error_response(e),
            }
        }
    } else {
        let mut req = FetchRequest::new(Ecosystem::Go, &cache_path, &upstream_url, module_name);
        req.metadata_ttl_secs = Some(state.config.upstreams.go.metadata_ttl_secs);
        req.stale_while_revalidate_secs = state.config.upstreams.go.stale_while_revalidate_secs;
        req.default_content_type = "text/plain; charset=utf-8".to_string();
        apply_go_auth(&mut req.headers, headers, state);
        match state.proxy.fetch_bytes(req, MAX_GO_META_BYTES).await {
            Ok((m, b)) => (m.cache_status, b),
            Err(e) => return error_response(e),
        }
    };

    let text = String::from_utf8_lossy(&body_bytes);
    let versions: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();

    let mut inputs = Vec::with_capacity(versions.len());
    for v in &versions {
        let mut inp = PackageEvaluationInput::new(Ecosystem::Go, module_name, v);
        inp.published_at = state
            .go_info_cache
            .get(&(module_name.to_string(), v.clone()))
            .map(|r| *r.value());
        apply_caller_context(&mut inp, caller);
        inputs.push(inp);
    }

    let decisions = match state.firewall.evaluate_batch(&inputs).await {
        Ok(d) => d,
        Err(e) => return error_response(e),
    };

    let mut filtered = String::new();
    for (v, dec) in versions.iter().zip(decisions.iter()) {
        if !dec.outcome.is_blocked() {
            filtered.push_str(v);
            filtered.push('\n');
        }
    }

    let payload = Bytes::from(filtered);
    let etag = compute_etag(&payload);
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

    let len = payload.len();
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(payload)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::ETAG, &etag)
        .header(
            HeaderName::from_static("x-pkgwall-cache"),
            cache_status.as_str(),
        )
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn serve_go_latest(
    state: &ProtocolState,
    method: Method,
    headers: &HeaderMap,
    escaped_module: &str,
    module_name: &str,
    caller: Option<&RequestContext>,
) -> Response {
    let upstream_base = state.config.upstreams.go.url.trim_end_matches('/');
    let upstream_url = format!("{upstream_base}/{escaped_module}/@latest");
    let cache_path = format!("go/{escaped_module}/@latest");

    let mut req = FetchRequest::new(Ecosystem::Go, cache_path, &upstream_url, module_name);
    req.metadata_ttl_secs = Some(state.config.upstreams.go.metadata_ttl_secs);
    req.stale_while_revalidate_secs = state.config.upstreams.go.stale_while_revalidate_secs;
    req.default_content_type = "application/json".to_string();
    apply_go_auth(&mut req.headers, headers, state);

    let (meta, body_bytes) = match state.proxy.fetch_bytes(req, MAX_GO_META_BYTES).await {
        Ok(res) => res,
        Err(e) => return error_response(e),
    };

    if let Ok(doc) = serde_json::from_slice::<Value>(&body_bytes) {
        if let Some(ver) = doc.get("Version").and_then(Value::as_str) {
            let published_at = doc
                .get("Time")
                .and_then(Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc));
            if let Some(ts) = published_at {
                bounded_insert(
                    &state.go_info_cache,
                    MAX_GO_INFO_CACHE,
                    (module_name.to_string(), ver.to_string()),
                    ts,
                );
            }
            let mut input = PackageEvaluationInput::new(Ecosystem::Go, module_name, ver);
            input.published_at = published_at;
            apply_caller_context(&mut input, caller);
            let decision = match state.firewall.evaluate(&input).await {
                Ok(d) => d,
                Err(e) => return error_response(e),
            };
            if let Err(e) = state.firewall.record_decision(&input, &decision).await {
                return error_response(e);
            }
            if decision.outcome.is_blocked() {
                return error_response(PkgwallError::FirewallBlocked {
                    decision: Box::new(decision),
                });
            }
        }
    }

    let len = body_bytes.len();
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(body_bytes)
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(
            HeaderName::from_static("x-pkgwall-cache"),
            meta.cache_status.as_str(),
        )
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn serve_go_info(
    state: &ProtocolState,
    method: Method,
    headers: &HeaderMap,
    escaped_module: &str,
    module_name: &str,
    version: &str,
    caller: Option<&RequestContext>,
) -> Response {
    let upstream_base = state.config.upstreams.go.url.trim_end_matches('/');
    let upstream_url = format!("{upstream_base}/{escaped_module}/@v/{version}.info");
    let cache_path = format!("go/{escaped_module}/@v/{version}.info");

    let mut req = FetchRequest::new(Ecosystem::Go, cache_path, &upstream_url, module_name);
    req.version = Some(version.to_string());
    req.is_immutable_blob = true;
    req.metadata_ttl_secs = None;
    req.default_content_type = "application/json".to_string();
    apply_go_auth(&mut req.headers, headers, state);

    let (meta, body_bytes) = match state.proxy.fetch_bytes(req, MAX_GO_META_BYTES).await {
        Ok(res) => res,
        Err(e) => return error_response(e),
    };

    let published_at = serde_json::from_slice::<Value>(&body_bytes)
        .ok()
        .and_then(|v| {
            v.get("Time")
                .and_then(Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc))
        });
    if let Some(ts) = published_at {
        bounded_insert(
            &state.go_info_cache,
            MAX_GO_INFO_CACHE,
            (module_name.to_string(), version.to_string()),
            ts,
        );
    }

    let mut input = PackageEvaluationInput::new(Ecosystem::Go, module_name, version);
    input.published_at = published_at;
    apply_caller_context(&mut input, caller);
    let decision = match state.firewall.evaluate(&input).await {
        Ok(d) => d,
        Err(e) => return error_response(e),
    };
    if let Err(e) = state.firewall.record_decision(&input, &decision).await {
        return error_response(e);
    }
    if decision.outcome.is_blocked() {
        return error_response(PkgwallError::FirewallBlocked {
            decision: Box::new(decision),
        });
    }

    let len = body_bytes.len();
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(body_bytes)
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(
            HeaderName::from_static("x-pkgwall-cache"),
            meta.cache_status.as_str(),
        )
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[allow(clippy::too_many_arguments)]
async fn serve_go_artifact(
    state: &ProtocolState,
    method: Method,
    headers: &HeaderMap,
    escaped_module: &str,
    module_name: &str,
    version: &str,
    ext: &str,
    default_ct: &str,
    caller: Option<&RequestContext>,
) -> Response {
    let published_at = state
        .go_info_cache
        .get(&(module_name.to_string(), version.to_string()))
        .map(|r| *r.value());

    let mut input = PackageEvaluationInput::new(Ecosystem::Go, module_name, version);
    input.published_at = published_at;
    apply_caller_context(&mut input, caller);
    let decision = match state.firewall.evaluate(&input).await {
        Ok(d) => d,
        Err(e) => return error_response(e),
    };
    if let Err(e) = state.firewall.record_decision(&input, &decision).await {
        return error_response(e);
    }
    if decision.outcome.is_blocked() {
        return error_response(PkgwallError::FirewallBlocked {
            decision: Box::new(decision),
        });
    }

    let range = match headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        Some(raw) => match ByteRange::parse_header(raw, None) {
            Ok(r) => Some(r),
            Err(e) => return error_response(e),
        },
        None => None,
    };

    let upstream_base = state.config.upstreams.go.url.trim_end_matches('/');
    let upstream_url = format!("{upstream_base}/{escaped_module}/@v/{version}.{ext}");
    let cache_path = format!("go/{escaped_module}/@v/{version}.{ext}");

    let mut req = FetchRequest::new(Ecosystem::Go, cache_path, upstream_url, module_name);
    req.version = Some(version.to_string());
    req.published_at = published_at;
    req.range = range;
    req.is_immutable_blob = true;
    req.metadata_ttl_secs = None;
    req.default_content_type = default_ct.to_string();
    apply_go_auth(&mut req.headers, headers, state);

    if method == Method::HEAD {
        match state.proxy.head(req).await {
            Ok(meta) => Response::builder()
                .status(StatusCode::from_u16(meta.status).unwrap_or(StatusCode::OK))
                .header(header::CONTENT_TYPE, &meta.content_type)
                .header(
                    HeaderName::from_static("x-pkgwall-cache"),
                    meta.cache_status.as_str(),
                )
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
            Err(e) => error_response(e),
        }
    } else {
        match state.proxy.fetch_stream(req).await {
            Ok(resp) => stream_fetch_response(resp),
            Err(e) => error_response(e),
        }
    }
}

async fn handle_go_put(
    State(state): State<ProtocolState>,
    ctx: Option<axum::Extension<RequestContext>>,
    Path(raw_path): Path<String>,
    body: Body,
) -> Response {
    if let Err(e) = check_push_enabled(&state) {
        return error_response(e);
    }
    let route = match parse_go_route(&raw_path) {
        Ok(r) => r,
        Err(e) => return error_response(e),
    };
    let caller = ctx.as_ref().map(|axum::Extension(c)| c);

    let (escaped_module, module_name, version, ext, ct) = match route {
        GoRoute::Info {
            escaped_module,
            module_name,
            version,
        } => (
            escaped_module,
            module_name,
            version,
            "info",
            "application/json",
        ),
        GoRoute::Mod {
            escaped_module,
            module_name,
            version,
        } => (
            escaped_module,
            module_name,
            version,
            "mod",
            "text/plain; charset=utf-8",
        ),
        GoRoute::Zip {
            escaped_module,
            module_name,
            version,
        } => (
            escaped_module,
            module_name,
            version,
            "zip",
            "application/zip",
        ),
        _ => {
            return error_response(PkgwallError::BadRequest(
                "PUT only supported for /@v/<version>.{info,mod,zip}".into(),
            ))
        }
    };

    let bytes = match to_bytes(body, MAX_GO_UPLOAD_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return error_response(PkgwallError::BadRequest(format!(
                "Go upload body error: {e}"
            )))
        }
    };
    let cache_path = format!("go/{escaped_module}/@v/{version}.{ext}");
    if let Err(e) = store_hosted_bytes(
        &state,
        Ecosystem::Go,
        &module_name,
        Some(&version),
        &cache_path,
        ct,
        bytes,
        None,
        None,
        caller,
        true,
    )
    .await
    {
        return error_response(e);
    }

    // Update hosted @v/list
    let list_path = format!("go/{escaped_module}/@v/list");
    let mut versions: Vec<String> = match load_cached_artifact_bytes(
        &state,
        Ecosystem::Go,
        &list_path,
        MAX_GO_META_BYTES,
    )
    .await
    {
        Some((_, b)) => String::from_utf8_lossy(&b)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect(),
        None => Vec::new(),
    };
    if !versions.contains(&version) {
        versions.push(version);
    }
    let mut list_text = versions.join("\n");
    list_text.push('\n');
    let _ = store_hosted_bytes(
        &state,
        Ecosystem::Go,
        &module_name,
        None,
        &list_path,
        "text/plain; charset=utf-8",
        Bytes::from(list_text),
        None,
        None,
        caller,
        false,
    )
    .await;

    (StatusCode::CREATED, "Created").into_response()
}
