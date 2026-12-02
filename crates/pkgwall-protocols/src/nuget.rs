//! NuGet v3 protocol adapter mounted at `/nuget`.
//!
//! Supports `/nuget/v3/index.json`, `/nuget/v3-flatcontainer/{id}/index.json`,
//! `/nuget/v3-flatcontainer/{id}/{version}/{filename}`, `/nuget/v3-registration/{id}/index.json`,
//! and hosted `PUT`/`POST /nuget/api/v2/package`.

use crate::{
    apply_caller_context, compute_etag, error_response, etag_matches, hosted::handle_nuget_push,
    load_cached_artifact_bytes, stream_fetch_response, ProtocolState,
};
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::Router;
use base64::Engine as _;
use bytes::Bytes;
use chrono::Utc;
use pkgwall_core::{
    ByteRange, CacheStatus, Ecosystem, FetchRequest, PackageEvaluationInput, PkgwallError,
    RequestContext,
};
use serde_json::{json, Value};

const MAX_NUGET_META_BYTES: usize = 32 * 1024 * 1024;

pub fn router() -> Router<ProtocolState> {
    Router::new()
        .route(
            "/v3/index.json",
            get(handle_service_index).head(handle_service_index),
        )
        .route(
            "/v3-flatcontainer/{id}/index.json",
            get(handle_flatcontainer_index).head(handle_flatcontainer_index),
        )
        .route(
            "/v3-flatcontainer/{id}/{version}/{filename}",
            get(handle_flatcontainer_file).head(handle_flatcontainer_file),
        )
        .route(
            "/v3-registration/{id}/index.json",
            get(handle_registration_index).head(handle_registration_index),
        )
        .route(
            "/api/v2/package",
            put(handle_push_route).post(handle_push_route),
        )
}

fn validate_nuget_segment(raw: &str) -> Result<String, PkgwallError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return Err(PkgwallError::BadRequest(format!(
            "invalid NuGet path segment: {raw}"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn apply_nuget_auth(
    req_headers: &mut HeaderMap,
    client_headers: &HeaderMap,
    state: &ProtocolState,
) {
    let cfg = &state.config.upstreams.nuget;
    if let (Some(u), Some(p)) = (&cfg.username, &cfg.password) {
        let enc = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        if let Ok(val) = HeaderValue::from_str(&format!("Basic {enc}")) {
            req_headers.insert(header::AUTHORIZATION, val);
            return;
        }
    } else if let Some(ref tok) = cfg.auth_token {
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

async fn handle_service_index(
    State(state): State<ProtocolState>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let base_url = state.base_url(&headers);
    let doc = json!({
        "version": "3.0.0",
        "resources": [
            {
                "@id": format!("{base_url}/nuget/v3-flatcontainer/"),
                "@type": "PackageBaseAddress/3.0.0",
                "comment": "Base URL of NuGet package content via pkgwall"
            },
            {
                "@id": format!("{base_url}/nuget/v3-registration/"),
                "@type": "RegistrationsBaseUrl",
                "comment": "NuGet package registrations via pkgwall"
            },
            {
                "@id": format!("{base_url}/nuget/api/v2/package"),
                "@type": "PackagePublish/2.0.0",
                "comment": "Hosted NuGet package publish endpoint"
            }
        ]
    });
    let payload = match serde_json::to_vec(&doc) {
        Ok(b) => b,
        Err(e) => return error_response(PkgwallError::Internal(e.to_string())),
    };
    let len = payload.len();
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(payload)
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, len.to_string())
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle_flatcontainer_index(
    State(state): State<ProtocolState>,
    method: Method,
    headers: HeaderMap,
    ctx: Option<axum::Extension<RequestContext>>,
    Path(id): Path<String>,
) -> Response {
    let lower_id = match validate_nuget_segment(&id) {
        Ok(s) => s,
        Err(e) => return error_response(e),
    };
    let caller = ctx.as_ref().map(|axum::Extension(c)| c);

    let flat_base = state
        .config
        .upstreams
        .nuget
        .flatcontainer_url
        .trim_end_matches('/');
    let upstream_url = format!("{flat_base}/{lower_id}/index.json");
    let cache_path = format!("nuget/v3-flatcontainer/{lower_id}/index.json");

    let (cache_status, body_bytes) = if let Some((art, bytes)) =
        load_cached_artifact_bytes(&state, Ecosystem::Nuget, &cache_path, MAX_NUGET_META_BYTES)
            .await
    {
        if art.expires_at.is_none() || art.is_fresh(Utc::now()) {
            (CacheStatus::Hit, bytes)
        } else {
            let mut req =
                FetchRequest::new(Ecosystem::Nuget, &cache_path, &upstream_url, &lower_id);
            req.metadata_ttl_secs = Some(state.config.upstreams.nuget.metadata_ttl_secs);
            req.stale_while_revalidate_secs =
                state.config.upstreams.nuget.stale_while_revalidate_secs;
            req.default_content_type = "application/json".to_string();
            apply_nuget_auth(&mut req.headers, &headers, &state);
            match state.proxy.fetch_bytes(req, MAX_NUGET_META_BYTES).await {
                Ok((m, b)) => (m.cache_status, b),
                Err(e) => return error_response(e),
            }
        }
    } else {
        let mut req = FetchRequest::new(Ecosystem::Nuget, &cache_path, &upstream_url, &lower_id);
        req.metadata_ttl_secs = Some(state.config.upstreams.nuget.metadata_ttl_secs);
        req.stale_while_revalidate_secs = state.config.upstreams.nuget.stale_while_revalidate_secs;
        req.default_content_type = "application/json".to_string();
        apply_nuget_auth(&mut req.headers, &headers, &state);
        match state.proxy.fetch_bytes(req, MAX_NUGET_META_BYTES).await {
            Ok((m, b)) => (m.cache_status, b),
            Err(e) => return error_response(e),
        }
    };

    let mut doc: Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(e) => {
            return error_response(PkgwallError::Upstream {
                status: 502,
                message: format!("invalid NuGet flatcontainer index JSON: {e}"),
            })
        }
    };

    if let Some(arr) = doc.get("versions").and_then(Value::as_array) {
        let versions: Vec<String> = arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        let inputs: Vec<PackageEvaluationInput> = versions
            .iter()
            .map(|v| {
                let mut inp = PackageEvaluationInput::new(Ecosystem::Nuget, &lower_id, v);
                apply_caller_context(&mut inp, caller);
                inp
            })
            .collect();
        let decisions = match state.firewall.evaluate_batch(&inputs).await {
            Ok(d) => d,
            Err(e) => return error_response(e),
        };
        let allowed: Vec<Value> = versions
            .into_iter()
            .zip(decisions)
            .filter(|(_, d)| !d.outcome.is_blocked())
            .map(|(v, _)| Value::String(v))
            .collect();
        if let Some(obj) = doc.as_object_mut() {
            obj.insert("versions".to_string(), Value::Array(allowed));
        }
    }

    let payload = match serde_json::to_vec(&doc) {
        Ok(b) => Bytes::from(b),
        Err(e) => return error_response(PkgwallError::Internal(e.to_string())),
    };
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
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::ETAG, &etag)
        .header(
            HeaderName::from_static("x-pkgwall-cache"),
            cache_status.as_str(),
        )
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle_flatcontainer_file(
    State(state): State<ProtocolState>,
    method: Method,
    headers: HeaderMap,
    ctx: Option<axum::Extension<RequestContext>>,
    Path((id, version, filename)): Path<(String, String, String)>,
) -> Response {
    let lower_id = match validate_nuget_segment(&id) {
        Ok(s) => s,
        Err(e) => return error_response(e),
    };
    let lower_ver = match validate_nuget_segment(&version) {
        Ok(s) => s,
        Err(e) => return error_response(e),
    };
    let clean_file = match validate_nuget_segment(&filename) {
        Ok(s) => s,
        Err(e) => return error_response(e),
    };
    let caller = ctx.as_ref().map(|axum::Extension(c)| c);

    let mut input = PackageEvaluationInput::new(Ecosystem::Nuget, &lower_id, &lower_ver);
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

    let flat_base = state
        .config
        .upstreams
        .nuget
        .flatcontainer_url
        .trim_end_matches('/');
    let upstream_url = format!("{flat_base}/{lower_id}/{lower_ver}/{clean_file}");
    let cache_path = format!("nuget/v3-flatcontainer/{lower_id}/{lower_ver}/{clean_file}");

    let mut req = FetchRequest::new(Ecosystem::Nuget, cache_path, upstream_url, &lower_id);
    req.version = Some(lower_ver);
    req.range = range;
    req.is_immutable_blob = true;
    req.metadata_ttl_secs = None;
    req.default_content_type = if clean_file.ends_with(".nuspec") {
        "application/xml".to_string()
    } else {
        "application/zip".to_string()
    };
    apply_nuget_auth(&mut req.headers, &headers, &state);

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

async fn handle_registration_index(
    State(state): State<ProtocolState>,
    method: Method,
    headers: HeaderMap,
    ctx: Option<axum::Extension<RequestContext>>,
    Path(id): Path<String>,
) -> Response {
    let lower_id = match validate_nuget_segment(&id) {
        Ok(s) => s,
        Err(e) => return error_response(e),
    };
    let caller = ctx.as_ref().map(|axum::Extension(c)| c);

    let reg_base = state
        .config
        .upstreams
        .nuget
        .registration_url
        .trim_end_matches('/');
    let upstream_url = format!("{reg_base}/{lower_id}/index.json");
    let cache_path = format!("nuget/v3-registration/{lower_id}/index.json");

    let mut req = FetchRequest::new(Ecosystem::Nuget, cache_path, upstream_url, &lower_id);
    req.metadata_ttl_secs = Some(state.config.upstreams.nuget.metadata_ttl_secs);
    req.stale_while_revalidate_secs = state.config.upstreams.nuget.stale_while_revalidate_secs;
    req.default_content_type = "application/json".to_string();
    apply_nuget_auth(&mut req.headers, &headers, &state);

    let (meta, body_bytes) = match state.proxy.fetch_bytes(req, MAX_NUGET_META_BYTES).await {
        Ok(res) => res,
        Err(e) => return error_response(e),
    };

    let mut doc: Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(e) => {
            return error_response(PkgwallError::Upstream {
                status: 502,
                message: format!("invalid NuGet registration JSON: {e}"),
            })
        }
    };

    let base_url = state.base_url(&headers);
    if let Some(pages) = doc.get_mut("items").and_then(Value::as_array_mut) {
        for page in pages.iter_mut() {
            let Some(items) = page.get_mut("items").and_then(Value::as_array_mut) else {
                continue;
            };
            let versions: Vec<String> = items
                .iter()
                .filter_map(|item| {
                    item.pointer("/catalogEntry/version")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .collect();
            let inputs: Vec<PackageEvaluationInput> = versions
                .iter()
                .map(|v| {
                    let mut inp = PackageEvaluationInput::new(Ecosystem::Nuget, &lower_id, v);
                    apply_caller_context(&mut inp, caller);
                    inp
                })
                .collect();
            let decisions = match state.firewall.evaluate_batch(&inputs).await {
                Ok(d) => d,
                Err(e) => return error_response(e),
            };
            let mut idx = 0usize;
            items.retain_mut(|item| {
                if let Some(ver) = item
                    .pointer("/catalogEntry/version")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                {
                    let blocked = decisions
                        .get(idx)
                        .is_some_and(|d| d.outcome.is_blocked());
                    idx += 1;
                    if blocked {
                        return false;
                    }
                    let lower_ver = ver.to_ascii_lowercase();
                    if let Some(obj) = item.as_object_mut() {
                        obj.insert(
                            "packageContent".to_string(),
                            Value::String(format!(
                                "{base_url}/nuget/v3-flatcontainer/{lower_id}/{lower_ver}/{lower_id}.{lower_ver}.nupkg"
                            )),
                        );
                    }
                }
                true
            });
        }
    }

    let payload = match serde_json::to_vec(&doc) {
        Ok(b) => Bytes::from(b),
        Err(e) => return error_response(PkgwallError::Internal(e.to_string())),
    };
    let etag = compute_etag(&payload);
    let len = payload.len();
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(payload)
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::ETAG, &etag)
        .header(
            HeaderName::from_static("x-pkgwall-cache"),
            meta.cache_status.as_str(),
        )
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle_push_route(
    State(state): State<ProtocolState>,
    headers: HeaderMap,
    ctx: Option<axum::Extension<RequestContext>>,
    body: Body,
) -> Response {
    let caller = ctx.as_ref().map(|axum::Extension(c)| c);
    handle_nuget_push(&state, &headers, body, caller).await
}
