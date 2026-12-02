//! Phase-2 hosted private registry push/publish handlers across all 7 ecosystems.

use crate::{error_response, ProtocolState};
use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::Bytes;
use chrono::Utc;
use futures_util::stream;
use pkgwall_core::{
    AuditEvent, BlobDigest, BlobMeta, ByteStream, CachedArtifact, DecisionOutcome, Ecosystem,
    PkgwallError, RequestContext,
};
use quick_xml::events::Event;
use quick_xml::Reader;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::io::Read;
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;
use zip::ZipArchive;

const MAX_UPLOAD_BYTES: usize = 256 * 1024 * 1024;
const MAX_JSON_UPLOAD_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct OciUploadSession {
    pub temp_path: PathBuf,
    pub bytes_written: u64,
    pub repo: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciReferrerDescriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(rename = "artifactType", skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
}

pub(crate) fn check_push_enabled(state: &ProtocolState) -> Result<(), PkgwallError> {
    if !state.config.server.enable_hosted_push {
        return Err(PkgwallError::Forbidden(
            "hosted private registry push is disabled by server.enable_hosted_push=false"
                .to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn invalidate_rewritten_cache_for(state: &ProtocolState, cache_path_prefix: &str) {
    let keys: Vec<String> = state
        .rewritten_meta_cache
        .iter()
        .filter(|e| e.key().starts_with(cache_path_prefix))
        .map(|e| e.key().clone())
        .collect();
    for k in keys {
        state.rewritten_meta_cache.remove(&k);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn store_hosted_bytes(
    state: &ProtocolState,
    ecosystem: Ecosystem,
    package_name: &str,
    version: Option<&str>,
    cache_path: &str,
    content_type: &str,
    data: Bytes,
    expected_digest: Option<&BlobDigest>,
    license: Option<String>,
    ctx: Option<&RequestContext>,
    record_audit: bool,
) -> Result<BlobMeta, PkgwallError> {
    let st: ByteStream = Box::pin(stream::iter(vec![Ok(data)]));
    let blob_meta = state.storage.put_stream(st, expected_digest).await?;
    let now = Utc::now();

    let artifact = CachedArtifact {
        id: Uuid::new_v4().to_string(),
        ecosystem,
        package_name: package_name.to_string(),
        version: version.map(str::to_string),
        path: cache_path.to_string(),
        digest: blob_meta.digest.clone(),
        size: blob_meta.size,
        content_type: content_type.to_string(),
        etag: Some(format!("\"{}\"", blob_meta.digest.prefixed())),
        upstream_url: None,
        published_at: Some(now),
        license,
        fetched_at: now,
        expires_at: None,
        last_accessed_at: now,
        hit_count: 1,
        extra_json: Some(r#"{"hosted":true}"#.to_string()),
    };
    state.metadata.upsert_artifact(&artifact).await?;
    invalidate_rewritten_cache_for(state, cache_path);

    if record_audit {
        let ev = AuditEvent {
            seq: 0,
            id: Uuid::new_v4().to_string(),
            timestamp: now,
            ecosystem,
            package_name: package_name.to_string(),
            version: version.map(str::to_string),
            action: "publish".to_string(),
            outcome: DecisionOutcome::Allow,
            rule_ids: Vec::new(),
            reason: format!("published hosted artifact to {cache_path}"),
            actor: ctx.and_then(|c| c.actor.clone()),
            client_ip: ctx.and_then(|c| c.client_ip.clone()),
            waiver_id: None,
            digest: Some(blob_meta.digest.prefixed()),
            prev_hash: String::new(),
            event_hash: String::new(),
        };
        let _ = state.metadata.append_chained_audit_event(ev).await;
    }

    Ok(blob_meta)
}

// ---------------------------------------------------------------------------
// 1. OCI Registry v2 Hosted Push (Blobs + Manifests + Referrers)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_oci_blob_upload_start(
    state: &ProtocolState,
    repo: &str,
    digest_query: Option<&str>,
    body: Body,
    ctx: Option<&RequestContext>,
) -> Response {
    if let Err(e) = check_push_enabled(state) {
        return error_response(e);
    }
    if let Some(digest_str) = digest_query {
        let expected = match BlobDigest::from_hex(digest_str) {
            Ok(d) => d,
            Err(e) => return error_response(e),
        };
        let bytes = match to_bytes(body, MAX_UPLOAD_BYTES).await {
            Ok(b) => b,
            Err(e) => {
                return error_response(PkgwallError::BadRequest(format!("upload body error: {e}")))
            }
        };
        let cache_path = format!("oci/{repo}/blobs/{}", expected.prefixed());
        let meta = match store_hosted_bytes(
            state,
            Ecosystem::Oci,
            repo,
            Some(&expected.prefixed()),
            &cache_path,
            "application/octet-stream",
            bytes,
            Some(&expected),
            None,
            ctx,
            true,
        )
        .await
        {
            Ok(m) => m,
            Err(e) => return error_response(e),
        };
        return Response::builder()
            .status(StatusCode::CREATED)
            .header(
                header::LOCATION,
                format!("/v2/{repo}/blobs/{}", meta.digest.prefixed()),
            )
            .header(
                HeaderName::from_static("docker-content-digest"),
                meta.digest.prefixed(),
            )
            .header(
                HeaderName::from_static("docker-distribution-api-version"),
                "registry/2.0",
            )
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let upload_id = Uuid::new_v4().to_string();
    let tmp_dir = state.storage.temp_dir();
    if let Err(e) = tokio::fs::create_dir_all(&tmp_dir).await {
        return error_response(PkgwallError::Storage(format!(
            "failed creating OCI upload dir: {e}"
        )));
    }
    let tmp_path = tmp_dir.join(format!("oci-upload-{upload_id}.part"));
    if let Err(e) = tokio::fs::File::create(&tmp_path).await {
        return error_response(PkgwallError::Storage(format!(
            "failed creating OCI upload file: {e}"
        )));
    }
    state.oci_upload_sessions.insert(
        upload_id.clone(),
        OciUploadSession {
            temp_path: tmp_path,
            bytes_written: 0,
            repo: repo.to_string(),
        },
    );

    Response::builder()
        .status(StatusCode::ACCEPTED)
        .header(
            header::LOCATION,
            format!("/v2/{repo}/blobs/uploads/{upload_id}"),
        )
        .header(HeaderName::from_static("docker-upload-uuid"), &upload_id)
        .header(header::RANGE, "0-0")
        .header(
            HeaderName::from_static("docker-distribution-api-version"),
            "registry/2.0",
        )
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub(crate) async fn handle_oci_blob_upload_patch(
    state: &ProtocolState,
    repo: &str,
    upload_id: &str,
    body: Body,
) -> Response {
    if let Err(e) = check_push_enabled(state) {
        return error_response(e);
    }
    let Some(mut sess) = state.oci_upload_sessions.get_mut(upload_id) else {
        return error_response(PkgwallError::NotFound(format!(
            "OCI upload session '{upload_id}' not found"
        )));
    };
    if sess.repo != repo {
        return error_response(PkgwallError::BadRequest(
            "OCI upload session repo mismatch".into(),
        ));
    }
    let bytes = match to_bytes(body, MAX_UPLOAD_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return error_response(PkgwallError::BadRequest(format!("upload chunk error: {e}")))
        }
    };
    let mut file = match tokio::fs::OpenOptions::new()
        .append(true)
        .open(&sess.temp_path)
        .await
    {
        Ok(f) => f,
        Err(e) => {
            return error_response(PkgwallError::Storage(format!(
                "failed opening OCI upload file: {e}"
            )))
        }
    };
    if let Err(e) = file.write_all(&bytes).await {
        return error_response(PkgwallError::Storage(format!(
            "failed appending OCI upload chunk: {e}"
        )));
    }
    let _ = file.flush().await;
    sess.bytes_written = sess.bytes_written.saturating_add(bytes.len() as u64);
    let end = sess.bytes_written.saturating_sub(1);

    Response::builder()
        .status(StatusCode::ACCEPTED)
        .header(
            header::LOCATION,
            format!("/v2/{repo}/blobs/uploads/{upload_id}"),
        )
        .header(HeaderName::from_static("docker-upload-uuid"), upload_id)
        .header(header::RANGE, format!("0-{end}"))
        .header(
            HeaderName::from_static("docker-distribution-api-version"),
            "registry/2.0",
        )
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub(crate) async fn handle_oci_blob_upload_put(
    state: &ProtocolState,
    repo: &str,
    upload_id: &str,
    digest_query: Option<&str>,
    body: Body,
    ctx: Option<&RequestContext>,
) -> Response {
    if let Err(e) = check_push_enabled(state) {
        return error_response(e);
    }
    let Some(digest_str) = digest_query else {
        return error_response(PkgwallError::BadRequest(
            "missing digest query parameter on OCI upload PUT".into(),
        ));
    };
    let expected = match BlobDigest::from_hex(digest_str) {
        Ok(d) => d,
        Err(e) => return error_response(e),
    };
    let Some((_, sess)) = state.oci_upload_sessions.remove(upload_id) else {
        return error_response(PkgwallError::NotFound(format!(
            "OCI upload session '{upload_id}' not found"
        )));
    };
    if sess.repo != repo {
        let _ = tokio::fs::remove_file(&sess.temp_path).await;
        return error_response(PkgwallError::BadRequest(
            "OCI upload session repo mismatch".into(),
        ));
    }

    let tail_bytes = match to_bytes(body, MAX_UPLOAD_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            let _ = tokio::fs::remove_file(&sess.temp_path).await;
            return error_response(PkgwallError::BadRequest(format!("upload tail error: {e}")));
        }
    };
    if !tail_bytes.is_empty() {
        let mut file = match tokio::fs::OpenOptions::new()
            .append(true)
            .open(&sess.temp_path)
            .await
        {
            Ok(f) => f,
            Err(e) => {
                let _ = tokio::fs::remove_file(&sess.temp_path).await;
                return error_response(PkgwallError::Storage(format!(
                    "failed opening OCI upload file: {e}"
                )));
            }
        };
        if let Err(e) = file.write_all(&tail_bytes).await {
            let _ = tokio::fs::remove_file(&sess.temp_path).await;
            return error_response(PkgwallError::Storage(format!(
                "failed writing OCI upload tail: {e}"
            )));
        }
        let _ = file.flush().await;
    }

    let blob_meta = match state
        .storage
        .commit_temp_file(&sess.temp_path, Some(&expected))
        .await
    {
        Ok(m) => m,
        Err(e) => {
            let _ = tokio::fs::remove_file(&sess.temp_path).await;
            return error_response(e);
        }
    };

    let now = Utc::now();
    let cache_path = format!("oci/{repo}/blobs/{}", blob_meta.digest.prefixed());
    let artifact = CachedArtifact {
        id: Uuid::new_v4().to_string(),
        ecosystem: Ecosystem::Oci,
        package_name: repo.to_string(),
        version: Some(blob_meta.digest.prefixed()),
        path: cache_path.clone(),
        digest: blob_meta.digest.clone(),
        size: blob_meta.size,
        content_type: "application/octet-stream".to_string(),
        etag: Some(format!("\"{}\"", blob_meta.digest.prefixed())),
        upstream_url: None,
        published_at: Some(now),
        license: None,
        fetched_at: now,
        expires_at: None,
        last_accessed_at: now,
        hit_count: 1,
        extra_json: Some(r#"{"hosted":true}"#.to_string()),
    };
    if let Err(e) = state.metadata.upsert_artifact(&artifact).await {
        return error_response(e);
    }

    let ev = AuditEvent {
        seq: 0,
        id: Uuid::new_v4().to_string(),
        timestamp: now,
        ecosystem: Ecosystem::Oci,
        package_name: repo.to_string(),
        version: Some(blob_meta.digest.prefixed()),
        action: "publish".to_string(),
        outcome: DecisionOutcome::Allow,
        rule_ids: Vec::new(),
        reason: format!("published OCI blob {cache_path}"),
        actor: ctx.and_then(|c| c.actor.clone()),
        client_ip: ctx.and_then(|c| c.client_ip.clone()),
        waiver_id: None,
        digest: Some(blob_meta.digest.prefixed()),
        prev_hash: String::new(),
        event_hash: String::new(),
    };
    let _ = state.metadata.append_chained_audit_event(ev).await;

    Response::builder()
        .status(StatusCode::CREATED)
        .header(
            header::LOCATION,
            format!("/v2/{repo}/blobs/{}", blob_meta.digest.prefixed()),
        )
        .header(
            HeaderName::from_static("docker-content-digest"),
            blob_meta.digest.prefixed(),
        )
        .header(
            HeaderName::from_static("docker-distribution-api-version"),
            "registry/2.0",
        )
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub(crate) async fn handle_oci_manifest_put(
    state: &ProtocolState,
    repo: &str,
    reference: &str,
    headers: &HeaderMap,
    body: Body,
    ctx: Option<&RequestContext>,
) -> Response {
    if let Err(e) = check_push_enabled(state) {
        return error_response(e);
    }
    let bytes = match to_bytes(body, 16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => {
            return error_response(PkgwallError::BadRequest(format!(
                "manifest body error: {e}"
            )))
        }
    };
    let expected = if reference.starts_with("sha256:") {
        match BlobDigest::from_hex(reference) {
            Ok(d) => Some(d),
            Err(e) => return error_response(e),
        }
    } else {
        None
    };

    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or("application/vnd.oci.image.manifest.v1+json")
        .to_string();

    let cache_path = format!("oci/{repo}/manifests/{reference}");
    let meta = match store_hosted_bytes(
        state,
        Ecosystem::Oci,
        repo,
        Some(reference),
        &cache_path,
        &content_type,
        bytes.clone(),
        expected.as_ref(),
        None,
        ctx,
        true,
    )
    .await
    {
        Ok(m) => m,
        Err(e) => return error_response(e),
    };

    // Also store by immutable digest path so digest pulls work seamlessly.
    let digest_path = format!("oci/{repo}/manifests/{}", meta.digest.prefixed());
    if digest_path != cache_path {
        let _ = store_hosted_bytes(
            state,
            Ecosystem::Oci,
            repo,
            Some(&meta.digest.prefixed()),
            &digest_path,
            &content_type,
            bytes.clone(),
            Some(&meta.digest),
            None,
            ctx,
            false,
        )
        .await;
    }

    // Index OCI 1.1 subject referrers if manifest declares `"subject": {"digest": "..."}`.
    if let Ok(doc) = serde_json::from_slice::<Value>(&bytes) {
        if let Some(subj_digest) = doc
            .pointer("/subject/digest")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            let artifact_type = doc
                .get("artifactType")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    doc.pointer("/config/mediaType")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                });
            let descriptor = OciReferrerDescriptor {
                media_type: doc
                    .get("mediaType")
                    .and_then(Value::as_str)
                    .unwrap_or(&content_type)
                    .to_string(),
                digest: meta.digest.prefixed(),
                size: meta.size,
                artifact_type,
                annotations: doc.get("annotations").cloned(),
            };
            let key = (repo.to_string(), subj_digest);
            let mut list = state.oci_referrers.entry(key).or_default();
            if !list.iter().any(|d| d.digest == descriptor.digest) {
                list.push(descriptor);
            }
        }
    }

    Response::builder()
        .status(StatusCode::CREATED)
        .header(
            header::LOCATION,
            format!("/v2/{repo}/manifests/{}", meta.digest.prefixed()),
        )
        .header(
            HeaderName::from_static("docker-content-digest"),
            meta.digest.prefixed(),
        )
        .header(
            HeaderName::from_static("docker-distribution-api-version"),
            "registry/2.0",
        )
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

// ---------------------------------------------------------------------------
// 2. npm Hosted Publish (`PUT /npm/{*package}`)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_npm_publish(
    state: &ProtocolState,
    package_name: &str,
    body: Body,
    ctx: Option<&RequestContext>,
) -> Response {
    if let Err(e) = check_push_enabled(state) {
        return error_response(e);
    }
    let bytes = match to_bytes(body, MAX_JSON_UPLOAD_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return error_response(PkgwallError::BadRequest(format!(
                "npm publish body error: {e}"
            )))
        }
    };
    let mut incoming: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            return error_response(PkgwallError::BadRequest(format!(
                "invalid npm publish JSON: {e}"
            )))
        }
    };

    // Store base64 `_attachments` tarballs into CAS.
    if let Some(attachments) = incoming.get("_attachments").and_then(Value::as_object) {
        for (filename, att_val) in attachments {
            if filename.contains('/') || filename.contains("..") {
                return error_response(PkgwallError::BadRequest(format!(
                    "invalid attachment filename: {filename}"
                )));
            }
            let Some(b64_data) = att_val.get("data").and_then(Value::as_str) else {
                continue;
            };
            let decoded = match B64.decode(b64_data.trim()) {
                Ok(d) => d,
                Err(e) => {
                    return error_response(PkgwallError::BadRequest(format!(
                        "invalid base64 tarball attachment {filename}: {e}"
                    )))
                }
            };
            let ver = crate::npm::extract_version_from_tarball(package_name, filename);
            let cache_path = format!("npm/{package_name}/-/{filename}");
            if let Err(e) = store_hosted_bytes(
                state,
                Ecosystem::Npm,
                package_name,
                ver.as_deref(),
                &cache_path,
                "application/gzip",
                Bytes::from(decoded),
                None,
                None,
                ctx,
                true,
            )
            .await
            {
                return error_response(e);
            }
        }
    }

    if let Some(obj) = incoming.as_object_mut() {
        obj.remove("_attachments");
    }

    // Merge into existing packument in CAS if present.
    let packument_path = format!("npm/{package_name}/packument.json");
    let now_rfc3339 = Utc::now().to_rfc3339();
    let mut merged = match crate::load_cached_artifact_bytes(
        state,
        Ecosystem::Npm,
        &packument_path,
        MAX_JSON_UPLOAD_BYTES,
    )
    .await
    {
        Some((_, existing_bytes)) => serde_json::from_slice::<Value>(&existing_bytes)
            .unwrap_or_else(
                |_| json!({ "name": package_name, "versions": {}, "dist-tags": {}, "time": {} }),
            ),
        None => json!({ "name": package_name, "versions": {}, "dist-tags": {}, "time": {} }),
    };

    let mut published_versions = Vec::new();
    if let Some(in_versions) = incoming.get("versions").and_then(Value::as_object) {
        let target_versions = merged.as_object_mut().and_then(|o| {
            o.entry("versions")
                .or_insert_with(|| json!({}))
                .as_object_mut()
        });
        if let Some(tv) = target_versions {
            for (k, v) in in_versions {
                published_versions.push(k.clone());
                tv.insert(k.clone(), v.clone());
            }
        }
    }
    if let Some(in_tags) = incoming.get("dist-tags").and_then(Value::as_object) {
        let target_tags = merged.as_object_mut().and_then(|o| {
            o.entry("dist-tags")
                .or_insert_with(|| json!({}))
                .as_object_mut()
        });
        if let Some(tt) = target_tags {
            for (k, v) in in_tags {
                tt.insert(k.clone(), v.clone());
            }
        }
    }
    if let Some(target_time) = merged
        .as_object_mut()
        .and_then(|o| o.entry("time").or_insert_with(|| json!({})).as_object_mut())
    {
        if let Some(in_time) = incoming.get("time").and_then(Value::as_object) {
            for (k, v) in in_time {
                target_time.insert(k.clone(), v.clone());
            }
        }
        for ver in &published_versions {
            target_time
                .entry(ver.clone())
                .or_insert_with(|| Value::String(now_rfc3339.clone()));
        }
    }

    let serialized = match serde_json::to_vec(&merged) {
        Ok(b) => Bytes::from(b),
        Err(e) => return error_response(PkgwallError::Internal(e.to_string())),
    };

    for path in [
        &packument_path,
        &format!("npm/{package_name}/packument.install-v1.json"),
    ] {
        if let Err(e) = store_hosted_bytes(
            state,
            Ecosystem::Npm,
            package_name,
            None,
            path,
            "application/json",
            serialized.clone(),
            None,
            None,
            ctx,
            false,
        )
        .await
        {
            return error_response(e);
        }
    }
    invalidate_rewritten_cache_for(state, &format!("npm/{package_name}/"));

    (
        StatusCode::CREATED,
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"ok":true}"#,
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// 3. PyPI Hosted Publish (`POST /pypi/` / `POST /pypi/legacy/` / `PUT /pypi/upload/...`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct HostedPypiEntry {
    pub filename: String,
    pub sha256: String,
    pub requires_python: Option<String>,
    pub upload_time: String,
}

struct MultipartPart {
    name: String,
    filename: Option<String>,
    data: Vec<u8>,
}

type MultipartPartTuple = (String, Option<String>, Vec<u8>);

pub(crate) fn parse_multipart_form_data(
    content_type: &str,
    body: &[u8],
) -> Result<Vec<MultipartPartTuple>, PkgwallError> {
    let boundary = content_type
        .split(';')
        .find_map(|part| {
            let trimmed = part.trim();
            trimmed
                .strip_prefix("boundary=")
                .map(|b| b.trim_matches('"').trim().to_string())
        })
        .filter(|b| !b.is_empty())
        .ok_or_else(|| {
            PkgwallError::BadRequest("multipart Content-Type missing boundary".into())
        })?;

    let parts = parse_multipart_parts(&boundary, body)?;
    Ok(parts
        .into_iter()
        .map(|p| (p.name, p.filename, p.data))
        .collect())
}

fn parse_multipart_parts(boundary: &str, body: &[u8]) -> Result<Vec<MultipartPart>, PkgwallError> {
    let delim = format!("--{boundary}").into_bytes();
    let mut positions = Vec::new();
    let mut idx = 0usize;
    while idx + delim.len() <= body.len() {
        if let Some(rel) = find_subslice(&body[idx..], &delim) {
            positions.push(idx + rel);
            idx = idx + rel + delim.len();
        } else {
            break;
        }
    }
    if positions.len() < 2 {
        return Err(PkgwallError::BadRequest(
            "malformed multipart/form-data payload".into(),
        ));
    }

    let mut out = Vec::new();
    for win in positions.windows(2) {
        let mut start = win[0] + delim.len();
        if body[start..].starts_with(b"--") {
            break;
        }
        if body[start..].starts_with(b"\r\n") {
            start += 2;
        } else if body[start..].starts_with(b"\n") {
            start += 1;
        }
        let mut end = win[1];
        if end >= 2 && &body[end - 2..end] == b"\r\n" {
            end -= 2;
        } else if end >= 1 && body[end - 1] == b'\n' {
            end -= 1;
        }
        if start > end {
            continue;
        }
        let part_bytes = &body[start..end];
        let (hdr_end, sep_len) = if let Some(pos) = find_subslice(part_bytes, b"\r\n\r\n") {
            (pos, 4)
        } else if let Some(pos) = find_subslice(part_bytes, b"\n\n") {
            (pos, 2)
        } else {
            continue;
        };

        let hdr_str = String::from_utf8_lossy(&part_bytes[..hdr_end]);
        let payload = part_bytes[hdr_end + sep_len..].to_vec();
        let mut field_name = None;
        let mut filename = None;
        for line in hdr_str.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-disposition") {
                    for param in v.split(';') {
                        let p = param.trim();
                        if let Some(val) = p.strip_prefix("name=") {
                            field_name = Some(val.trim_matches('"').to_string());
                        } else if let Some(val) = p.strip_prefix("filename=") {
                            filename = Some(val.trim_matches('"').to_string());
                        }
                    }
                }
            }
        }
        if let Some(name) = field_name {
            out.push(MultipartPart {
                name,
                filename,
                data: payload,
            });
        }
    }
    Ok(out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub(crate) async fn handle_pypi_multipart_upload(
    state: &ProtocolState,
    headers: &HeaderMap,
    body: Body,
    ctx: Option<&RequestContext>,
) -> Response {
    if let Err(e) = check_push_enabled(state) {
        return error_response(e);
    }
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let bytes = match to_bytes(body, MAX_UPLOAD_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return error_response(PkgwallError::BadRequest(format!(
                "PyPI upload body error: {e}"
            )))
        }
    };
    let parts = match parse_multipart_form_data(ct, &bytes) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };

    let mut pkg_name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut requires_python: Option<String> = None;
    let mut file_info: Option<(String, Vec<u8>)> = None;

    for (name, filename, data) in parts {
        match name.as_str() {
            "name" => {
                let val = String::from_utf8_lossy(&data).trim().to_string();
                if !val.is_empty() {
                    pkg_name = Some(val);
                }
            }
            "version" => {
                let val = String::from_utf8_lossy(&data).trim().to_string();
                if !val.is_empty() {
                    version = Some(val);
                }
            }
            "requires_python" => {
                let val = String::from_utf8_lossy(&data).trim().to_string();
                if !val.is_empty() {
                    requires_python = Some(val);
                }
            }
            "content" => {
                let fname = filename.unwrap_or_else(|| "package.whl".to_string());
                file_info = Some((fname, data));
            }
            _ => {}
        }
    }

    let Some((filename, file_bytes)) = file_info else {
        return error_response(PkgwallError::BadRequest(
            "multipart PyPI upload missing 'content' file part".into(),
        ));
    };

    let raw_name = pkg_name.unwrap_or_else(|| {
        crate::pypi::extract_package_and_version_from_filename(&filename, None)
            .map(|(p, _)| p)
            .unwrap_or_else(|| "unknown".to_string())
    });
    let norm_pkg = match crate::pypi::normalize_pep503(&raw_name) {
        Ok(n) => n,
        Err(msg) => return error_response(PkgwallError::BadRequest(msg)),
    };
    let ver = version.or_else(|| {
        crate::pypi::extract_package_and_version_from_filename(&filename, Some(&norm_pkg))
            .map(|(_, v)| v)
    });

    if let Err(e) = persist_hosted_pypi_file(
        state,
        &norm_pkg,
        ver.as_deref(),
        &filename,
        Bytes::from(file_bytes),
        requires_python,
        ctx,
    )
    .await
    {
        return error_response(e);
    }

    (StatusCode::OK, "OK").into_response()
}

pub(crate) async fn handle_pypi_direct_upload(
    state: &ProtocolState,
    package: &str,
    filename: &str,
    body: Body,
    ctx: Option<&RequestContext>,
) -> Response {
    if let Err(e) = check_push_enabled(state) {
        return error_response(e);
    }
    let norm_pkg = match crate::pypi::normalize_pep503(package) {
        Ok(n) => n,
        Err(msg) => return error_response(PkgwallError::BadRequest(msg)),
    };
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
    {
        return error_response(PkgwallError::BadRequest(format!(
            "invalid PyPI filename: {filename}"
        )));
    }
    let bytes = match to_bytes(body, MAX_UPLOAD_BYTES).await {
        Ok(b) => b,
        Err(e) => return error_response(PkgwallError::BadRequest(format!("upload error: {e}"))),
    };
    let ver = crate::pypi::extract_package_and_version_from_filename(filename, Some(&norm_pkg))
        .map(|(_, v)| v);
    if let Err(e) =
        persist_hosted_pypi_file(state, &norm_pkg, ver.as_deref(), filename, bytes, None, ctx).await
    {
        return error_response(e);
    }
    (StatusCode::CREATED, "Created").into_response()
}

async fn persist_hosted_pypi_file(
    state: &ProtocolState,
    norm_pkg: &str,
    version: Option<&str>,
    filename: &str,
    data: Bytes,
    requires_python: Option<String>,
    ctx: Option<&RequestContext>,
) -> Result<(), PkgwallError> {
    let cache_path = format!("pypi/packages/{norm_pkg}/{filename}");
    let meta = store_hosted_bytes(
        state,
        Ecosystem::Pypi,
        norm_pkg,
        version,
        &cache_path,
        "application/octet-stream",
        data,
        None,
        None,
        ctx,
        true,
    )
    .await?;

    let index_path = format!("pypi/hosted/{norm_pkg}.json");
    let mut entries: Vec<HostedPypiEntry> = match crate::load_cached_artifact_bytes(
        state,
        Ecosystem::Pypi,
        &index_path,
        MAX_JSON_UPLOAD_BYTES,
    )
    .await
    {
        Some((_, b)) => serde_json::from_slice(&b).unwrap_or_default(),
        None => Vec::new(),
    };
    entries.retain(|e| e.filename != filename);
    entries.push(HostedPypiEntry {
        filename: filename.to_string(),
        sha256: meta.digest.hex().to_string(),
        requires_python,
        upload_time: Utc::now().to_rfc3339(),
    });
    let index_bytes = Bytes::from(
        serde_json::to_vec(&entries).map_err(|e| PkgwallError::Internal(e.to_string()))?,
    );
    store_hosted_bytes(
        state,
        Ecosystem::Pypi,
        norm_pkg,
        None,
        &index_path,
        "application/json",
        index_bytes,
        None,
        None,
        ctx,
        false,
    )
    .await?;
    invalidate_rewritten_cache_for(state, &format!("pypi/simple/{norm_pkg}"));
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Cargo Hosted Publish (`PUT /cargo/api/v1/crates/new`)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_cargo_publish(
    state: &ProtocolState,
    body: Body,
    ctx: Option<&RequestContext>,
) -> Response {
    if let Err(e) = check_push_enabled(state) {
        return error_response(e);
    }
    let bytes = match to_bytes(body, MAX_UPLOAD_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return error_response(PkgwallError::BadRequest(format!(
                "cargo publish body error: {e}"
            )))
        }
    };
    if bytes.len() < 8 {
        return error_response(PkgwallError::BadRequest(
            "cargo publish payload too short".into(),
        ));
    }
    let meta_len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if 4 + meta_len + 4 > bytes.len() {
        return error_response(PkgwallError::BadRequest(
            "invalid cargo publish metadata length".into(),
        ));
    }
    let meta_json: Value = match serde_json::from_slice(&bytes[4..4 + meta_len]) {
        Ok(v) => v,
        Err(e) => {
            return error_response(PkgwallError::BadRequest(format!(
                "invalid cargo publish metadata JSON: {e}"
            )))
        }
    };
    let crate_len_off = 4 + meta_len;
    let crate_len = u32::from_le_bytes([
        bytes[crate_len_off],
        bytes[crate_len_off + 1],
        bytes[crate_len_off + 2],
        bytes[crate_len_off + 3],
    ]) as usize;
    let crate_start = crate_len_off + 4;
    if crate_start + crate_len > bytes.len() {
        return error_response(PkgwallError::BadRequest(
            "invalid cargo publish crate length".into(),
        ));
    }
    let crate_bytes = bytes.slice(crate_start..crate_start + crate_len);

    let Some(name) = meta_json
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return error_response(PkgwallError::BadRequest(
            "cargo publish missing crate name".into(),
        ));
    };
    let Some(vers) = meta_json
        .get("vers")
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return error_response(PkgwallError::BadRequest(
            "cargo publish missing crate version".into(),
        ));
    };

    let crate_cache_path = format!("crates/{name}/{name}-{vers}.crate");
    let blob_meta = match store_hosted_bytes(
        state,
        Ecosystem::Cargo,
        &name,
        Some(&vers),
        &crate_cache_path,
        "application/gzip",
        crate_bytes,
        None,
        meta_json
            .get("license")
            .and_then(Value::as_str)
            .map(str::to_string),
        ctx,
        true,
    )
    .await
    {
        Ok(m) => m,
        Err(e) => return error_response(e),
    };

    let prefix = crate::cargo_idx::canonical_index_prefix(&name.to_ascii_lowercase());
    let index_cache_path = format!("index/{prefix}");
    let mut lines: Vec<String> = match crate::load_cached_artifact_bytes(
        state,
        Ecosystem::Cargo,
        &index_cache_path,
        MAX_JSON_UPLOAD_BYTES,
    )
    .await
    {
        Some((_, b)) => String::from_utf8_lossy(&b)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter(|l| {
                serde_json::from_str::<Value>(l)
                    .ok()
                    .and_then(|v| {
                        v.get("vers")
                            .and_then(Value::as_str)
                            .map(|s| s != vers.as_str())
                    })
                    .unwrap_or(true)
            })
            .map(str::to_string)
            .collect(),
        None => Vec::new(),
    };

    let mut idx_entry = Map::new();
    idx_entry.insert("name".into(), Value::String(name.clone()));
    idx_entry.insert("vers".into(), Value::String(vers));
    idx_entry.insert(
        "deps".into(),
        meta_json.get("deps").cloned().unwrap_or_else(|| json!([])),
    );
    idx_entry.insert("cksum".into(), Value::String(blob_meta.digest.hex().into()));
    idx_entry.insert(
        "features".into(),
        meta_json
            .get("features")
            .cloned()
            .unwrap_or_else(|| json!({})),
    );
    idx_entry.insert("yanked".into(), Value::Bool(false));
    idx_entry.insert("pubtime".into(), Value::String(Utc::now().to_rfc3339()));
    if let Ok(line) = serde_json::to_string(&Value::Object(idx_entry)) {
        lines.push(line);
    }
    let mut ndjson = lines.join("\n");
    ndjson.push('\n');

    if let Err(e) = store_hosted_bytes(
        state,
        Ecosystem::Cargo,
        &name,
        None,
        &index_cache_path,
        "text/plain; charset=utf-8",
        Bytes::from(ndjson),
        None,
        None,
        ctx,
        false,
    )
    .await
    {
        return error_response(e);
    }

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"warnings":{"invalid_categories":[],"invalid_badges":[],"other":[]}}"#,
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// 5. Maven 2 Hosted Publish (`PUT /maven/{*path}`)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_maven_put(
    state: &ProtocolState,
    clean_path: &str,
    body: Body,
    ctx: Option<&RequestContext>,
) -> Response {
    if let Err(e) = check_push_enabled(state) {
        return error_response(e);
    }
    let bytes = match to_bytes(body, MAX_UPLOAD_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return error_response(PkgwallError::BadRequest(format!("maven upload error: {e}")))
        }
    };
    let segments: Vec<&str> = clean_path.split('/').collect();
    let (pkg_name, version) = if segments.len() >= 4 {
        let n = segments.len();
        (
            format!("{}:{}", segments[..n - 3].join("."), segments[n - 3]),
            Some(segments[n - 2].to_string()),
        )
    } else {
        ("maven-metadata".to_string(), None)
    };
    let ct = crate::maven::maven_content_type(segments.last().copied().unwrap_or(""));
    if let Err(e) = store_hosted_bytes(
        state,
        Ecosystem::Maven,
        &pkg_name,
        version.as_deref(),
        clean_path,
        ct,
        bytes,
        None,
        None,
        ctx,
        true,
    )
    .await
    {
        return error_response(e);
    }
    (StatusCode::CREATED, "Created").into_response()
}

// ---------------------------------------------------------------------------
// 6. NuGet Hosted Publish (`PUT`/`POST /nuget/api/v2/package`)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_nuget_push(
    state: &ProtocolState,
    headers: &HeaderMap,
    body: Body,
    ctx: Option<&RequestContext>,
) -> Response {
    if let Err(e) = check_push_enabled(state) {
        return error_response(e);
    }
    let raw = match to_bytes(body, MAX_UPLOAD_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return error_response(PkgwallError::BadRequest(format!(
                "nuget push body error: {e}"
            )))
        }
    };

    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let nupkg_bytes: Bytes = if ct.to_ascii_lowercase().contains("multipart/form-data") {
        let parts = match parse_multipart_form_data(ct, &raw) {
            Ok(p) => p,
            Err(e) => return error_response(e),
        };
        let Some((_, _, data)) = parts
            .into_iter()
            .find(|(name, _, _)| name == "package" || name == "file")
        else {
            return error_response(PkgwallError::BadRequest(
                "multipart NuGet push missing 'package' field".into(),
            ));
        };
        Bytes::from(data)
    } else {
        raw
    };

    let (pkg_id, pkg_ver, nuspec_bytes) = match extract_nuspec_from_nupkg(&nupkg_bytes) {
        Ok(v) => v,
        Err(e) => return error_response(e),
    };
    let lower_id = pkg_id.to_ascii_lowercase();
    let lower_ver = pkg_ver.to_ascii_lowercase();

    let nupkg_path =
        format!("nuget/v3-flatcontainer/{lower_id}/{lower_ver}/{lower_id}.{lower_ver}.nupkg");
    if let Err(e) = store_hosted_bytes(
        state,
        Ecosystem::Nuget,
        &lower_id,
        Some(&pkg_ver),
        &nupkg_path,
        "application/zip",
        nupkg_bytes,
        None,
        None,
        ctx,
        true,
    )
    .await
    {
        return error_response(e);
    }

    let nuspec_path = format!("nuget/v3-flatcontainer/{lower_id}/{lower_ver}/{lower_id}.nuspec");
    let _ = store_hosted_bytes(
        state,
        Ecosystem::Nuget,
        &lower_id,
        Some(&pkg_ver),
        &nuspec_path,
        "application/xml",
        Bytes::from(nuspec_bytes),
        None,
        None,
        ctx,
        false,
    )
    .await;

    let index_path = format!("nuget/v3-flatcontainer/{lower_id}/index.json");
    let mut versions: Vec<String> = match crate::load_cached_artifact_bytes(
        state,
        Ecosystem::Nuget,
        &index_path,
        MAX_JSON_UPLOAD_BYTES,
    )
    .await
    {
        Some((_, b)) => serde_json::from_slice::<Value>(&b)
            .ok()
            .and_then(|v| v.get("versions")?.as_array().cloned())
            .map(|arr| {
                arr.into_iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        None => Vec::new(),
    };
    if !versions.iter().any(|v| v.eq_ignore_ascii_case(&pkg_ver)) {
        versions.push(pkg_ver);
    }
    let idx_json = Bytes::from(json!({ "versions": versions }).to_string());
    if let Err(e) = store_hosted_bytes(
        state,
        Ecosystem::Nuget,
        &lower_id,
        None,
        &index_path,
        "application/json",
        idx_json,
        None,
        None,
        ctx,
        false,
    )
    .await
    {
        return error_response(e);
    }

    (StatusCode::CREATED, "Created").into_response()
}

fn extract_nuspec_from_nupkg(bytes: &[u8]) -> Result<(String, String, Vec<u8>), PkgwallError> {
    let cursor = std::io::Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor)
        .map_err(|e| PkgwallError::BadRequest(format!("invalid .nupkg zip: {e}")))?;
    let mut nuspec_raw = None;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| PkgwallError::BadRequest(format!("invalid .nupkg entry {i}: {e}")))?;
        let name = entry
            .name()
            .map_err(|e| PkgwallError::BadRequest(format!("invalid .nupkg entry name: {e}")))?
            .into_owned();
        if !entry.is_dir() && name.ends_with(".nuspec") && !name.contains('/') {
            let mut buf = Vec::with_capacity((entry.size() as usize).min(1024 * 1024));
            entry
                .read_to_end(&mut buf)
                .map_err(|e| PkgwallError::BadRequest(format!("failed reading {name}: {e}")))?;
            nuspec_raw = Some(buf);
            break;
        }
    }
    let nuspec_bytes = nuspec_raw.ok_or_else(|| {
        PkgwallError::BadRequest(".nupkg archive does not contain a top-level .nuspec".into())
    })?;

    let mut reader = Reader::from_reader(nuspec_bytes.as_slice());
    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut pkg_id = None;
    let mut pkg_ver = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => {
                stack.push(e.name().as_ref().to_owned());
                current.clear();
            }
            Ok(Event::Text(e)) => {
                current.push_str(&e.xml_content(quick_xml::XmlVersion::default()));
            }
            Ok(Event::End(_)) => {
                let val = current.trim().to_string();
                if let Some(tag) = stack.last() {
                    if stack.len() >= 2 && stack[stack.len() - 2] == "metadata" {
                        if tag == "id" && !val.is_empty() {
                            pkg_id = Some(val);
                        } else if tag == "version" && !val.is_empty() {
                            pkg_ver = Some(val);
                        }
                    }
                }
                stack.pop();
                current.clear();
            }
            Ok(_) => {}
            Err(e) => {
                return Err(PkgwallError::BadRequest(format!(
                    "malformed .nuspec XML: {e}"
                )))
            }
        }
        buf.clear();
    }

    let id = pkg_id.ok_or_else(|| PkgwallError::BadRequest(".nuspec missing <id>".into()))?;
    let ver =
        pkg_ver.ok_or_else(|| PkgwallError::BadRequest(".nuspec missing <version>".into()))?;
    Ok((id, ver, nuspec_bytes))
}
