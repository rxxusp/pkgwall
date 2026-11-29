use axum::body::Body;
use axum::extract::{Path as AxumPath, Query as AxumQuery, State};
use axum::http::{header, HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use flate2::write::GzEncoder;
use flate2::Compression;
use futures_util::stream;
use jsonwebtoken::{encode, EncodingKey, Header};
use md5::Md5;
use pkgwall_core::{
    AdvisoryRecord, ApiTokenConfig, AuthConfig, Ecosystem, OidcConfig, PkgwallConfig, Severity,
};
use pkgwall_firewall::SupplyChainFirewall;
use pkgwall_meta::SqliteMetadataStore;
use pkgwall_proxy::StreamingProxy;
use pkgwall_server::{build_router, hash_token_hex, ServerState};
use pkgwall_storage::LocalBlobStore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;

struct RunningServer {
    base_url: String,
    state: ServerState,
    _handle: tokio::task::JoinHandle<()>,
}

async fn start_pkgwall_server(config: PkgwallConfig, tmp_root: &std::path::Path) -> RunningServer {
    let mut cfg = config;
    cfg.storage = pkgwall_core::StorageConfig::Local {
        root: tmp_root.join("blobs"),
        max_size_bytes: None,
    };
    cfg.metadata = pkgwall_core::MetadataConfig::Sqlite {
        path: tmp_root.join("pkgwall.db"),
    };
    let config_arc = Arc::new(cfg);

    let storage =
        Arc::new(LocalBlobStore::open(tmp_root.join("blobs"), None).expect("open LocalBlobStore"));
    let metadata = Arc::new(
        SqliteMetadataStore::open(tmp_root.join("pkgwall.db")).expect("open SqliteMetadataStore"),
    );
    let telemetry = Arc::new(pkgwall_core::Telemetry::new());
    let firewall = Arc::new(SupplyChainFirewall::new(
        config_arc.policy.clone(),
        metadata.clone(),
        telemetry.clone(),
    ));
    let proxy = Arc::new(
        StreamingProxy::new(
            config_arc.clone(),
            storage.clone(),
            metadata.clone(),
            telemetry.clone(),
        )
        .expect("create StreamingProxy"),
    );

    let state = ServerState::new(config_arc, storage, metadata, proxy, firewall, telemetry);
    let app = build_router(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind pkgwall listener");
    let addr = listener.local_addr().expect("local_addr");
    let base_url = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    RunningServer {
        base_url,
        state,
        _handle: handle,
    }
}

fn base_test_config() -> PkgwallConfig {
    let mut cfg = PkgwallConfig::default();
    cfg.policy.malware.enabled = true;
    cfg.policy.malware.feeds = Vec::new();
    cfg
}

fn make_tgz(files: &[(&str, &[u8])]) -> Vec<u8> {
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar = tar::Builder::new(encoder);
    for (path, content) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, path, *content)
            .expect("append tar entry");
    }
    let encoder = tar.into_inner().expect("finish tar");
    encoder.finish().expect("finish gzip")
}

fn make_wheel_zip(pkg_name: &str, version: &str) -> Vec<u8> {
    let buf = std::io::Cursor::new(Vec::new());
    let mut writer = zip::ZipWriter::new(buf);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    let mod_name = pkg_name.replace('-', "_");
    writer
        .start_file(format!("{mod_name}/__init__.py"), opts)
        .expect("start __init__.py");
    writer
        .write_all(format!("__version__ = \"{version}\"\n").as_bytes())
        .expect("write __init__.py");

    let dist_info = format!("{mod_name}-{version}.dist-info");
    writer
        .start_file(format!("{dist_info}/METADATA"), opts)
        .expect("start METADATA");
    writer
        .write_all(
            format!("Metadata-Version: 2.1\nName: {pkg_name}\nVersion: {version}\n").as_bytes(),
        )
        .expect("write METADATA");

    writer
        .start_file(format!("{dist_info}/WHEEL"), opts)
        .expect("start WHEEL");
    writer
        .write_all(b"Wheel-Version: 1.0\nGenerator: pkgwall-e2e\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        .expect("write WHEEL");

    writer
        .start_file(format!("{dist_info}/RECORD"), opts)
        .expect("start RECORD");
    writer.write_all(b"").expect("write RECORD");

    writer.finish().expect("finish wheel zip").into_inner()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn sha1_hex(data: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn md5_hex(data: &[u8]) -> String {
    let mut h = Md5::new();
    h.update(data);
    hex::encode(h.finalize())
}

// ---------------------------------------------------------------------------
// 1. OCI / Docker Registry v2 E2E
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockOciState {
    auth_realm: String,
    expected_token: String,
    token_hits: Arc<AtomicUsize>,
    blob_hits: Arc<AtomicUsize>,
    blob_bytes: Arc<Vec<u8>>,
    blob_digest: String,
    index_bytes: Arc<Vec<u8>>,
    index_digest: String,
    manifest_bytes: Arc<Vec<u8>>,
    manifest_digest: String,
}

#[derive(Deserialize)]
struct OciTokenQuery {
    service: Option<String>,
    scope: Option<String>,
}

async fn mock_oci_token(
    State(state): State<MockOciState>,
    AxumQuery(q): AxumQuery<OciTokenQuery>,
) -> Response {
    state.token_hits.fetch_add(1, Ordering::SeqCst);
    assert_eq!(q.service.as_deref(), Some("pkgwall-registry"));
    assert!(q.scope.as_deref().unwrap_or("").contains("library/demo"));
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::json!({
            "token": state.expected_token,
            "expires_in": 300
        })
        .to_string(),
    )
        .into_response()
}

fn check_oci_bearer(headers: &HeaderMap, state: &MockOciState) -> Option<Response> {
    let expected = format!("Bearer {}", state.expected_token);
    let authed = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some(expected.as_str());
    if authed {
        return None;
    }
    let challenge = format!(
        "Bearer realm=\"{}\",service=\"pkgwall-registry\",scope=\"repository:library/demo:pull\"",
        state.auth_realm
    );
    Some(
        (
            StatusCode::UNAUTHORIZED,
            [
                (header::WWW_AUTHENTICATE, challenge.as_str()),
                (header::CONTENT_TYPE, "application/json"),
            ],
            r#"{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}"#,
        )
            .into_response(),
    )
}

async fn mock_oci_manifest(
    State(state): State<MockOciState>,
    AxumPath(reference): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(unauth) = check_oci_bearer(&headers, &state) {
        return unauth;
    }
    if reference == "multiarch" || reference == state.index_digest {
        return (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    "application/vnd.oci.image.index.v1+json",
                ),
                (
                    HeaderName::from_static("docker-content-digest"),
                    state.index_digest.as_str(),
                ),
            ],
            state.index_bytes.as_ref().clone(),
        )
            .into_response();
    }
    if reference == "v1" || reference == state.manifest_digest || reference == "pwned" {
        return (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    "application/vnd.oci.image.manifest.v1+json",
                ),
                (
                    HeaderName::from_static("docker-content-digest"),
                    state.manifest_digest.as_str(),
                ),
            ],
            state.manifest_bytes.as_ref().clone(),
        )
            .into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn mock_oci_blob(
    State(state): State<MockOciState>,
    AxumPath(digest): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(unauth) = check_oci_bearer(&headers, &state) {
        return unauth;
    }
    if digest != state.blob_digest {
        return StatusCode::NOT_FOUND.into_response();
    }
    state.blob_hits.fetch_add(1, Ordering::SeqCst);
    let data = state.blob_bytes.clone();
    let total = data.len();
    let chunk_stream = stream::iter((0..total).step_by(64 * 1024).map(move |start| {
        let end = (start + 64 * 1024).min(total);
        Ok::<Bytes, std::io::Error>(Bytes::copy_from_slice(&data[start..end]))
    }));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, total.to_string())
        .header(
            HeaderName::from_static("docker-content-digest"),
            state.blob_digest.as_str(),
        )
        .body(Body::from_stream(chunk_stream))
        .unwrap()
}

#[tokio::test]
async fn e2e_oci_registry_v2() {
    let blob_len = 8 * 1024 * 1024usize;
    let blob_vec: Vec<u8> = (0..blob_len).map(|i| ((i * 31) ^ (i >> 8)) as u8).collect();
    let blob_digest = format!("sha256:{}", sha256_hex(&blob_vec));

    let single_manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": blob_digest,
            "size": blob_len
        },
        "layers": []
    }))
    .unwrap();
    let manifest_digest = format!("sha256:{}", sha256_hex(&single_manifest));

    let image_index = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": manifest_digest,
            "size": single_manifest.len(),
            "platform": { "architecture": "amd64", "os": "linux" }
        }]
    }))
    .unwrap();
    let index_digest = format!("sha256:{}", sha256_hex(&image_index));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let upstream_base = format!("http://{upstream_addr}");

    let token_hits = Arc::new(AtomicUsize::new(0));
    let blob_hits = Arc::new(AtomicUsize::new(0));
    let mock_state = MockOciState {
        auth_realm: format!("{upstream_base}/token"),
        expected_token: "ephemeral-oci-jwt-token".to_string(),
        token_hits: token_hits.clone(),
        blob_hits: blob_hits.clone(),
        blob_bytes: Arc::new(blob_vec.clone()),
        blob_digest: blob_digest.clone(),
        index_bytes: Arc::new(image_index.clone()),
        index_digest: index_digest.clone(),
        manifest_bytes: Arc::new(single_manifest.clone()),
        manifest_digest: manifest_digest.clone(),
    };

    let mock_app = Router::new()
        .route("/token", get(mock_oci_token))
        .route(
            "/v2/library/demo/manifests/{reference}",
            get(mock_oci_manifest),
        )
        .route("/v2/library/demo/blobs/{digest}", get(mock_oci_blob))
        .with_state(mock_state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut cfg = base_test_config();
    cfg.upstreams.oci.default_registry = upstream_base;
    let srv = start_pkgwall_server(cfg, tmp.path()).await;

    // Seed malicious OCI advisory for `library/demo` tag `pwned`.
    srv.state
        .metadata
        .upsert_advisories(&[AdvisoryRecord {
            id: "MAL-2026-OCI-1".to_string(),
            ecosystem: Ecosystem::Oci,
            package_name: "library/demo".to_string(),
            affected_versions: vec!["pwned".to_string()],
            severity: Severity::Critical,
            cvss_score: Some(10.0),
            is_malicious: true,
            summary: "Malicious container image tag".to_string(),
            source: "openssf".to_string(),
            reference_url: None,
            published_at: Some(Utc::now() - ChronoDuration::days(10)),
            updated_at: Utc::now(),
        }])
        .await
        .unwrap();

    let client = reqwest::Client::new();

    // 1. /v2/ ping
    let ping = client
        .get(format!("{}/v2/", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(ping.status(), StatusCode::OK);
    assert_eq!(
        ping.headers()
            .get("docker-distribution-api-version")
            .unwrap(),
        "registry/2.0"
    );

    // 2. Multi-arch OCI Image Index triggers 401 -> Bearer token exchange -> 200 OK
    let idx_resp = client
        .get(format!(
            "{}/v2/library/demo/manifests/multiarch",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(idx_resp.status(), StatusCode::OK);
    assert_eq!(
        idx_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/vnd.oci.image.index.v1+json"
    );
    assert_eq!(
        idx_resp.headers().get("docker-content-digest").unwrap(),
        index_digest.as_str()
    );
    assert_eq!(
        idx_resp.bytes().await.unwrap().as_ref(),
        image_index.as_slice()
    );
    assert_eq!(token_hits.load(Ordering::SeqCst), 1);

    // 3. Single-arch manifest (uses cached Bearer token -> token_hits stays 1)
    let man_resp = client
        .get(format!("{}/v2/library/demo/manifests/v1", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(man_resp.status(), StatusCode::OK);
    assert_eq!(
        man_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/vnd.oci.image.manifest.v1+json"
    );
    assert_eq!(
        man_resp.headers().get("docker-content-digest").unwrap(),
        manifest_digest.as_str()
    );
    assert_eq!(token_hits.load(Ordering::SeqCst), 1);

    // 4. 8 MiB streaming blob: cold MISS -> warm HIT -> Range 206 -> invalid Range 416
    let blob_url = format!("{}/v2/library/demo/blobs/{blob_digest}", srv.base_url);
    let cold = client.get(&blob_url).send().await.unwrap();
    assert_eq!(cold.status(), StatusCode::OK);
    assert_eq!(cold.headers().get("x-pkgwall-cache").unwrap(), "MISS");
    let cold_bytes = cold.bytes().await.unwrap();
    assert_eq!(cold_bytes.len(), blob_len);
    assert_eq!(format!("sha256:{}", sha256_hex(&cold_bytes)), blob_digest);
    assert_eq!(blob_hits.load(Ordering::SeqCst), 1);

    let warm = client.get(&blob_url).send().await.unwrap();
    assert_eq!(warm.status(), StatusCode::OK);
    assert_eq!(warm.headers().get("x-pkgwall-cache").unwrap(), "HIT");
    assert_eq!(warm.bytes().await.unwrap().as_ref(), blob_vec.as_slice());
    assert_eq!(blob_hits.load(Ordering::SeqCst), 1);

    let range_ok = client
        .get(&blob_url)
        .header(header::RANGE, "bytes=1024-2047")
        .send()
        .await
        .unwrap();
    assert_eq!(range_ok.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_ok.headers().get(header::CONTENT_RANGE).unwrap(),
        &format!("bytes 1024-2047/{blob_len}")
    );
    assert_eq!(
        range_ok.bytes().await.unwrap().as_ref(),
        &blob_vec[1024..2048]
    );

    let range_bad = client
        .get(&blob_url)
        .header(header::RANGE, "bytes=99999999-100000000")
        .send()
        .await
        .unwrap();
    assert_eq!(range_bad.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    // 5. Blocked malicious tag -> 403 OCI error JSON
    let blocked = client
        .get(format!("{}/v2/library/demo/manifests/pwned", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    let err_json: serde_json::Value = blocked.json().await.unwrap();
    assert_eq!(err_json["errors"][0]["code"], "DENIED");
}

// ---------------------------------------------------------------------------
// 2. npm E2E
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockNpmState {
    upstream_base: String,
    tarball_hits: Arc<AtomicUsize>,
    demo_tgz: Arc<Vec<u8>>,
    scoped_tgz: Arc<Vec<u8>>,
}

async fn mock_npm_handler(State(state): State<MockNpmState>, uri: axum::http::Uri) -> Response {
    let path = uri.path();
    let old_time = (Utc::now() - ChronoDuration::hours(120)).to_rfc3339();
    let fresh_time = (Utc::now() - ChronoDuration::hours(1)).to_rfc3339();

    if path == "/demo-pkg" {
        let packument = serde_json::json!({
            "name": "demo-pkg",
            "dist-tags": { "latest": "2.0.0" },
            "time": {
                "1.0.0": old_time,
                "2.0.0": fresh_time,
            },
            "versions": {
                "1.0.0": {
                    "name": "demo-pkg",
                    "version": "1.0.0",
                    "license": "MIT",
                    "dist": {
                        "tarball": format!("{}/demo-pkg/-/demo-pkg-1.0.0.tgz", state.upstream_base),
                        "shasum": sha1_hex(&state.demo_tgz),
                    }
                },
                "2.0.0": {
                    "name": "demo-pkg",
                    "version": "2.0.0",
                    "license": "MIT",
                    "dist": {
                        "tarball": format!("{}/demo-pkg/-/demo-pkg-2.0.0.tgz", state.upstream_base),
                        "shasum": sha1_hex(&state.demo_tgz),
                    }
                }
            }
        });
        return axum::Json(packument).into_response();
    }

    if path == "/@acme%2fwidget" || path == "/@acme/widget" || path == "/@acme%2Fwidget" {
        let packument = serde_json::json!({
            "name": "@acme/widget",
            "dist-tags": { "latest": "1.0.0" },
            "time": { "1.0.0": old_time },
            "versions": {
                "1.0.0": {
                    "name": "@acme/widget",
                    "version": "1.0.0",
                    "license": "Apache-2.0",
                    "dist": {
                        "tarball": format!("{}/@acme/widget/-/widget-1.0.0.tgz", state.upstream_base),
                        "shasum": sha1_hex(&state.scoped_tgz),
                    }
                }
            }
        });
        return axum::Json(packument).into_response();
    }

    if path.starts_with("/demo-pkg/-/demo-pkg-") && path.ends_with(".tgz") {
        state.tarball_hits.fetch_add(1, Ordering::SeqCst);
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            state.demo_tgz.as_ref().clone(),
        )
            .into_response();
    }

    if path == "/@acme/widget/-/widget-1.0.0.tgz" {
        state.tarball_hits.fetch_add(1, Ordering::SeqCst);
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            state.scoped_tgz.as_ref().clone(),
        )
            .into_response();
    }

    StatusCode::NOT_FOUND.into_response()
}

#[tokio::test]
async fn e2e_npm_registry() {
    let demo_tgz = make_tgz(&[(
        "package/package.json",
        br#"{"name":"demo-pkg","version":"1.0.0","license":"MIT"}"#,
    )]);
    let scoped_tgz = make_tgz(&[(
        "package/package.json",
        br#"{"name":"@acme/widget","version":"1.0.0","license":"Apache-2.0"}"#,
    )]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let upstream_base = format!("http://{upstream_addr}");

    let tarball_hits = Arc::new(AtomicUsize::new(0));
    let mock_state = MockNpmState {
        upstream_base: upstream_base.clone(),
        tarball_hits: tarball_hits.clone(),
        demo_tgz: Arc::new(demo_tgz.clone()),
        scoped_tgz: Arc::new(scoped_tgz.clone()),
    };
    let mock_app = Router::new()
        .fallback(mock_npm_handler)
        .with_state(mock_state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut cfg = base_test_config();
    cfg.upstreams.npm.url = upstream_base;
    cfg.policy.quarantine.enabled = true;
    cfg.policy.quarantine.min_age_hours = 72;
    let srv = start_pkgwall_server(cfg, tmp.path()).await;

    let client = reqwest::Client::new();

    // 1. Unscoped packument: 2.0.0 (1h old) stripped, dist-tags.latest downgraded to 1.0.0, URL rewritten
    let pack_resp = client
        .get(format!("{}/npm/demo-pkg", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(pack_resp.status(), StatusCode::OK);
    let pack: serde_json::Value = pack_resp.json().await.unwrap();
    assert!(
        pack["versions"].get("2.0.0").is_none(),
        "2.0.0 must be stripped"
    );
    assert!(pack["versions"].get("1.0.0").is_some(), "1.0.0 must remain");
    assert_eq!(pack["dist-tags"]["latest"], "1.0.0");
    assert_eq!(
        pack["versions"]["1.0.0"]["dist"]["tarball"],
        format!("{}/npm/demo-pkg/-/demo-pkg-1.0.0.tgz", srv.base_url)
    );

    // 2. Scoped packument via BOTH `@acme%2fwidget` and `@acme/widget`
    for path_seg in ["@acme%2fwidget", "@acme/widget"] {
        let resp = client
            .get(format!("{}/npm/{path_seg}", srv.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let j: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(
            j["versions"]["1.0.0"]["dist"]["tarball"],
            format!("{}/npm/@acme/widget/-/widget-1.0.0.tgz", srv.base_url)
        );
    }

    // 3. Direct tarball fetch of quarantined 2.0.0 -> 403
    let q_resp = client
        .get(format!(
            "{}/npm/demo-pkg/-/demo-pkg-2.0.0.tgz",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(q_resp.status(), StatusCode::FORBIDDEN);

    // 4. Waiver override via POST /api/v1/waivers allows 2.0.0 through & logs Waived
    let waiver_resp = client
        .post(format!("{}/api/v1/waivers", srv.base_url))
        .json(&serde_json::json!({
            "ecosystem": "npm",
            "package_pattern": "demo-pkg",
            "version_pattern": "2.0.0",
            "reason": "E2E emergency override",
            "approved_by": "qa-verifier",
            "ttl_hours": 24
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(waiver_resp.status(), StatusCode::CREATED);

    let allowed_q = client
        .get(format!(
            "{}/npm/demo-pkg/-/demo-pkg-2.0.0.tgz",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(allowed_q.status(), StatusCode::OK);
    assert_eq!(
        allowed_q.bytes().await.unwrap().as_ref(),
        demo_tgz.as_slice()
    );

    let audit_resp: Vec<serde_json::Value> = client
        .get(format!(
            "{}/api/v1/audit?package=demo-pkg&outcome=waived",
            srv.base_url
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !audit_resp.is_empty(),
        "expected Waived audit event for demo-pkg"
    );

    // 5. Allowed tarball cold MISS -> warm HIT
    let scoped_url = format!("{}/npm/@acme/widget/-/widget-1.0.0.tgz", srv.base_url);
    let hits_before = tarball_hits.load(Ordering::SeqCst);
    let cold = client.get(&scoped_url).send().await.unwrap();
    assert_eq!(cold.status(), StatusCode::OK);
    assert_eq!(cold.headers().get("x-pkgwall-cache").unwrap(), "MISS");
    assert_eq!(cold.bytes().await.unwrap().as_ref(), scoped_tgz.as_slice());
    assert_eq!(tarball_hits.load(Ordering::SeqCst), hits_before + 1);

    let warm = client.get(&scoped_url).send().await.unwrap();
    assert_eq!(warm.status(), StatusCode::OK);
    assert_eq!(warm.headers().get("x-pkgwall-cache").unwrap(), "HIT");
    assert_eq!(warm.bytes().await.unwrap().as_ref(), scoped_tgz.as_slice());
    assert_eq!(tarball_hits.load(Ordering::SeqCst), hits_before + 1);
}

// ---------------------------------------------------------------------------
// 3. PyPI E2E
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockPypiState {
    upstream_base: String,
    good_whl: Arc<Vec<u8>>,
    good_sha: String,
    evil_whl: Arc<Vec<u8>>,
    evil_sha: String,
    wheel_hits: Arc<AtomicUsize>,
}

async fn mock_pypi_simple_pkg(
    State(state): State<MockPypiState>,
    AxumPath(pkg): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if pkg != "my-cool-pkg" {
        return StatusCode::NOT_FOUND.into_response();
    }
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let good_name = "my_cool_pkg-1.0.0-py3-none-any.whl";
    let evil_name = "my_cool_pkg-9.9.9-py3-none-any.whl";
    let old_upload = (Utc::now() - ChronoDuration::days(10)).to_rfc3339();

    if accept.contains("application/vnd.pypi.simple.v1+json") {
        let body = serde_json::json!({
            "meta": { "api-version": "1.1" },
            "name": "my-cool-pkg",
            "files": [
                {
                    "filename": good_name,
                    "url": format!("{}/files/{good_name}", state.upstream_base),
                    "hashes": { "sha256": state.good_sha },
                    "upload-time": old_upload
                },
                {
                    "filename": evil_name,
                    "url": format!("{}/files/{evil_name}", state.upstream_base),
                    "hashes": { "sha256": state.evil_sha },
                    "upload-time": old_upload
                }
            ]
        });
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/vnd.pypi.simple.v1+json")],
            body.to_string(),
        )
            .into_response();
    }

    let html = format!(
        "<!DOCTYPE html><html><body>\
        <a href=\"{}/files/{good_name}#sha256={}\">{good_name}</a><br/>\
        <a href=\"{}/files/{evil_name}#sha256={}\">{evil_name}</a>\
        </body></html>",
        state.upstream_base, state.good_sha, state.upstream_base, state.evil_sha
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response()
}

async fn mock_pypi_file(
    State(state): State<MockPypiState>,
    AxumPath(filename): AxumPath<String>,
) -> Response {
    state.wheel_hits.fetch_add(1, Ordering::SeqCst);
    if filename == "my_cool_pkg-1.0.0-py3-none-any.whl" {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            state.good_whl.as_ref().clone(),
        )
            .into_response();
    }
    if filename == "my_cool_pkg-9.9.9-py3-none-any.whl" {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            state.evil_whl.as_ref().clone(),
        )
            .into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

#[tokio::test]
async fn e2e_pypi_simple() {
    let good_whl = make_wheel_zip("my-cool-pkg", "1.0.0");
    let evil_whl = make_wheel_zip("my-cool-pkg", "9.9.9");
    let good_sha = sha256_hex(&good_whl);
    let evil_sha = sha256_hex(&evil_whl);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let upstream_base = format!("http://{upstream_addr}");

    let wheel_hits = Arc::new(AtomicUsize::new(0));
    let mock_state = MockPypiState {
        upstream_base: upstream_base.clone(),
        good_whl: Arc::new(good_whl.clone()),
        good_sha: good_sha.clone(),
        evil_whl: Arc::new(evil_whl),
        evil_sha,
        wheel_hits: wheel_hits.clone(),
    };
    let mock_app = Router::new()
        .route("/simple/{pkg}/", get(mock_pypi_simple_pkg))
        .route("/simple/{pkg}", get(mock_pypi_simple_pkg))
        .route("/files/{filename}", get(mock_pypi_file))
        .with_state(mock_state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let tmp = TempDir::new().unwrap();

    // Create an offline OSV MAL-* bundle and import via `pkgwall feed sync --offline-bundle`.
    let bundle_path = tmp.path().join("mal-bundle.json");
    let osv_mal = serde_json::json!({
        "id": "MAL-2026-PYPI-999",
        "summary": "Malicious PyPI backdoor release",
        "affected": [{
            "package": { "ecosystem": "PyPI", "name": "my-cool-pkg" },
            "versions": ["9.9.9"]
        }]
    });
    std::fs::write(&bundle_path, serde_json::to_vec(&osv_mal).unwrap()).unwrap();

    let cfg_path = tmp.path().join("pkgwall.toml");
    let db_path = tmp.path().join("pkgwall.db");
    let blobs_dir = tmp.path().join("blobs");
    let sync_cfg = PkgwallConfig {
        storage: pkgwall_core::StorageConfig::Local {
            root: blobs_dir,
            max_size_bytes: None,
        },
        metadata: pkgwall_core::MetadataConfig::Sqlite {
            path: db_path.clone(),
        },
        ..Default::default()
    };
    std::fs::write(&cfg_path, sync_cfg.to_toml_string().unwrap()).unwrap();

    let sync_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args(["feed", "sync", "--config"])
        .arg(&cfg_path)
        .arg("--offline-bundle")
        .arg(&bundle_path)
        .output()
        .unwrap();
    assert!(
        sync_out.status.success(),
        "feed sync failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );

    let mut cfg = base_test_config();
    cfg.upstreams.pypi.url = upstream_base;
    let srv = start_pkgwall_server(cfg, tmp.path()).await;

    let client = reqwest::Client::new();

    // 1. PEP 503 HTML with unnormalized name `My_Cool.Pkg` -> normalized `my-cool-pkg`,
    // malicious 9.9.9 omitted, good 1.0.0 present with #sha256=<good_sha>.
    let html_resp = client
        .get(format!("{}/pypi/simple/My_Cool.Pkg/", srv.base_url))
        .header(header::ACCEPT, "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(html_resp.status(), StatusCode::OK);
    let html = html_resp.text().await.unwrap();
    assert!(html.contains(&format!("#sha256={good_sha}")));
    assert!(html.contains("my_cool_pkg-1.0.0-py3-none-any.whl"));
    assert!(!html.contains("my_cool_pkg-9.9.9-py3-none-any.whl"));

    // 2. PEP 691 JSON content negotiation
    let json_resp = client
        .get(format!("{}/pypi/simple/My_Cool.Pkg/", srv.base_url))
        .header(header::ACCEPT, "application/vnd.pypi.simple.v1+json")
        .send()
        .await
        .unwrap();
    assert_eq!(json_resp.status(), StatusCode::OK);
    let pep691: serde_json::Value = json_resp.json().await.unwrap();
    assert_eq!(pep691["name"], "my-cool-pkg");
    let files = pep691["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["filename"], "my_cool_pkg-1.0.0-py3-none-any.whl");
    assert_eq!(files[0]["hashes"]["sha256"], good_sha);
    let good_dl_url = files[0]["url"].as_str().unwrap().to_string();

    // 3. Direct download of MAL-* wheel returns 403
    let evil_encoded = good_dl_url.replace(
        "my_cool_pkg-1.0.0-py3-none-any.whl",
        "my_cool_pkg-9.9.9-py3-none-any.whl",
    );
    let evil_url_fixed = evil_encoded.replace(
        &url_encode_segment("my_cool_pkg-1.0.0-py3-none-any.whl"),
        "my_cool_pkg-9.9.9-py3-none-any.whl",
    );
    // Construct direct /pypi/packages/<encoded_upstream>/my_cool_pkg-9.9.9-py3-none-any.whl
    let evil_upstream_full = format!(
        "{}/files/my_cool_pkg-9.9.9-py3-none-any.whl",
        srv.state.config.upstreams.pypi.url
    );
    let evil_pkgwall_url = format!(
        "{}/pypi/packages/{}/my_cool_pkg-9.9.9-py3-none-any.whl",
        srv.base_url,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(evil_upstream_full.as_bytes())
    );
    let _ = evil_url_fixed;
    let evil_resp = client.get(&evil_pkgwall_url).send().await.unwrap();
    assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);

    // 4. Allowed wheel cold MISS -> warm HIT with SHA-256 verification
    let cold = client.get(&good_dl_url).send().await.unwrap();
    assert_eq!(cold.status(), StatusCode::OK);
    assert_eq!(cold.headers().get("x-pkgwall-cache").unwrap(), "MISS");
    assert_eq!(
        cold.headers().get("x-pkgwall-digest").unwrap(),
        &format!("sha256:{good_sha}")
    );
    assert_eq!(cold.bytes().await.unwrap().as_ref(), good_whl.as_slice());
    assert_eq!(wheel_hits.load(Ordering::SeqCst), 1);

    let warm = client.get(&good_dl_url).send().await.unwrap();
    assert_eq!(warm.status(), StatusCode::OK);
    assert_eq!(warm.headers().get("x-pkgwall-cache").unwrap(), "HIT");
    assert_eq!(warm.bytes().await.unwrap().as_ref(), good_whl.as_slice());
    assert_eq!(wheel_hits.load(Ordering::SeqCst), 1);
}

fn url_encode_segment(s: &str) -> String {
    s.replace(' ', "%20")
}

// ---------------------------------------------------------------------------
// 4. Cargo Sparse Index E2E
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockCargoState {
    crates: HashMap<(String, String), Vec<u8>>,
    crate_hits: Arc<AtomicUsize>,
}

async fn mock_cargo_index(
    State(state): State<MockCargoState>,
    AxumPath(path): AxumPath<String>,
) -> Response {
    let crate_name = path.rsplit('/').next().unwrap_or("");
    let old_pub =
        (Utc::now() - ChronoDuration::days(10)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let Some(good_bytes) = state
        .crates
        .get(&(crate_name.to_string(), "1.0.0".to_string()))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let good_cksum = sha256_hex(good_bytes);
    let mut ndjson = serde_json::json!({
        "name": crate_name,
        "vers": "1.0.0",
        "deps": [],
        "cksum": good_cksum,
        "features": {},
        "yanked": false,
        "pubtime": old_pub
    })
    .to_string();
    ndjson.push('\n');

    if let Some(evil_bytes) = state
        .crates
        .get(&(crate_name.to_string(), "9.9.9".to_string()))
    {
        let evil_line = serde_json::json!({
            "name": crate_name,
            "vers": "9.9.9",
            "deps": [],
            "cksum": sha256_hex(evil_bytes),
            "features": {},
            "yanked": false,
            "pubtime": old_pub
        })
        .to_string();
        ndjson.push_str(&evil_line);
        ndjson.push('\n');
    }

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::ETAG, "\"upstream-etag-1\""),
        ],
        ndjson,
    )
        .into_response()
}

async fn mock_cargo_dl(
    State(state): State<MockCargoState>,
    AxumPath((name, version)): AxumPath<(String, String)>,
) -> Response {
    state.crate_hits.fetch_add(1, Ordering::SeqCst);
    match state.crates.get(&(name, version)) {
        Some(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/gzip")],
            bytes.clone(),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[tokio::test]
async fn e2e_cargo_sparse_index() {
    let mut crates = HashMap::new();
    for (name, ver) in [
        ("a", "1.0.0"),
        ("ab", "1.0.0"),
        ("foo", "1.0.0"),
        ("serde", "1.0.0"),
        ("serde", "9.9.9"),
    ] {
        let bytes = make_tgz(&[(
            &format!("{name}-{ver}/Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"{ver}\"\n").as_bytes(),
        )]);
        crates.insert((name.to_string(), ver.to_string()), bytes);
    }
    let serde_good = crates
        .get(&("serde".to_string(), "1.0.0".to_string()))
        .unwrap()
        .clone();
    let serde_good_sha = sha256_hex(&serde_good);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let upstream_base = format!("http://{upstream_addr}");

    let crate_hits = Arc::new(AtomicUsize::new(0));
    let mock_state = MockCargoState {
        crates,
        crate_hits: crate_hits.clone(),
    };
    let mock_app = Router::new()
        .route("/index/{*path}", get(mock_cargo_index))
        .route("/dl/{name}/{version}/download", get(mock_cargo_dl))
        .with_state(mock_state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut cfg = base_test_config();
    cfg.upstreams.cargo.index_url = format!("{upstream_base}/index");
    cfg.upstreams.cargo.dl_url = format!("{upstream_base}/dl/{{crate}}/{{version}}/download");
    let srv = start_pkgwall_server(cfg, tmp.path()).await;

    // Block serde 9.9.9 via malicious advisory
    srv.state
        .metadata
        .upsert_advisories(&[AdvisoryRecord {
            id: "MAL-2026-CARGO-1".to_string(),
            ecosystem: Ecosystem::Cargo,
            package_name: "serde".to_string(),
            affected_versions: vec!["9.9.9".to_string()],
            severity: Severity::Critical,
            cvss_score: Some(9.8),
            is_malicious: true,
            summary: "Malicious crate version".to_string(),
            source: "openssf".to_string(),
            reference_url: None,
            published_at: Some(Utc::now() - ChronoDuration::days(10)),
            updated_at: Utc::now(),
        }])
        .await
        .unwrap();

    let client = reqwest::Client::new();

    // 1. config.json with rewritten dl and api URLs
    let cfg_resp = client
        .get(format!("{}/cargo/index/config.json", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(cfg_resp.status(), StatusCode::OK);
    let cfg_json: serde_json::Value = cfg_resp.json().await.unwrap();
    assert_eq!(
        cfg_json["dl"],
        format!(
            "{}/cargo/api/v1/crates/{{crate}}/{{version}}/download",
            srv.base_url
        )
    );
    assert_eq!(cfg_json["api"], format!("{}/cargo", srv.base_url));

    // 2. Prefix paths 1/a, 2/ab, 3/f/foo, se/rd/serde
    for prefix in ["1/a", "2/ab", "3/f/foo"] {
        let r = client
            .get(format!("{}/cargo/index/{prefix}", srv.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "failed prefix {prefix}");
    }

    // 3. se/rd/serde: 9.9.9 must be yanked: true, 1.0.0 yanked: false; ETag + If-None-Match -> 304
    let serde_idx = client
        .get(format!("{}/cargo/index/se/rd/serde", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(serde_idx.status(), StatusCode::OK);
    let etag = serde_idx
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let body = serde_idx.text().await.unwrap();
    let lines: Vec<serde_json::Value> = body
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["vers"], "1.0.0");
    assert_eq!(lines[0]["yanked"], false);
    assert_eq!(lines[1]["vers"], "9.9.9");
    assert_eq!(lines[1]["yanked"], true);

    let not_mod = client
        .get(format!("{}/cargo/index/se/rd/serde", srv.base_url))
        .header(header::IF_NONE_MATCH, etag)
        .send()
        .await
        .unwrap();
    assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);

    // 4. Blocked version 9.9.9 returns 403 on download
    let blocked = client
        .get(format!(
            "{}/cargo/api/v1/crates/serde/9.9.9/download",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

    // 5. Allowed .crate cold MISS -> warm HIT with cksum SHA-256 verification
    let dl_url = format!("{}/cargo/api/v1/crates/serde/1.0.0/download", srv.base_url);
    let cold = client.get(&dl_url).send().await.unwrap();
    assert_eq!(cold.status(), StatusCode::OK);
    assert_eq!(cold.headers().get("x-pkgwall-cache").unwrap(), "MISS");
    assert_eq!(
        cold.headers().get("x-pkgwall-digest").unwrap(),
        &format!("sha256:{serde_good_sha}")
    );
    assert_eq!(cold.bytes().await.unwrap().as_ref(), serde_good.as_slice());
    assert_eq!(crate_hits.load(Ordering::SeqCst), 1);

    let warm = client.get(&dl_url).send().await.unwrap();
    assert_eq!(warm.status(), StatusCode::OK);
    assert_eq!(warm.headers().get("x-pkgwall-cache").unwrap(), "HIT");
    assert_eq!(warm.bytes().await.unwrap().as_ref(), serde_good.as_slice());
    assert_eq!(crate_hits.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------
// 5. Maven 2 E2E
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockMavenState {
    files: HashMap<String, Vec<u8>>,
    hits: Arc<tokio::sync::Mutex<HashMap<String, usize>>>,
}

async fn mock_maven_handler(
    State(state): State<MockMavenState>,
    AxumPath(path): AxumPath<String>,
) -> Response {
    {
        let mut h = state.hits.lock().await;
        *h.entry(path.clone()).or_insert(0) += 1;
    }
    match state.files.get(&path) {
        Some(bytes) => (StatusCode::OK, bytes.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[tokio::test]
async fn e2e_maven_repository() {
    let pom = b"<project><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId><artifactId>lib</artifactId><version>1.0.0</version></project>".to_vec();
    let jar = b"PK\x03\x04fake-jar-payload-bytes-for-e2e".to_vec();
    let aar = b"PK\x03\x04fake-aar-payload-bytes-for-e2e".to_vec();
    let snap_jar = b"PK\x03\x04snapshot-jar-payload-bytes".to_vec();

    let metadata_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.acme</groupId>
  <artifactId>lib</artifactId>
  <versioning>
    <latest>2.0.0</latest>
    <release>2.0.0</release>
    <versions>
      <version>1.0.0</version>
      <version>2.0.0</version>
    </versions>
  </versioning>
</metadata>"#
        .to_vec();

    let mut files = HashMap::new();
    files.insert("com/acme/lib/1.0.0/lib-1.0.0.pom".to_string(), pom.clone());
    files.insert("com/acme/lib/1.0.0/lib-1.0.0.jar".to_string(), jar.clone());
    files.insert("com/acme/lib/1.0.0/lib-1.0.0.aar".to_string(), aar.clone());
    files.insert(
        "com/acme/lib/1.1.0-SNAPSHOT/lib-1.1.0-SNAPSHOT.jar".to_string(),
        snap_jar.clone(),
    );
    files.insert("com/acme/lib/maven-metadata.xml".to_string(), metadata_xml);

    let hits = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let upstream_base = format!("http://{upstream_addr}");

    let mock_app = Router::new()
        .route("/{*path}", get(mock_maven_handler))
        .with_state(MockMavenState {
            files,
            hits: hits.clone(),
        });
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut cfg = base_test_config();
    cfg.upstreams.maven.url = upstream_base;
    cfg.upstreams.maven.metadata_ttl_secs = 1;
    cfg.policy.quarantine.enabled = false;
    let srv = start_pkgwall_server(cfg, tmp.path()).await;

    // Mark com.acme:lib@2.0.0 as malicious
    srv.state
        .metadata
        .upsert_advisories(&[AdvisoryRecord {
            id: "MAL-2026-MAVEN-1".to_string(),
            ecosystem: Ecosystem::Maven,
            package_name: "com.acme:lib".to_string(),
            affected_versions: vec!["2.0.0".to_string()],
            severity: Severity::Critical,
            cvss_score: Some(10.0),
            is_malicious: true,
            summary: "Malicious Maven version".to_string(),
            source: "openssf".to_string(),
            reference_url: None,
            published_at: Some(Utc::now() - ChronoDuration::days(10)),
            updated_at: Utc::now(),
        }])
        .await
        .unwrap();

    let client = reqwest::Client::new();

    // 1. POM, JAR, AAR cold MISS -> warm HIT
    for (rel, expected) in [
        ("com/acme/lib/1.0.0/lib-1.0.0.pom", &pom),
        ("com/acme/lib/1.0.0/lib-1.0.0.jar", &jar),
        ("com/acme/lib/1.0.0/lib-1.0.0.aar", &aar),
    ] {
        let url = format!("{}/maven/{rel}", srv.base_url);
        let cold = client.get(&url).send().await.unwrap();
        assert_eq!(cold.status(), StatusCode::OK);
        assert_eq!(cold.headers().get("x-pkgwall-cache").unwrap(), "MISS");
        assert_eq!(cold.bytes().await.unwrap().as_ref(), expected.as_slice());

        let warm = client.get(&url).send().await.unwrap();
        assert_eq!(warm.status(), StatusCode::OK);
        assert_eq!(warm.headers().get("x-pkgwall-cache").unwrap(), "HIT");
        assert_eq!(warm.bytes().await.unwrap().as_ref(), expected.as_slice());
    }

    // 2. .md5, .sha1, .sha256 served directly from cached CAS BlobMeta (HIT, zero upstream hit!)
    for (ext, expected_hash) in [
        ("md5", md5_hex(&jar)),
        ("sha1", sha1_hex(&jar)),
        ("sha256", sha256_hex(&jar)),
    ] {
        let csum_path = format!("com/acme/lib/1.0.0/lib-1.0.0.jar.{ext}");
        let resp = client
            .get(format!("{}/maven/{csum_path}", srv.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("x-pkgwall-cache").unwrap(), "HIT");
        assert_eq!(resp.text().await.unwrap(), expected_hash);
        let h_guard = hits.lock().await;
        assert_eq!(h_guard.get(&csum_path).copied().unwrap_or(0), 0);
    }

    // 3. maven-metadata.xml filters out malicious 2.0.0 and updates <latest>/<release> to 1.0.0
    let meta_resp = client
        .get(format!(
            "{}/maven/com/acme/lib/maven-metadata.xml",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(meta_resp.status(), StatusCode::OK);
    let xml = meta_resp.text().await.unwrap();
    assert!(xml.contains("<version>1.0.0</version>"));
    assert!(!xml.contains("<version>2.0.0</version>"));
    assert!(xml.contains("<latest>1.0.0</latest>"));
    assert!(xml.contains("<release>1.0.0</release>"));

    // 4. -SNAPSHOT vs release caching semantics (TTL=1s):
    // Release JAR stays HIT after 1.3s; SNAPSHOT JAR revalidates (MISS after TTL expiry).
    let snap_url = format!(
        "{}/maven/com/acme/lib/1.1.0-SNAPSHOT/lib-1.1.0-SNAPSHOT.jar",
        srv.base_url
    );
    let snap1 = client.get(&snap_url).send().await.unwrap();
    assert_eq!(snap1.headers().get("x-pkgwall-cache").unwrap(), "MISS");
    let snap2 = client.get(&snap_url).send().await.unwrap();
    assert_eq!(snap2.headers().get("x-pkgwall-cache").unwrap(), "HIT");

    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;

    let release_after = client
        .get(format!(
            "{}/maven/com/acme/lib/1.0.0/lib-1.0.0.jar",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(
        release_after.headers().get("x-pkgwall-cache").unwrap(),
        "HIT"
    );

    let snap_after = client.get(&snap_url).send().await.unwrap();
    assert_eq!(snap_after.headers().get("x-pkgwall-cache").unwrap(), "MISS");
}

// ---------------------------------------------------------------------------
// 6. Resilience, Air-Gapped Mirror, Auth, Audit & CLI E2E
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct JwtClaims {
    iss: String,
    aud: String,
    sub: String,
    exp: usize,
    scope: String,
}

#[tokio::test]
async fn e2e_resilience_airgap_auth_audit_cli() {
    let fail_upstream = Arc::new(AtomicBool::new(false));
    let upstream_hits = Arc::new(AtomicUsize::new(0));

    let old_time = (Utc::now() - ChronoDuration::days(10)).to_rfc3339();
    let tgz = make_tgz(&[(
        "package/package.json",
        br#"{"name":"resilient","version":"1.0.0"}"#,
    )]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let upstream_base = format!("http://{upstream_addr}");

    let fail_clone = fail_upstream.clone();
    let hits_clone = upstream_hits.clone();
    let base_clone = upstream_base.clone();
    let tgz_clone = tgz.clone();
    let mock_app = Router::new().fallback(move |uri: axum::http::Uri| {
        let fail = fail_clone.clone();
        let hits = hits_clone.clone();
        let base = base_clone.clone();
        let tgz_b = tgz_clone.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            if fail.load(Ordering::SeqCst) {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            if uri.path() == "/resilient" {
                return axum::Json(serde_json::json!({
                    "name": "resilient",
                    "dist-tags": { "latest": "1.0.0" },
                    "time": { "1.0.0": old_time },
                    "versions": {
                        "1.0.0": {
                            "name": "resilient",
                            "version": "1.0.0",
                            "dist": { "tarball": format!("{base}/resilient/-/resilient-1.0.0.tgz") }
                        }
                    }
                }))
                .into_response();
            }
            if uri.path() == "/resilient/-/resilient-1.0.0.tgz" {
                return (StatusCode::OK, tgz_b).into_response();
            }
            StatusCode::NOT_FOUND.into_response()
        }
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    // A. Stale-while-revalidate / offline fallback
    let tmp_a = TempDir::new().unwrap();
    let mut cfg_a = base_test_config();
    cfg_a.upstreams.npm.url = upstream_base;
    cfg_a.upstreams.npm.metadata_ttl_secs = 1;
    cfg_a.upstreams.npm.stale_while_revalidate_secs = 3600;
    let srv_a = start_pkgwall_server(cfg_a, tmp_a.path()).await;

    let client = reqwest::Client::new();
    let r1 = client
        .get(format!("{}/npm/resilient", srv_a.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r1.headers().get("x-pkgwall-cache").unwrap(), "MISS");

    let dl1 = client
        .get(format!(
            "{}/npm/resilient/-/resilient-1.0.0.tgz",
            srv_a.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(dl1.status(), StatusCode::OK);

    // Wait for TTL expiry, break upstream -> pkgwall serves STALE
    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
    fail_upstream.store(true, Ordering::SeqCst);

    let r_stale = client
        .get(format!("{}/npm/resilient", srv_a.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(r_stale.status(), StatusCode::OK);
    assert_eq!(r_stale.headers().get("x-pkgwall-cache").unwrap(), "STALE");

    // B. Air-gapped mirror export -> import into brand-new airgapped=true instance
    let cfg_a_path = tmp_a.path().join("cfg_a.toml");
    let file_cfg_a = PkgwallConfig {
        storage: pkgwall_core::StorageConfig::Local {
            root: tmp_a.path().join("blobs"),
            max_size_bytes: None,
        },
        metadata: pkgwall_core::MetadataConfig::Sqlite {
            path: tmp_a.path().join("pkgwall.db"),
        },
        ..Default::default()
    };
    std::fs::write(&cfg_a_path, file_cfg_a.to_toml_string().unwrap()).unwrap();

    let mirror_bundle = tmp_a.path().join("mirror.tar.gz");
    let exp_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args(["mirror", "export", "--config"])
        .arg(&cfg_a_path)
        .arg("--output")
        .arg(&mirror_bundle)
        .output()
        .unwrap();
    assert!(
        exp_out.status.success(),
        "mirror export failed: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );

    let tmp_b = TempDir::new().unwrap();
    let cfg_b_path = tmp_b.path().join("cfg_b.toml");
    let mut cfg_b = base_test_config();
    cfg_b.server.airgapped = true;
    cfg_b.storage = pkgwall_core::StorageConfig::Local {
        root: tmp_b.path().join("blobs"),
        max_size_bytes: None,
    };
    cfg_b.metadata = pkgwall_core::MetadataConfig::Sqlite {
        path: tmp_b.path().join("pkgwall.db"),
    };
    // Configure scoped API token + OIDC HS256 JWT on instance B to test Auth + Airgap + Audit together!
    let raw_pull_token = "pull-secret-token";
    let raw_admin_token = "admin-secret-token";
    let hs256_secret = "super-secret-hs256-key-for-e2e";
    cfg_b.auth = AuthConfig {
        enabled: true,
        allow_anonymous_pulls: false,
        oidc: Some(OidcConfig {
            issuer: "https://issuer.e2e.local".to_string(),
            audience: "pkgwall".to_string(),
            jwks_url: None,
            hs256_secret: Some(hs256_secret.to_string()),
            public_key_pem: None,
        }),
        tokens: vec![
            ApiTokenConfig {
                id: "pull-only".to_string(),
                name: "CI Pull".to_string(),
                sha256_hash: hash_token_hex(raw_pull_token),
                scopes: vec!["pull:npm".to_string()],
            },
            ApiTokenConfig {
                id: "admin".to_string(),
                name: "Admin".to_string(),
                sha256_hash: hash_token_hex(raw_admin_token),
                scopes: vec!["admin:*".to_string(), "pull:*".to_string()],
            },
        ],
    };
    std::fs::write(&cfg_b_path, cfg_b.to_toml_string().unwrap()).unwrap();

    let imp_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args(["mirror", "import", "--config"])
        .arg(&cfg_b_path)
        .arg("--input")
        .arg(&mirror_bundle)
        .output()
        .unwrap();
    assert!(
        imp_out.status.success(),
        "mirror import failed: {}",
        String::from_utf8_lossy(&imp_out.stderr)
    );

    let srv_b = start_pkgwall_server(cfg_b, tmp_b.path()).await;
    let hits_before_airgap = upstream_hits.load(Ordering::SeqCst);

    // Auth tests on srv_b:
    // 1. Missing auth -> 401
    let unauth = client
        .get(format!(
            "{}/npm/resilient/-/resilient-1.0.0.tgz",
            srv_b.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Bearer token with `pull:npm` -> 200 OK on cached artifact (ZERO outbound calls!)
    let bearer_ok = client
        .get(format!(
            "{}/npm/resilient/-/resilient-1.0.0.tgz",
            srv_b.base_url
        ))
        .bearer_auth(raw_pull_token)
        .send()
        .await
        .unwrap();
    assert_eq!(bearer_ok.status(), StatusCode::OK);
    assert_eq!(bearer_ok.bytes().await.unwrap().as_ref(), tgz.as_slice());

    // 3. Basic auth with `pull:npm` -> 200 OK, but insufficient scope for `/api/v1/stats` -> 403
    let basic_ok = client
        .get(format!(
            "{}/npm/resilient/-/resilient-1.0.0.tgz",
            srv_b.base_url
        ))
        .basic_auth("ci", Some(raw_pull_token))
        .send()
        .await
        .unwrap();
    assert_eq!(basic_ok.status(), StatusCode::OK);

    let basic_forbidden = client
        .get(format!("{}/api/v1/stats", srv_b.base_url))
        .basic_auth("ci", Some(raw_pull_token))
        .send()
        .await
        .unwrap();
    assert_eq!(basic_forbidden.status(), StatusCode::FORBIDDEN);

    // 4. OIDC HS256 JWT: valid scope -> 200, insufficient scope -> 403
    let exp = (Utc::now() + ChronoDuration::hours(1)).timestamp() as usize;
    let jwt_ok = encode(
        &Header::default(),
        &JwtClaims {
            iss: "https://issuer.e2e.local".to_string(),
            aud: "pkgwall".to_string(),
            sub: "oidc-ci".to_string(),
            exp,
            scope: "pull:npm".to_string(),
        },
        &EncodingKey::from_secret(hs256_secret.as_bytes()),
    )
    .unwrap();
    let jwt_insufficient = encode(
        &Header::default(),
        &JwtClaims {
            iss: "https://issuer.e2e.local".to_string(),
            aud: "pkgwall".to_string(),
            sub: "oidc-other".to_string(),
            exp,
            scope: "pull:pypi".to_string(),
        },
        &EncodingKey::from_secret(hs256_secret.as_bytes()),
    )
    .unwrap();

    let jwt_200 = client
        .get(format!(
            "{}/npm/resilient/-/resilient-1.0.0.tgz",
            srv_b.base_url
        ))
        .bearer_auth(&jwt_ok)
        .send()
        .await
        .unwrap();
    assert_eq!(jwt_200.status(), StatusCode::OK);

    let jwt_403 = client
        .get(format!(
            "{}/npm/resilient/-/resilient-1.0.0.tgz",
            srv_b.base_url
        ))
        .bearer_auth(&jwt_insufficient)
        .send()
        .await
        .unwrap();
    assert_eq!(jwt_403.status(), StatusCode::FORBIDDEN);

    // 5. Uncached request in airgapped mode -> 503 AND increments pkgwall_airgap_blocked_total
    let uncached = client
        .get(format!("{}/npm/never-cached-pkg", srv_b.base_url))
        .bearer_auth(raw_admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(uncached.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before_airgap);

    let metrics_text = client
        .get(format!("{}/metrics", srv_b.base_url))
        .bearer_auth(raw_admin_token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_text.contains("pkgwall_airgap_blocked_total 1")
            || metrics_text
                .lines()
                .any(|l| l.starts_with("pkgwall_airgap_blocked_total ") && !l.ends_with(" 0")),
        "expected pkgwall_airgap_blocked_total > 0 in metrics:\n{metrics_text}"
    );

    // 6. Trigger a firewall violation on srv_b (license deny) -> verify audit chain & SARIF 2.1.0
    srv_b
        .state
        .metadata
        .upsert_advisories(&[AdvisoryRecord {
            id: "MAL-2026-AUDIT-1".to_string(),
            ecosystem: Ecosystem::Npm,
            package_name: "evil-pkg".to_string(),
            affected_versions: vec!["1.0.0".to_string()],
            severity: Severity::Critical,
            cvss_score: Some(10.0),
            is_malicious: true,
            summary: "Malicious package for audit SARIF test".to_string(),
            source: "openssf".to_string(),
            reference_url: None,
            published_at: Some(Utc::now() - ChronoDuration::days(10)),
            updated_at: Utc::now(),
        }])
        .await
        .unwrap();

    let blocked_eval = client
        .post(format!("{}/api/v1/policy/check", srv_b.base_url))
        .bearer_auth(raw_admin_token)
        .json(&serde_json::json!({
            "ecosystem": "npm",
            "package_name": "evil-pkg",
            "version": "1.0.0"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_eval.status(), StatusCode::OK);
    let eval_json: serde_json::Value = blocked_eval.json().await.unwrap();
    assert_eq!(eval_json["outcome"], "block");

    // Also evaluate via firewall.record_decision so audit table has a Block event
    let blocked_fetch = client
        .get(format!(
            "{}/npm/evil-pkg/-/evil-pkg-1.0.0.tgz",
            srv_b.base_url
        ))
        .bearer_auth(raw_admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_fetch.status(), StatusCode::FORBIDDEN);

    let verify_json: serde_json::Value = client
        .get(format!("{}/api/v1/audit/verify", srv_b.base_url))
        .bearer_auth(raw_admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verify_json["valid"], true);

    let sarif_json: serde_json::Value = client
        .get(format!("{}/api/v1/audit?format=sarif", srv_b.base_url))
        .bearer_auth(raw_admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sarif_json["version"], "2.1.0");
    assert!(
        !sarif_json["runs"][0]["results"]
            .as_array()
            .unwrap()
            .is_empty(),
        "expected violation entry in SARIF results"
    );

    // C. CLI subcommands: init, token hash, policy check (0 allow / 2 block), audit --verify --sarif
    let cli_tmp = TempDir::new().unwrap();
    let init_cfg = cli_tmp.path().join("pkgwall.toml");
    let init_pol = cli_tmp.path().join("policy.toml");
    let init_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args(["init", "--output"])
        .arg(&init_cfg)
        .arg("--policy-output")
        .arg(&init_pol)
        .output()
        .unwrap();
    assert!(init_out.status.success());
    assert!(init_cfg.exists());
    assert!(init_pol.exists());

    let tok_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args(["token", "hash", raw_pull_token])
        .output()
        .unwrap();
    assert!(tok_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&tok_out.stdout).trim(),
        hash_token_hex(raw_pull_token)
    );

    let old_pub =
        (Utc::now() - ChronoDuration::days(10)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let allow_chk = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args(["policy", "check", "--config"])
        .arg(&cfg_b_path)
        .args([
            "--ecosystem",
            "npm",
            "--package",
            "safe-pkg",
            "--version",
            "1.0.0",
            "--published-at",
            &old_pub,
        ])
        .output()
        .unwrap();
    assert_eq!(allow_chk.status.code(), Some(0));

    let block_chk = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args(["policy", "check", "--config"])
        .arg(&cfg_b_path)
        .args([
            "--ecosystem",
            "npm",
            "--package",
            "evil-pkg",
            "--version",
            "1.0.0",
        ])
        .output()
        .unwrap();
    assert_eq!(block_chk.status.code(), Some(2));

    let cli_sarif_path = cli_tmp.path().join("audit.sarif");
    let audit_cli = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args(["audit", "--config"])
        .arg(&cfg_b_path)
        .arg("--verify")
        .output()
        .unwrap();
    assert!(audit_cli.status.success());

    let audit_sarif_cli = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args(["audit", "--config"])
        .arg(&cfg_b_path)
        .arg("--sarif")
        .arg(&cli_sarif_path)
        .output()
        .unwrap();
    assert!(audit_sarif_cli.status.success());
    let cli_sarif: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&cli_sarif_path).unwrap()).unwrap();
    assert_eq!(cli_sarif["version"], "2.1.0");
}

// ============================================================================
// 7. Auditor-Ready Waiver Trail, CSV/NDJSON/SARIF Exports & Init Presets
// ============================================================================

#[tokio::test]
async fn e2e_waiver_audit_trail_csv_ndjson_and_presets() {
    let tmp = TempDir::new().unwrap();

    // 1. `pkgwall init --preset supply-chain-shield`
    let cfg_path = tmp.path().join("pkgwall.toml");
    let pol_path = tmp.path().join("policy.toml");
    let init_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args(["init", "--preset", "supply-chain-shield", "--output"])
        .arg(&cfg_path)
        .arg("--policy-output")
        .arg(&pol_path)
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let loaded = PkgwallConfig::from_file(&cfg_path).unwrap();
    assert!(loaded.policy.quarantine.enabled);
    assert_eq!(loaded.policy.quarantine.min_age_hours, 72);
    assert!(loaded.policy.malware.enabled);
    assert!(loaded.policy.malware.block_malicious);

    // Also test `--upstream-artifactory` fronting preset
    let front_cfg = tmp.path().join("front-artifactory.toml");
    let front_pol = tmp.path().join("front-policy.toml");
    let front_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args([
            "init",
            "--preset",
            "ci-cache",
            "--upstream-artifactory",
            "https://artifactory.corp.internal/artifactory",
            "--output",
        ])
        .arg(&front_cfg)
        .arg("--policy-output")
        .arg(&front_pol)
        .output()
        .unwrap();
    assert!(front_out.status.success());
    let loaded_front = PkgwallConfig::from_file(&front_cfg).unwrap();
    assert_eq!(
        loaded_front.upstreams.npm.url,
        "https://artifactory.corp.internal/artifactory/api/npm/npm-virtual"
    );
    assert_eq!(
        loaded_front.upstreams.maven.url,
        "https://artifactory.corp.internal/artifactory/libs-release"
    );

    // Point storage/metadata of our test config into TempDir
    let mut work_cfg = loaded;
    work_cfg.policy_path = None;
    work_cfg.storage = pkgwall_core::StorageConfig::Local {
        root: tmp.path().join("blobs"),
        max_size_bytes: None,
    };
    work_cfg.metadata = pkgwall_core::MetadataConfig::Sqlite {
        path: tmp.path().join("pkgwall.db"),
    };
    std::fs::write(&cfg_path, work_cfg.to_toml_string().unwrap()).unwrap();

    // 2. Add audited waiver via CLI
    let add_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args([
            "waiver",
            "add",
            "--config",
            cfg_path.to_str().unwrap(),
            "--ecosystem",
            "npm",
            "--package",
            "left-pad",
            "--version",
            "1.3.0",
            "--rule",
            "quarantine.cooldown",
            "--approved-by",
            "secops@acme.com",
            "--reason",
            "INC-4210 emergency hotfix, approved in CAB",
            "--ttl-hours",
            "48",
        ])
        .output()
        .unwrap();
    assert!(
        add_out.status.success(),
        "waiver add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    // List waivers as JSON and extract waiver ID
    let list_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args([
            "waiver",
            "list",
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let waivers: Vec<serde_json::Value> = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(waivers.len(), 1);
    let waiver_id = waivers[0]["id"].as_str().unwrap().to_string();
    assert_eq!(waivers[0]["approved_by"], "secops@acme.com");

    // 3. Revoke waiver via CLI with actor & reason
    let revoke_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args([
            "waiver",
            "revoke",
            &waiver_id,
            "--config",
            cfg_path.to_str().unwrap(),
            "--revoked-by",
            "lead@acme.com",
            "--reason",
            "hotfix aged past 72h",
        ])
        .output()
        .unwrap();
    assert!(
        revoke_out.status.success(),
        "waiver revoke failed: {}",
        String::from_utf8_lossy(&revoke_out.stderr)
    );

    // 4. Verify tamper-evident hash chain AND export CSV + NDJSON
    let csv_path = tmp.path().join("audit.csv");
    let ndjson_path = tmp.path().join("audit.ndjson");
    let verify_csv = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args([
            "audit",
            "--config",
            cfg_path.to_str().unwrap(),
            "--verify",
            "--csv",
            "--output",
            csv_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        verify_csv.status.success(),
        "audit --verify --csv failed: {}",
        String::from_utf8_lossy(&verify_csv.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&verify_csv.stdout);
    assert!(verify_stdout.contains("Audit chain valid: true (2 events)"));

    let csv_text = std::fs::read_to_string(&csv_path).unwrap();
    assert!(csv_text.starts_with("seq,id,timestamp,ecosystem,package,version,action,outcome,rule_ids,actor,waiver_id,digest,reason,prev_hash,event_hash\n"));
    assert!(csv_text.contains("waiver_create"));
    assert!(csv_text.contains("secops@acme.com"));
    assert!(csv_text.contains("waiver_revoke"));
    assert!(csv_text.contains("lead@acme.com"));
    assert!(csv_text.contains(&waiver_id));

    let ndjson_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args([
            "audit",
            "--config",
            cfg_path.to_str().unwrap(),
            "--ndjson",
            "--output",
            ndjson_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ndjson_out.status.success());
    let ndjson_text = std::fs::read_to_string(&ndjson_path).unwrap();
    let ndjson_lines: Vec<&str> = ndjson_text.lines().collect();
    assert_eq!(ndjson_lines.len(), 2);
    for line in ndjson_lines {
        let obj: serde_json::Value = serde_json::from_str(line).unwrap();
        assert!(obj["event_hash"].as_str().unwrap().len() == 64);
    }
}

// ============================================================================
// 8. Migration On-Ramp: `pkgwall migrate --from-artifactory` & `--from-nexus`
// ============================================================================

async fn spawn_mock_upstream(router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_migrate_from_artifactory_and_nexus_with_warm() {
    let art_jar = b"PK\x03\x04artifactory-sample-jar-content".to_vec();
    let art_jar_clone = art_jar.clone();
    let art_router = Router::new()
        .route(
            "/artifactory/api/repositories",
            get(|| async {
                Json(json!([
                    { "key": "libs-release", "type": "VIRTUAL", "packageType": "Maven", "url": "" },
                    { "key": "npm-virtual", "type": "VIRTUAL", "packageType": "npm", "url": "" },
                    { "key": "docker-virtual", "type": "VIRTUAL", "packageType": "Docker", "url": "" },
                    { "key": "generic-ignored", "type": "LOCAL", "packageType": "Generic", "url": "" }
                ]))
            }),
        )
        .route(
            "/artifactory/api/storage/libs-release",
            get(|| async {
                Json(json!({
                    "files": [
                        { "uri": "/com/acme/app/1.0.0/app-1.0.0.jar", "folder": false }
                    ]
                }))
            }),
        )
        .route(
            "/artifactory/libs-release/com/acme/app/1.0.0/app-1.0.0.jar",
            get(move || {
                let bytes = art_jar_clone.clone();
                async move { (StatusCode::OK, bytes) }
            }),
        );
    let art_base = spawn_mock_upstream(art_router).await;

    let tmp_art = TempDir::new().unwrap();
    let art_cfg_out = tmp_art.path().join("migrated-artifactory.toml");
    let art_base_cfg = PkgwallConfig {
        storage: pkgwall_core::StorageConfig::Local {
            root: tmp_art.path().join("blobs"),
            max_size_bytes: None,
        },
        metadata: pkgwall_core::MetadataConfig::Sqlite {
            path: tmp_art.path().join("pkgwall.db"),
        },
        ..Default::default()
    };
    let seed_art_cfg = tmp_art.path().join("seed.toml");
    std::fs::write(&seed_art_cfg, art_base_cfg.to_toml_string().unwrap()).unwrap();

    let art_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args([
            "migrate",
            "--from-artifactory",
            &format!("{art_base}/artifactory"),
            "--token",
            "art-token-123",
            "--repos",
            "libs-release,npm-virtual,docker-virtual",
            "--config",
            seed_art_cfg.to_str().unwrap(),
            "--output",
            art_cfg_out.to_str().unwrap(),
            "--warm",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        art_out.status.success(),
        "artifactory migrate failed: {}",
        String::from_utf8_lossy(&art_out.stderr)
    );
    let art_summary: serde_json::Value = serde_json::from_slice(&art_out.stdout).unwrap();
    assert_eq!(art_summary["source_kind"], "artifactory");
    assert_eq!(art_summary["discovered_repos"].as_array().unwrap().len(), 3);
    assert_eq!(art_summary["artifacts_warmed"], 1);
    assert_eq!(art_summary["bytes_warmed"], art_jar.len() as u64);

    let migrated_art_cfg = PkgwallConfig::from_file(&art_cfg_out).unwrap();
    assert_eq!(
        migrated_art_cfg.upstreams.maven.url,
        format!("{art_base}/artifactory/libs-release")
    );
    assert_eq!(
        migrated_art_cfg.upstreams.npm.url,
        format!("{art_base}/artifactory/api/npm/npm-virtual")
    );

    // Nexus 3 mock server with 2-page continuationToken pagination
    let nex_base_cell = Arc::new(std::sync::OnceLock::<String>::new());
    let nex_base_for_page = nex_base_cell.clone();
    let nex_tgz_1 = b"nexus-npm-tarball-page1".to_vec();
    let nex_tgz_2 = b"nexus-npm-tarball-page2".to_vec();
    let nex_1 = nex_tgz_1.clone();
    let nex_2 = nex_tgz_2.clone();
    let nex_router = Router::new()
        .route(
            "/service/rest/v1/repositories",
            get(|| async {
                Json(json!([
                    { "name": "npm-group", "format": "npm", "type": "group", "url": "" },
                    { "name": "maven-public", "format": "maven2", "type": "group", "url": "" }
                ]))
            }),
        )
        .route(
            "/service/rest/v1/assets",
            get(move |AxumQuery(q): AxumQuery<HashMap<String, String>>| {
                let base_cell = nex_base_for_page.clone();
                async move {
                    let base = base_cell.get().cloned().unwrap_or_default();
                    let repo = q.get("repository").map(String::as_str).unwrap_or("");
                    if repo != "npm-group" {
                        return Json(json!({ "items": [], "continuationToken": null }));
                    }
                    if q.get("continuationToken").map(String::as_str) == Some("page-2") {
                        Json(json!({
                            "items": [{
                                "path": "pkg-b/-/pkg-b-2.0.0.tgz",
                                "downloadUrl": format!("{base}/repository/npm-group/pkg-b/-/pkg-b-2.0.0.tgz"),
                                "contentType": "application/gzip"
                            }],
                            "continuationToken": null
                        }))
                    } else {
                        Json(json!({
                            "items": [{
                                "path": "pkg-a/-/pkg-a-1.0.0.tgz",
                                "downloadUrl": format!("{base}/repository/npm-group/pkg-a/-/pkg-a-1.0.0.tgz"),
                                "contentType": "application/gzip"
                            }],
                            "continuationToken": "page-2"
                        }))
                    }
                }
            }),
        )
        .route(
            "/repository/npm-group/pkg-a/-/pkg-a-1.0.0.tgz",
            get(move || {
                let b = nex_1.clone();
                async move { (StatusCode::OK, b) }
            }),
        )
        .route(
            "/repository/npm-group/pkg-b/-/pkg-b-2.0.0.tgz",
            get(move || {
                let b = nex_2.clone();
                async move { (StatusCode::OK, b) }
            }),
        );
    let nex_base = spawn_mock_upstream(nex_router).await;
    let _ = nex_base_cell.set(nex_base.clone());

    let tmp_nex = TempDir::new().unwrap();
    let nex_cfg_out = tmp_nex.path().join("migrated-nexus.toml");
    let nex_seed = tmp_nex.path().join("seed.toml");
    let nex_base_cfg = PkgwallConfig {
        storage: pkgwall_core::StorageConfig::Local {
            root: tmp_nex.path().join("blobs"),
            max_size_bytes: None,
        },
        metadata: pkgwall_core::MetadataConfig::Sqlite {
            path: tmp_nex.path().join("pkgwall.db"),
        },
        ..Default::default()
    };
    std::fs::write(&nex_seed, nex_base_cfg.to_toml_string().unwrap()).unwrap();

    let nex_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args([
            "migrate",
            "--from-nexus",
            &nex_base,
            "--username",
            "admin",
            "--password",
            "secret",
            "--config",
            nex_seed.to_str().unwrap(),
            "--output",
            nex_cfg_out.to_str().unwrap(),
            "--warm",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        nex_out.status.success(),
        "nexus migrate failed: {}",
        String::from_utf8_lossy(&nex_out.stderr)
    );
    let nex_summary: serde_json::Value = serde_json::from_slice(&nex_out.stdout).unwrap();
    assert_eq!(nex_summary["source_kind"], "nexus");
    assert_eq!(nex_summary["artifacts_warmed"], 2);
    assert_eq!(
        nex_summary["bytes_warmed"],
        (nex_tgz_1.len() + nex_tgz_2.len()) as u64
    );

    let migrated_nex_cfg = PkgwallConfig::from_file(&nex_cfg_out).unwrap();
    assert_eq!(
        migrated_nex_cfg.upstreams.npm.url,
        format!("{nex_base}/repository/npm-group")
    );
    assert_eq!(
        migrated_nex_cfg.upstreams.maven.url,
        format!("{nex_base}/repository/maven-public")
    );
}
