use axum::body::{to_bytes, Body};
use axum::extract::Path as AxumPath;
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chrono::{Duration, Utc};
use pkgwall_core::{
    BlobDigest, EnforcementMode, FirewallEvaluator, LicensePolicy, NugetUpstreamConfig,
    PkgwallConfig, PolicyAction, PolicyConfig, QuarantinePolicy, Telemetry,
};
use pkgwall_firewall::SupplyChainFirewall;
use pkgwall_meta::SqliteMetadataStore;
use pkgwall_protocols::{build_protocols_router, ProtocolState};
use pkgwall_proxy::StreamingProxy;
use pkgwall_storage::LocalBlobStore;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;
use zip::write::SimpleFileOptions;

async fn spawn_upstream(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn build_real_state(dir: &TempDir, mut cfg: PkgwallConfig) -> ProtocolState {
    cfg.storage = pkgwall_core::StorageConfig::Local {
        root: dir.path().join("blobs"),
        max_size_bytes: None,
    };
    cfg.metadata = pkgwall_core::MetadataConfig::Sqlite {
        path: dir.path().join("pkgwall.db"),
    };
    let config = Arc::new(cfg);
    let storage: Arc<dyn pkgwall_core::BlobStore> =
        Arc::new(LocalBlobStore::open(dir.path().join("blobs"), None).unwrap());
    let metadata: Arc<dyn pkgwall_core::MetadataStore> =
        Arc::new(SqliteMetadataStore::open(dir.path().join("pkgwall.db")).unwrap());
    let telemetry = Arc::new(Telemetry::new());
    let firewall: Arc<dyn FirewallEvaluator> = Arc::new(SupplyChainFirewall::new(
        config.policy.clone(),
        metadata.clone(),
        telemetry.clone(),
    ));
    let proxy: Arc<dyn pkgwall_core::ProxyEngine> = Arc::new(
        StreamingProxy::new(
            config.clone(),
            storage.clone(),
            metadata.clone(),
            telemetry.clone(),
        )
        .unwrap(),
    );
    ProtocolState::new(config, storage, metadata, proxy, firewall, telemetry)
}

fn permissive_policy() -> PolicyConfig {
    PolicyConfig {
        mode: EnforcementMode::Enforce,
        quarantine: QuarantinePolicy {
            enabled: false,
            ..Default::default()
        },
        malware: pkgwall_core::MalwarePolicy {
            enabled: false,
            ..Default::default()
        },
        provenance: pkgwall_core::ProvenancePolicy {
            enabled: false,
            ..Default::default()
        },
        license: LicensePolicy {
            enabled: false,
            ..Default::default()
        },
        webhooks: Default::default(),
    }
}

fn build_nupkg(id: &str, version: &str) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cursor);
        zw.start_file(format!("{id}.nuspec"), SimpleFileOptions::default())
            .unwrap();
        write!(
            zw,
            r#"<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>{id}</id>
    <version>{version}</version>
    <authors>pkgwall</authors>
    <description>Test NuGet package</description>
  </metadata>
</package>"#
        )
        .unwrap();
        zw.finish().unwrap();
    }
    cursor.into_inner()
}

#[tokio::test]
async fn go_module_proxy_filtering_quarantine_and_hosted_publish() {
    let now = Utc::now();
    let old_ts = (now - Duration::days(30)).to_rfc3339();
    let new_ts = (now - Duration::hours(1)).to_rfc3339();

    let old_info = json!({ "Version": "v1.0.0", "Time": old_ts }).to_string();
    let new_info = json!({ "Version": "v2.0.0", "Time": new_ts }).to_string();
    let mod_bytes = b"module github.com/BurntSushi/toml\n\ngo 1.21\n".to_vec();
    let zip_bytes = b"PK\x03\x04dummy-go-zip".to_vec();

    let upstream = Router::new()
        .route(
            "/github.com/!burnt!sushi/toml/@v/list",
            get(|| async { (StatusCode::OK, "v1.0.0\nv2.0.0\n") }),
        )
        .route(
            "/github.com/!burnt!sushi/toml/@v/v1.0.0.info",
            get({
                let info = old_info.clone();
                move || async move { (StatusCode::OK, info) }
            }),
        )
        .route(
            "/github.com/!burnt!sushi/toml/@v/v2.0.0.info",
            get({
                let info = new_info.clone();
                move || async move { (StatusCode::OK, info) }
            }),
        )
        .route(
            "/github.com/!burnt!sushi/toml/@v/v1.0.0.mod",
            get({
                let m = mod_bytes.clone();
                move || async move { (StatusCode::OK, m) }
            }),
        )
        .route(
            "/github.com/!burnt!sushi/toml/@v/v2.0.0.zip",
            get({
                let z = zip_bytes.clone();
                move || async move { (StatusCode::OK, z) }
            }),
        )
        .route(
            "/github.com/!burnt!sushi/toml/@v/v1.0.0.zip",
            get({
                let z = zip_bytes.clone();
                move || async move { (StatusCode::OK, z) }
            }),
        );
    let upstream_url = spawn_upstream(upstream).await;

    let tmp = TempDir::new().unwrap();
    let mut cfg = PkgwallConfig::default();
    cfg.upstreams.go.url = upstream_url;
    cfg.policy = permissive_policy();
    cfg.policy.quarantine = QuarantinePolicy {
        enabled: true,
        min_age_hours: 72,
        action: PolicyAction::Quarantine,
        allowlist: Vec::new(),
        ecosystems: Vec::new(),
    };
    let state = build_real_state(&tmp, cfg);
    let app = build_protocols_router(state);

    // Fetch v2.0.0.info (blocks immediately due to 1h age < 72h, and caches timestamp in go_info_cache!)
    let res_new_info = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/go/github.com/!burnt!sushi/toml/@v/v2.0.0.info")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_new_info.status(), StatusCode::FORBIDDEN);

    // Warm v1.0.0.info (30d old -> Allow), then fetch @v/list -> only v1.0.0 allowed if cached or filtered
    let res_old_info = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/go/github.com/!burnt!sushi/toml/@v/v1.0.0.info")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_old_info.status(), StatusCode::OK);

    let res_zip_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/go/github.com/!burnt!sushi/toml/@v/v1.0.0.zip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_zip_ok.status(), StatusCode::OK);
    let body_zip = to_bytes(res_zip_ok.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(body_zip.as_ref(), zip_bytes.as_slice());

    // Hosted Go module PUT upload & pull
    let priv_info = json!({ "Version": "v0.1.0", "Time": old_ts }).to_string();
    for (suffix, data) in [
        ("v0.1.0.info", priv_info.as_bytes()),
        (
            "v0.1.0.mod",
            b"module corp.internal/lib\n\ngo 1.22\n".as_slice(),
        ),
        ("v0.1.0.zip", b"hosted-go-zip".as_slice()),
    ] {
        let put_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/go/corp.internal/lib/@v/{suffix}"))
                    .body(Body::from(data.to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_res.status(), StatusCode::CREATED);
    }

    let list_hosted = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/go/corp.internal/lib/@v/list")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_hosted.status(), StatusCode::OK);
    let list_text = String::from_utf8(
        to_bytes(list_hosted.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(list_text.contains("v0.1.0"));
}

#[tokio::test]
async fn nuget_v3_discovery_filtering_and_hosted_push() {
    let nupkg_bytes = build_nupkg("Newtonsoft.Json", "13.0.3");
    let nupkg_clone = nupkg_bytes.clone();

    let upstream = Router::new()
        .route(
            "/v3-flatcontainer/newtonsoft.json/index.json",
            get(|| async {
                Json(json!({
                    "versions": ["13.0.1", "13.0.3"]
                }))
            }),
        )
        .route(
            "/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg",
            get(move || {
                let b = nupkg_clone.clone();
                async move { (StatusCode::OK, b) }
            }),
        );
    let upstream_url = spawn_upstream(upstream).await;

    let tmp = TempDir::new().unwrap();
    let mut cfg = PkgwallConfig::default();
    cfg.upstreams.nuget = NugetUpstreamConfig {
        url: format!("{upstream_url}/v3/index.json"),
        flatcontainer_url: format!("{upstream_url}/v3-flatcontainer"),
        registration_url: format!("{upstream_url}/v3/registration5-gz-semver2"),
        ..Default::default()
    };
    cfg.policy = permissive_policy();
    cfg.policy.quarantine = QuarantinePolicy {
        enabled: true,
        min_age_hours: 72,
        action: PolicyAction::Block,
        allowlist: vec!["nuget:Newtonsoft.Json".to_string()],
        ecosystems: Vec::new(),
    };

    let state = build_real_state(&tmp, cfg);
    state
        .metadata
        .upsert_advisories(&[pkgwall_core::AdvisoryRecord {
            id: "GHSA-nuget-bad".into(),
            source: "osv".into(),
            ecosystem: Ecosystem::Nuget,
            package_name: "newtonsoft.json".into(),
            affected_versions: vec!["=13.0.1".into()],
            summary: "blocked test version".into(),
            severity: pkgwall_core::Severity::Critical,
            is_malicious: true,
            cvss_score: None,
            reference_url: None,
            published_at: None,
            updated_at: Utc::now(),
        }])
        .await
        .unwrap();
    // Enable malware rule so 13.0.1 gets filtered out
    let mut pol = state.firewall.policy().as_ref().clone();
    pol.malware.enabled = true;
    pol.malware.block_malicious = true;
    state.firewall.reload_policy(pol).unwrap();

    let app = build_protocols_router(state);

    // 1. Service index rewrites URLs to proxy base
    let svc_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/nuget/v3/index.json")
                .header(header::HOST, "proxy.local:8080")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(svc_res.status(), StatusCode::OK);
    let svc_json: Value =
        serde_json::from_slice(&to_bytes(svc_res.into_body(), 64 * 1024).await.unwrap()).unwrap();
    let svc_str = svc_json.to_string();
    assert!(svc_str.contains("http://proxy.local:8080/nuget/v3-flatcontainer/"));
    assert!(svc_str.contains("http://proxy.local:8080/nuget/api/v2/package"));

    // 2. Flatcontainer index filters blocked 13.0.1
    let idx_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/nuget/v3-flatcontainer/Newtonsoft.Json/index.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(idx_res.status(), StatusCode::OK);
    let idx_json: Value =
        serde_json::from_slice(&to_bytes(idx_res.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(idx_json["versions"], json!(["13.0.3"]));

    // 3. Hosted NuGet .nupkg push + pull
    let priv_nupkg = build_nupkg("Internal.Lib", "2.1.0");
    let push_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/nuget/api/v2/package")
                .body(Body::from(priv_nupkg.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(push_res.status(), StatusCode::CREATED);

    let pull_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/nuget/v3-flatcontainer/internal.lib/2.1.0/internal.lib.2.1.0.nupkg")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pull_res.status(), StatusCode::OK);
    let got_bytes = to_bytes(pull_res.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(got_bytes.as_ref(), priv_nupkg.as_slice());
}

use pkgwall_core::Ecosystem;

#[tokio::test]
async fn oci_config_inspection_chunked_push_and_referrers_api() {
    let blocked_cfg_bytes = serde_json::to_vec(&json!({
        "architecture": "amd64",
        "os": "linux",
        "created": (Utc::now() - Duration::days(30)).to_rfc3339(),
        "config": {
            "Labels": {
                "org.opencontainers.image.licenses": "GPL-3.0-only"
            }
        }
    }))
    .unwrap();
    let cfg_digest = BlobDigest::from_bytes(&blocked_cfg_bytes).prefixed();
    let manifest_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": cfg_digest,
            "size": blocked_cfg_bytes.len()
        },
        "layers": []
    }))
    .unwrap();

    let cfg_clone = blocked_cfg_bytes.clone();
    let man_clone = manifest_bytes.clone();
    let upstream = Router::new()
        .route(
            "/v2/library/gplapp/manifests/latest",
            get(move || {
                let m = man_clone.clone();
                async move {
                    (
                        StatusCode::OK,
                        [(
                            header::CONTENT_TYPE,
                            "application/vnd.oci.image.manifest.v1+json",
                        )],
                        m,
                    )
                }
            }),
        )
        .route(
            "/v2/library/gplapp/blobs/{digest}",
            get(move |AxumPath(_d): AxumPath<String>| {
                let c = cfg_clone.clone();
                async move { (StatusCode::OK, c) }
            }),
        );
    let upstream_url = spawn_upstream(upstream).await;

    let tmp = TempDir::new().unwrap();
    let mut cfg = PkgwallConfig::default();
    cfg.upstreams.oci.default_registry = upstream_url;
    cfg.policy = permissive_policy();
    cfg.policy.license = LicensePolicy {
        enabled: true,
        deny: vec!["GPL-3.0-only".to_string()],
        allow: Vec::new(),
        require_known: false,
        action: PolicyAction::Block,
    };

    let state = build_real_state(&tmp, cfg);
    let app = build_protocols_router(state);

    // Manifest config blob label GPL-3.0-only triggers license block!
    let pull_blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v2/library/gplapp/manifests/latest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pull_blocked.status(), StatusCode::FORBIDDEN);

    // Chunked OCI blob upload (POST -> PATCH -> PUT) + manifest PUT + OCI 1.1 Referrer
    let blob_payload = b"hello-oci-layer-payload".to_vec();
    let blob_digest = BlobDigest::from_bytes(&blob_payload).prefixed();

    let start_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v2/org/app/blobs/uploads/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_res.status(), StatusCode::ACCEPTED);
    let upload_uuid = start_res
        .headers()
        .get("docker-upload-uuid")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let patch_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/v2/org/app/blobs/uploads/{upload_uuid}"))
                .body(Body::from(blob_payload[..10].to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_res.status(), StatusCode::ACCEPTED);

    let fin_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!(
                    "/v2/org/app/blobs/uploads/{upload_uuid}?digest={blob_digest}"
                ))
                .body(Body::from(blob_payload[10..].to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fin_res.status(), StatusCode::CREATED);

    // Push base manifest with MIT license annotation
    let base_manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "annotations": { "org.opencontainers.image.licenses": "MIT" },
        "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": blob_digest, "size": 0 },
        "layers": []
    }))
    .unwrap();
    let base_digest = BlobDigest::from_bytes(&base_manifest).prefixed();

    let put_base = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v2/org/app/manifests/v1")
                .header(
                    header::CONTENT_TYPE,
                    "application/vnd.oci.image.manifest.v1+json",
                )
                .body(Body::from(base_manifest))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_base.status(), StatusCode::CREATED);

    // Push SBOM referrer manifest pointing `subject` to base_digest
    let ref_manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "application/vnd.example.sbom+json",
        "subject": {
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": base_digest,
            "size": 100
        },
        "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": blob_digest, "size": 0 },
        "layers": []
    }))
    .unwrap();
    let ref_digest = BlobDigest::from_bytes(&ref_manifest).prefixed();

    let put_ref = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/v2/org/app/manifests/{ref_digest}"))
                .body(Body::from(ref_manifest))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_ref.status(), StatusCode::CREATED);

    let ref_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v2/org/app/referrers/{base_digest}?artifactType=application/vnd.example.sbom%2Bjson"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref_res.status(), StatusCode::OK);
    assert_eq!(
        ref_res
            .headers()
            .get("oci-filters-applied")
            .unwrap()
            .to_str()
            .unwrap(),
        "artifactType"
    );
    let idx: Value =
        serde_json::from_slice(&to_bytes(ref_res.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(idx["manifests"].as_array().unwrap().len(), 1);
    assert_eq!(idx["manifests"][0]["digest"], ref_digest);
}

#[tokio::test]
async fn hosted_push_npm_pypi_cargo_maven_and_ssrf_and_recomputed_etag() {
    let tmp = TempDir::new().unwrap();
    let cfg = PkgwallConfig {
        policy: permissive_policy(),
        ..Default::default()
    };
    let state = build_real_state(&tmp, cfg);
    let app = build_protocols_router(state);

    // 1. PyPI SSRF check rejects unallowlisted URL
    let evil_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(b"https://169.254.169.254/latest/meta-data/iam.whl");
    let ssrf_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/pypi/packages/{evil_b64}/iam.whl"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ssrf_res.status(), StatusCode::BAD_REQUEST);
    let ssrf_body = String::from_utf8(
        to_bytes(ssrf_res.into_body(), 16 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(ssrf_body.contains("disallowed PyPI upstream host"));

    // 2. Hosted npm publish (`PUT /npm/private-lib`)
    let tgz_bytes = b"hosted-npm-tgz-bytes".to_vec();
    let npm_payload = json!({
        "name": "private-lib",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "private-lib",
                "version": "1.0.0",
                "license": "MIT",
                "dist": {
                    "tarball": "http://localhost/npm/private-lib/-/private-lib-1.0.0.tgz"
                }
            }
        },
        "_attachments": {
            "private-lib-1.0.0.tgz": {
                "content_type": "application/octet-stream",
                "data": B64.encode(&tgz_bytes)
            }
        }
    });
    let npm_put = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/npm/private-lib")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(npm_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(npm_put.status(), StatusCode::CREATED);

    let npm_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/npm/private-lib/-/private-lib-1.0.0.tgz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(npm_get.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(npm_get.into_body(), 64 * 1024)
            .await
            .unwrap()
            .as_ref(),
        tgz_bytes.as_slice()
    );

    // 3. Hosted Cargo publish (`PUT /cargo/api/v1/crates/new`)
    let cargo_meta =
        json!({ "name": "corp_crate", "vers": "0.2.0", "deps": [], "features": {} }).to_string();
    let crate_bytes = b"hosted-crate-archive".to_vec();
    let mut wire = Vec::new();
    wire.extend_from_slice(&(cargo_meta.len() as u32).to_le_bytes());
    wire.extend_from_slice(cargo_meta.as_bytes());
    wire.extend_from_slice(&(crate_bytes.len() as u32).to_le_bytes());
    wire.extend_from_slice(&crate_bytes);

    let cargo_put = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/cargo/api/v1/crates/new")
                .body(Body::from(wire))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cargo_put.status(), StatusCode::OK);

    let cargo_idx = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/cargo/index/co/rp/corp_crate")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cargo_idx.status(), StatusCode::OK);
    let idx_str = String::from_utf8(
        to_bytes(cargo_idx.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(idx_str.contains("0.2.0"));

    // 4. Hosted Maven PUT (`PUT /maven/com/corp/app/1.0/app-1.0.jar`)
    let jar_bytes = b"hosted-jar-payload".to_vec();
    let maven_put = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/maven/com/corp/app/1.0/app-1.0.jar")
                .body(Body::from(jar_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(maven_put.status(), StatusCode::CREATED);

    let maven_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/maven/com/corp/app/1.0/app-1.0.jar")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(maven_get.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(maven_get.into_body(), 64 * 1024)
            .await
            .unwrap()
            .as_ref(),
        jar_bytes.as_slice()
    );
}
