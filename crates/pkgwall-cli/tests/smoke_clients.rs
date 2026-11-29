use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use base64::Engine as _;
use chrono::{Duration as ChronoDuration, Utc};
use flate2::write::GzEncoder;
use flate2::Compression;
use pkgwall_core::{MetadataConfig, PkgwallConfig, StorageConfig};
use pkgwall_firewall::SupplyChainFirewall;
use pkgwall_meta::SqliteMetadataStore;
use pkgwall_proxy::StreamingProxy;
use pkgwall_server::{build_router, ServerState};
use pkgwall_storage::LocalBlobStore;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;

struct RunningServer {
    base_url: String,
    _handle: tokio::task::JoinHandle<()>,
}

async fn start_pkgwall(mut cfg: PkgwallConfig, tmp_root: &Path) -> RunningServer {
    cfg.storage = StorageConfig::Local {
        root: tmp_root.join("blobs"),
        max_size_bytes: None,
    };
    cfg.metadata = MetadataConfig::Sqlite {
        path: tmp_root.join("pkgwall.db"),
    };
    cfg.policy.malware.enabled = false;
    cfg.policy.malware.feeds = Vec::new();
    cfg.policy.quarantine.enabled = true;
    cfg.policy.quarantine.min_age_hours = 72;

    let config_arc = Arc::new(cfg);
    let storage = Arc::new(LocalBlobStore::open(tmp_root.join("blobs"), None).unwrap());
    let metadata = Arc::new(SqliteMetadataStore::open(tmp_root.join("pkgwall.db")).unwrap());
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
        .unwrap(),
    );
    let state = ServerState::new(config_arc, storage, metadata, proxy, firewall, telemetry);
    let app = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    RunningServer {
        base_url,
        _handle: handle,
    }
}

fn find_bin(name: &str, fallbacks: &[&str]) -> PathBuf {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    for fb in fallbacks {
        let p = PathBuf::from(fb);
        if p.is_file() {
            return p;
        }
    }
    panic!("required CLI tool `{name}` not found in PATH or fallbacks {fallbacks:?}");
}

fn make_tgz(files: &[(&str, &[u8])]) -> Vec<u8> {
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar = tar::Builder::new(encoder);
    for (path, content) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, path, *content).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

fn make_wheel_zip(pkg_name: &str, version: &str) -> Vec<u8> {
    let buf = std::io::Cursor::new(Vec::new());
    let mut writer = zip::ZipWriter::new(buf);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    let mod_name = pkg_name.replace('-', "_");
    let init_path = format!("{mod_name}/__init__.py");
    let init_bytes = format!("__version__ = \"{version}\"\n").into_bytes();
    writer.start_file(&init_path, opts).unwrap();
    writer.write_all(&init_bytes).unwrap();

    let dist_info = format!("{mod_name}-{version}.dist-info");
    let meta_path = format!("{dist_info}/METADATA");
    let meta_bytes =
        format!("Metadata-Version: 2.1\nName: {pkg_name}\nVersion: {version}\n").into_bytes();
    writer.start_file(&meta_path, opts).unwrap();
    writer.write_all(&meta_bytes).unwrap();

    let wheel_path = format!("{dist_info}/WHEEL");
    let wheel_bytes =
        b"Wheel-Version: 1.0\nGenerator: pkgwall-smoke\nRoot-Is-Purelib: true\nTag: py3-none-any\n";
    writer.start_file(&wheel_path, opts).unwrap();
    writer.write_all(wheel_bytes).unwrap();

    let record_path = format!("{dist_info}/RECORD");
    let record_body = format!(
        "{init_path},sha256={}, {}\n{meta_path},sha256={}, {}\n{wheel_path},sha256={}, {}\n{record_path},,\n",
        b64_sha256(&init_bytes),
        init_bytes.len(),
        b64_sha256(&meta_bytes),
        meta_bytes.len(),
        b64_sha256(wheel_bytes),
        wheel_bytes.len(),
    );
    writer.start_file(&record_path, opts).unwrap();
    writer.write_all(record_body.as_bytes()).unwrap();

    writer.finish().unwrap().into_inner()
}

fn b64_sha256(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(h.finalize())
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

fn npm_integrity_sha512(data: &[u8]) -> String {
    let mut h = Sha512::new();
    h.update(data);
    format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(h.finalize())
    )
}

// ---------------------------------------------------------------------------
// 1. Real `npm` CLI smoke test (unscoped + scoped @acme/demo)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SmokeNpmState {
    upstream_base: String,
    unscoped_tgz: Arc<Vec<u8>>,
    scoped_tgz: Arc<Vec<u8>>,
    tarball_hits: Arc<AtomicUsize>,
}

async fn smoke_npm_handler(State(state): State<SmokeNpmState>, uri: Uri) -> Response {
    let old_time = (Utc::now() - ChronoDuration::days(10)).to_rfc3339();
    match uri.path() {
        "/smoke-hello" => axum::Json(serde_json::json!({
            "_id": "smoke-hello",
            "name": "smoke-hello",
            "dist-tags": { "latest": "1.0.0" },
            "time": { "1.0.0": old_time },
            "versions": {
                "1.0.0": {
                    "name": "smoke-hello",
                    "version": "1.0.0",
                    "license": "MIT",
                    "dist": {
                        "tarball": format!("{}/smoke-hello/-/smoke-hello-1.0.0.tgz", state.upstream_base),
                        "shasum": sha1_hex(&state.unscoped_tgz),
                        "integrity": npm_integrity_sha512(&state.unscoped_tgz),
                    }
                }
            }
        }))
        .into_response(),
        "/@acme%2fdemo" | "/@acme%2Fdemo" | "/@acme/demo" => axum::Json(serde_json::json!({
            "_id": "@acme/demo",
            "name": "@acme/demo",
            "dist-tags": { "latest": "1.0.0" },
            "time": { "1.0.0": old_time },
            "versions": {
                "1.0.0": {
                    "name": "@acme/demo",
                    "version": "1.0.0",
                    "license": "Apache-2.0",
                    "dist": {
                        "tarball": format!("{}/@acme/demo/-/demo-1.0.0.tgz", state.upstream_base),
                        "shasum": sha1_hex(&state.scoped_tgz),
                        "integrity": npm_integrity_sha512(&state.scoped_tgz),
                    }
                }
            }
        }))
        .into_response(),
        "/smoke-hello/-/smoke-hello-1.0.0.tgz" => {
            state.tarball_hits.fetch_add(1, Ordering::SeqCst);
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/octet-stream")],
                state.unscoped_tgz.as_ref().clone(),
            )
                .into_response()
        }
        "/@acme/demo/-/demo-1.0.0.tgz" => {
            state.tarball_hits.fetch_add(1, Ordering::SeqCst);
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/octet-stream")],
                state.scoped_tgz.as_ref().clone(),
            )
                .into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

#[tokio::test]
async fn smoke_real_npm_client() {
    let npm_bin = find_bin(
        "npm",
        &[
            "/Users/graham/.local/bin/npm",
            "/usr/local/bin/npm",
            "/opt/homebrew/bin/npm",
        ],
    );

    let unscoped_tgz = make_tgz(&[
        (
            "package/package.json",
            br#"{"name":"smoke-hello","version":"1.0.0","main":"index.js","license":"MIT"}"#,
        ),
        (
            "package/index.js",
            b"module.exports = () => 'hello-from-pkgwall';\n",
        ),
    ]);
    let scoped_tgz = make_tgz(&[
        (
            "package/package.json",
            br#"{"name":"@acme/demo","version":"1.0.0","main":"index.js","license":"Apache-2.0"}"#,
        ),
        (
            "package/index.js",
            b"module.exports = () => 'scoped-hello';\n",
        ),
    ]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_base = format!("http://{}", listener.local_addr().unwrap());
    let tarball_hits = Arc::new(AtomicUsize::new(0));
    let state = SmokeNpmState {
        upstream_base: upstream_base.clone(),
        unscoped_tgz: Arc::new(unscoped_tgz),
        scoped_tgz: Arc::new(scoped_tgz),
        tarball_hits: tarball_hits.clone(),
    };
    let app = Router::new().fallback(smoke_npm_handler).with_state(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut cfg = PkgwallConfig::default();
    cfg.upstreams.npm.url = upstream_base;
    let srv = start_pkgwall(cfg, tmp.path()).await;
    let registry_url = format!("{}/npm", srv.base_url);

    let npm_cache = tmp.path().join("npm-cache");
    let npmrc = tmp.path().join("npmrc");
    std::fs::write(&npmrc, "").unwrap();
    let proj1 = tmp.path().join("proj1");
    std::fs::create_dir_all(&proj1).unwrap();
    std::fs::write(
        proj1.join("package.json"),
        r#"{"name":"smoke-app","version":"1.0.0","private":true}"#,
    )
    .unwrap();

    // 1. npm view unscoped & scoped
    for pkg in ["smoke-hello", "@acme/demo"] {
        let view = Command::new(&npm_bin)
            .args([
                "view",
                pkg,
                "--registry",
                &registry_url,
                "--cache",
                npm_cache.to_str().unwrap(),
                "--userconfig",
                npmrc.to_str().unwrap(),
                "--json",
            ])
            .env("npm_config_update_notifier", "false")
            .output()
            .await
            .unwrap();
        assert!(
            view.status.success(),
            "npm view {pkg} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&view.stdout),
            String::from_utf8_lossy(&view.stderr)
        );
        let v: serde_json::Value = serde_json::from_slice(&view.stdout).unwrap();
        assert_eq!(v["name"], pkg);
        assert_eq!(v["version"], "1.0.0");
    }

    // 2. npm install unscoped + scoped into isolated project
    let install1 = Command::new(&npm_bin)
        .args([
            "install",
            "smoke-hello",
            "@acme/demo",
            "--registry",
            &registry_url,
            "--cache",
            npm_cache.to_str().unwrap(),
            "--userconfig",
            npmrc.to_str().unwrap(),
            "--prefix",
            proj1.to_str().unwrap(),
            "--no-audit",
            "--no-fund",
        ])
        .env("npm_config_update_notifier", "false")
        .output()
        .await
        .unwrap();
    assert!(
        install1.status.success(),
        "npm install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install1.stdout),
        String::from_utf8_lossy(&install1.stderr)
    );
    assert!(proj1
        .join("node_modules/smoke-hello/package.json")
        .is_file());
    assert!(proj1.join("node_modules/@acme/demo/package.json").is_file());
    assert_eq!(tarball_hits.load(Ordering::SeqCst), 2);

    // 3. Second npm install with fresh npm cache proves pkgwall CAS warm hit (zero extra upstream hits)
    let npm_cache2 = tmp.path().join("npm-cache-2");
    let proj2 = tmp.path().join("proj2");
    std::fs::create_dir_all(&proj2).unwrap();
    std::fs::write(
        proj2.join("package.json"),
        r#"{"name":"smoke-app-2","version":"1.0.0","private":true}"#,
    )
    .unwrap();
    let install2 = Command::new(&npm_bin)
        .args([
            "install",
            "smoke-hello",
            "@acme/demo",
            "--registry",
            &registry_url,
            "--cache",
            npm_cache2.to_str().unwrap(),
            "--userconfig",
            npmrc.to_str().unwrap(),
            "--prefix",
            proj2.to_str().unwrap(),
            "--no-audit",
            "--no-fund",
        ])
        .env("npm_config_update_notifier", "false")
        .output()
        .await
        .unwrap();
    assert!(install2.status.success());
    assert_eq!(tarball_hits.load(Ordering::SeqCst), 2);
}

// ---------------------------------------------------------------------------
// 2. Real `pip3` + `uv` CLI smoke tests
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SmokePypiState {
    upstream_base: String,
    whl_bytes: Arc<Vec<u8>>,
    whl_sha: String,
    hits: Arc<AtomicUsize>,
}

async fn smoke_pypi_simple_pkg(
    State(state): State<SmokePypiState>,
    AxumPath(pkg): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if pkg != "smoke-py" {
        return StatusCode::NOT_FOUND.into_response();
    }
    let filename = "smoke_py-1.0.0-py3-none-any.whl";
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let old_upload = (Utc::now() - ChronoDuration::days(10)).to_rfc3339();

    if accept.contains("application/vnd.pypi.simple.v1+json") {
        let body = serde_json::json!({
            "meta": { "api-version": "1.1" },
            "name": "smoke-py",
            "files": [{
                "filename": filename,
                "url": format!("{}/files/{filename}", state.upstream_base),
                "hashes": { "sha256": state.whl_sha },
                "upload-time": old_upload
            }]
        });
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/vnd.pypi.simple.v1+json")],
            body.to_string(),
        )
            .into_response();
    }

    let html = format!(
        "<!DOCTYPE html><html><body><a href=\"{}/files/{filename}#sha256={}\">{filename}</a></body></html>",
        state.upstream_base, state.whl_sha
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response()
}

async fn smoke_pypi_file(
    State(state): State<SmokePypiState>,
    AxumPath(filename): AxumPath<String>,
) -> Response {
    if filename != "smoke_py-1.0.0-py3-none-any.whl" {
        return StatusCode::NOT_FOUND.into_response();
    }
    state.hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        state.whl_bytes.as_ref().clone(),
    )
        .into_response()
}

#[tokio::test]
async fn smoke_real_pip3_and_uv_clients() {
    let pip3_bin = find_bin("pip3", &["/usr/local/bin/pip3", "/opt/homebrew/bin/pip3"]);
    let uv_bin = find_bin(
        "uv",
        &["/Users/graham/.local/bin/uv", "/opt/homebrew/bin/uv"],
    );

    let whl = make_wheel_zip("smoke-py", "1.0.0");
    let whl_sha = sha256_hex(&whl);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_base = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let state = SmokePypiState {
        upstream_base: upstream_base.clone(),
        whl_bytes: Arc::new(whl.clone()),
        whl_sha,
        hits: hits.clone(),
    };
    let app = Router::new()
        .route("/simple/{pkg}/", get(smoke_pypi_simple_pkg))
        .route("/simple/{pkg}", get(smoke_pypi_simple_pkg))
        .route("/files/{filename}", get(smoke_pypi_file))
        .with_state(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut cfg = PkgwallConfig::default();
    cfg.upstreams.pypi.url = upstream_base;
    let srv = start_pkgwall(cfg, tmp.path()).await;
    let index_url = format!("{}/pypi/simple", srv.base_url);

    // 1. pip3 download
    let pip_dest = tmp.path().join("pip-dest");
    std::fs::create_dir_all(&pip_dest).unwrap();
    let pip_out = Command::new(&pip3_bin)
        .args([
            "download",
            "--index-url",
            &index_url,
            "--no-deps",
            "--dest",
            pip_dest.to_str().unwrap(),
            "--no-cache-dir",
            "--disable-pip-version-check",
            "smoke-py==1.0.0",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        pip_out.status.success(),
        "pip3 download failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pip_out.stdout),
        String::from_utf8_lossy(&pip_out.stderr)
    );
    let downloaded_whl = pip_dest.join("smoke_py-1.0.0-py3-none-any.whl");
    assert!(downloaded_whl.is_file());
    assert_eq!(std::fs::read(&downloaded_whl).unwrap(), whl);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. uv pip compile
    let req_in = tmp.path().join("requirements.in");
    std::fs::write(&req_in, "smoke-py==1.0.0\n").unwrap();
    let uv_cache = tmp.path().join("uv-cache");
    let uv_out = Command::new(&uv_bin)
        .args([
            "pip",
            "compile",
            req_in.to_str().unwrap(),
            "--index-url",
            &index_url,
            "--cache-dir",
            uv_cache.to_str().unwrap(),
            "--no-config",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        uv_out.status.success(),
        "uv pip compile failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&uv_out.stdout),
        String::from_utf8_lossy(&uv_out.stderr)
    );
    let uv_stdout = String::from_utf8_lossy(&uv_out.stdout);
    assert!(
        uv_stdout.contains("smoke-py==1.0.0"),
        "unexpected uv output:\n{uv_stdout}"
    );
}

// ---------------------------------------------------------------------------
// 3. Real `cargo` CLI sparse-registry smoke test
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SmokeCargoState {
    crate_tgz: Arc<Vec<u8>>,
    crate_sha: String,
    dl_hits: Arc<AtomicUsize>,
}

async fn smoke_cargo_index(
    State(state): State<SmokeCargoState>,
    AxumPath(path): AxumPath<String>,
) -> Response {
    if path != "sm/ok/smoke-crate" {
        return StatusCode::NOT_FOUND.into_response();
    }
    let old_pub =
        (Utc::now() - ChronoDuration::days(10)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let line = serde_json::json!({
        "name": "smoke-crate",
        "vers": "0.1.0",
        "deps": [],
        "cksum": state.crate_sha,
        "features": {},
        "yanked": false,
        "pubtime": old_pub
    })
    .to_string();
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        format!("{line}\n"),
    )
        .into_response()
}

async fn smoke_cargo_dl(
    State(state): State<SmokeCargoState>,
    AxumPath((name, version)): AxumPath<(String, String)>,
) -> Response {
    if name != "smoke-crate" || version != "0.1.0" {
        return StatusCode::NOT_FOUND.into_response();
    }
    state.dl_hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/gzip")],
        state.crate_tgz.as_ref().clone(),
    )
        .into_response()
}

#[tokio::test]
async fn smoke_real_cargo_client() {
    let cargo_bin = find_bin(
        "cargo",
        &["/opt/homebrew/bin/cargo", "/usr/local/bin/cargo"],
    );

    let crate_tgz = make_tgz(&[
        (
            "smoke-crate-0.1.0/Cargo.toml",
            b"[package]\nname = \"smoke-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "smoke-crate-0.1.0/src/lib.rs",
            b"pub fn hello() -> &'static str { \"ok\" }\n",
        ),
    ]);
    let crate_sha = sha256_hex(&crate_tgz);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_base = format!("http://{}", listener.local_addr().unwrap());
    let dl_hits = Arc::new(AtomicUsize::new(0));
    let state = SmokeCargoState {
        crate_tgz: Arc::new(crate_tgz),
        crate_sha,
        dl_hits: dl_hits.clone(),
    };
    let app = Router::new()
        .route("/index/{*path}", get(smoke_cargo_index))
        .route("/dl/{name}/{version}/download", get(smoke_cargo_dl))
        .with_state(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut cfg = PkgwallConfig::default();
    cfg.upstreams.cargo.index_url = format!("{upstream_base}/index");
    cfg.upstreams.cargo.dl_url = format!("{upstream_base}/dl/{{crate}}/{{version}}/download");
    let srv = start_pkgwall(cfg, tmp.path()).await;

    let cargo_home = tmp.path().join("cargo-home");
    std::fs::create_dir_all(&cargo_home).unwrap();
    let consumer = tmp.path().join("consumer");
    std::fs::create_dir_all(consumer.join("src")).unwrap();
    std::fs::write(
        consumer.join("Cargo.toml"),
        "[package]\nname = \"smoke-consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsmoke-crate = { version = \"0.1.0\", registry = \"pkgwall\" }\n",
    )
    .unwrap();
    std::fs::write(
        consumer.join("src/lib.rs"),
        "pub fn use_dep() -> &'static str { smoke_crate::hello() }\n",
    )
    .unwrap();

    let index_url = format!("sparse+{}/cargo/index/", srv.base_url);
    let out = Command::new(&cargo_bin)
        .args(["fetch", "--manifest-path"])
        .arg(consumer.join("Cargo.toml"))
        .env("CARGO_HOME", &cargo_home)
        .env("CARGO_REGISTRIES_PKGWALL_INDEX", &index_url)
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "cargo fetch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(dl_hits.load(Ordering::SeqCst), 1);

    // Confirm .crate was unpacked/cached in isolated CARGO_HOME
    let cache_dir = cargo_home.join("registry/cache");
    let found = walk_find_file(&cache_dir, "smoke-crate-0.1.0.crate");
    assert!(
        found,
        "expected smoke-crate-0.1.0.crate under {}",
        cache_dir.display()
    );
}

fn walk_find_file(dir: &Path, target: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if walk_find_file(&p, target) {
                return true;
            }
        } else if p.file_name().and_then(|n| n.to_str()) == Some(target) {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// 4. Real `curl` wire smoke for OCI Registry v2 & Maven 2
// ---------------------------------------------------------------------------

#[tokio::test]
async fn smoke_curl_oci_and_maven() {
    let curl_bin = find_bin("curl", &["/usr/bin/curl"]);

    let jar_bytes = b"PK\x03\x04smoke-jar-bytes".to_vec();
    let jar_sha = sha256_hex(&jar_bytes);
    let manifest = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","size":0},"layers":[]}"#.to_vec();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_base = format!("http://{}", listener.local_addr().unwrap());

    let mut files = HashMap::new();
    files.insert(
        "com/smoke/app/1.0.0/app-1.0.0.jar".to_string(),
        jar_bytes.clone(),
    );
    files.insert(
        "/v2/library/smoke/manifests/latest".to_string(),
        manifest.clone(),
    );

    let files_arc = Arc::new(files);
    let app = Router::new().fallback(move |uri: Uri| {
        let f = files_arc.clone();
        async move {
            let p = uri.path();
            if let Some(b) = f.get(p).or_else(|| f.get(p.trim_start_matches('/'))) {
                let ct = if p.starts_with("/v2/") {
                    "application/vnd.oci.image.manifest.v1+json"
                } else {
                    "application/java-archive"
                };
                return (StatusCode::OK, [(header::CONTENT_TYPE, ct)], b.clone()).into_response();
            }
            StatusCode::NOT_FOUND.into_response()
        }
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut cfg = PkgwallConfig::default();
    cfg.upstreams.oci.default_registry = upstream_base.clone();
    cfg.upstreams.maven.url = upstream_base;
    let srv = start_pkgwall(cfg, tmp.path()).await;

    // curl OCI /v2/ ping & manifest
    let ping_out = Command::new(&curl_bin)
        .args(["-fsSL", "-D", "-", &format!("{}/v2/", srv.base_url)])
        .output()
        .await
        .unwrap();
    assert!(ping_out.status.success());
    let ping_txt = String::from_utf8_lossy(&ping_out.stdout);
    assert!(ping_txt
        .to_ascii_lowercase()
        .contains("docker-distribution-api-version: registry/2.0"));

    let man_out = Command::new(&curl_bin)
        .args([
            "-fsSL",
            &format!("{}/v2/library/smoke/manifests/latest", srv.base_url),
        ])
        .output()
        .await
        .unwrap();
    assert!(man_out.status.success());
    assert_eq!(man_out.stdout, manifest);

    // curl Maven .jar + .sha256
    let jar_out = Command::new(&curl_bin)
        .args([
            "-fsSL",
            &format!("{}/maven/com/smoke/app/1.0.0/app-1.0.0.jar", srv.base_url),
        ])
        .output()
        .await
        .unwrap();
    assert!(jar_out.status.success());
    assert_eq!(jar_out.stdout, jar_bytes);

    let sha_out = Command::new(&curl_bin)
        .args([
            "-fsSL",
            &format!(
                "{}/maven/com/smoke/app/1.0.0/app-1.0.0.jar.sha256",
                srv.base_url
            ),
        ])
        .output()
        .await
        .unwrap();
    assert!(sha_out.status.success());
    assert_eq!(String::from_utf8_lossy(&sha_out.stdout), jar_sha);
}
