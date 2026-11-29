use anyhow::{anyhow, bail, Context, Result};
use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use bytes::Bytes;
use clap::Parser;
use futures_util::{stream, StreamExt};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::TcpListener;

const CHUNK_SIZE: usize = 64 * 1024;
const RANGE_START: usize = 1_048_576; // 1 MiB
const RANGE_END: usize = 2_097_151; // 2 MiB - 1 (1 MiB total)

#[derive(Parser, Debug)]
#[command(
    name = "pkgwall-bench",
    version,
    about = "Reproducible idle RSS and streaming throughput benchmark for pkgwall"
)]
struct Args {
    /// Path to the release pkgwall binary (auto-detected if omitted)
    #[arg(long)]
    pkgwall_bin: Option<PathBuf>,

    /// Deterministic blob size in MiB (e.g., 512 or 1024)
    #[arg(long, default_value_t = 512)]
    blob_mb: usize,

    /// Maximum allowed idle RSS in MiB
    #[arg(long, default_value_t = 50.0)]
    max_idle_rss_mb: f64,

    /// Maximum allowed peak streaming RSS in MiB
    #[arg(long, default_value_t = 100.0)]
    max_peak_rss_mb: f64,

    /// Minimum required cold cache-fill throughput in MiB/s
    #[arg(long, default_value_t = 30.0)]
    min_cold_mbps: f64,

    /// Minimum required warm cache-hit throughput in MiB/s
    #[arg(long, default_value_t = 50.0)]
    min_warm_mbps: f64,

    /// Number of high-volume npm + PyPI requests to run concurrently (0 to skip)
    #[arg(long, default_value_t = 200)]
    pkg_requests: usize,

    /// Concurrency level for high-volume npm + PyPI workload
    #[arg(long, default_value_t = 16)]
    pkg_concurrency: usize,

    /// Emit results as a clean Markdown table ready for README / renewal reports
    #[arg(long)]
    markdown: bool,

    /// Optional path to write a JSON benchmark report
    #[arg(long)]
    json: Option<PathBuf>,
}

#[derive(Clone)]
struct MockUpstreamState {
    expected_digest: String,
    total_bytes: usize,
    blob_hits: Arc<AtomicUsize>,
    upstream_base: Arc<std::sync::OnceLock<String>>,
    npm_tarball: Bytes,
    pypi_wheel: Bytes,
    pypi_wheel_sha256: String,
}

#[derive(Serialize)]
struct BenchReport {
    blob_mb: usize,
    total_bytes: usize,
    expected_sha256: String,
    idle_rss_mb: f64,
    peak_cold_rss_mb: f64,
    peak_warm_rss_mb: f64,
    cold_elapsed_secs: f64,
    cold_throughput_mbps: f64,
    warm_elapsed_secs: f64,
    warm_throughput_mbps: f64,
    upstream_blob_hits: usize,
    range_bytes_verified: usize,
    pkg_requests_completed: usize,
    pkg_requests_per_sec: f64,
    pkg_p95_ms: f64,
    peak_pkg_rss_mb: f64,
    passed: bool,
    failures: Vec<String>,
}

struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn terminate(&mut self) {
        if let Ok(Some(_)) = self.child.try_wait() {
            return;
        }
        #[cfg(unix)]
        {
            let _ = Command::new("kill")
                .args(["-TERM", &self.child.id().to_string()])
                .status();
            for _ in 0..20 {
                if let Ok(Some(_)) = self.child.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.terminate();
    }
}

/// Deterministic byte value at absolute byte offset `pos` (zero-allocation procedural stream).
#[inline]
fn byte_at(pos: usize) -> u8 {
    let x = (pos as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    ((x >> 56) ^ (x >> 24) ^ (pos as u64)) as u8
}

/// Generates a deterministic chunk covering `[offset, offset + len)`.
fn deterministic_chunk(offset: usize, len: usize) -> Bytes {
    let mut buf = vec![0u8; len];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = byte_at(offset + i);
    }
    Bytes::from(buf)
}

/// Pre-computes SHA-256 digest of `total_bytes` procedural data in 64 KiB chunks (~0 MB heap).
fn compute_procedural_sha256(total_bytes: usize) -> String {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut offset = 0usize;
    while offset < total_bytes {
        let len = (total_bytes - offset).min(CHUNK_SIZE);
        for (i, b) in buf[..len].iter_mut().enumerate() {
            *b = byte_at(offset + i);
        }
        hasher.update(&buf[..len]);
        offset += len;
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

async fn mock_v2_ping() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                HeaderName::from_static("docker-distribution-api-version"),
                "registry/2.0",
            ),
        ],
        "{}",
    )
        .into_response()
}

async fn mock_get_blob(
    State(state): State<MockUpstreamState>,
    AxumPath(digest): AxumPath<String>,
) -> Response {
    if digest != state.expected_digest {
        return (StatusCode::NOT_FOUND, "digest not found").into_response();
    }
    state.blob_hits.fetch_add(1, Ordering::SeqCst);

    let total = state.total_bytes;
    let body_stream = stream::unfold(0usize, move |offset| async move {
        if offset >= total {
            return None;
        }
        let len = (total - offset).min(CHUNK_SIZE);
        let chunk = deterministic_chunk(offset, len);
        Some((Ok::<Bytes, std::io::Error>(chunk), offset + len))
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, total.to_string())
        .header(
            HeaderName::from_static("docker-content-digest"),
            &state.expected_digest,
        )
        .header(
            HeaderName::from_static("docker-distribution-api-version"),
            "registry/2.0",
        )
        .body(Body::from_stream(body_stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Reads real OS Resident Set Size (RSS) in bytes for `pid`.
fn read_process_rss_bytes(pid: u32) -> Result<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .with_context(|| format!("failed to read /proc/{pid}/status"))?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kb_str = rest
                    .split_whitespace()
                    .next()
                    .ok_or_else(|| anyhow!("malformed VmRSS line: {line}"))?;
                let kb: u64 = kb_str.parse().context("failed to parse VmRSS KiB")?;
                return Ok(kb.saturating_mul(1024));
            }
        }
        bail!("VmRSS not found in /proc/{pid}/status");
    }

    #[cfg(target_os = "windows")]
    {
        let output = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!("(Get-Process -Id {pid}).WorkingSet64"),
            ])
            .output()
            .context("failed to execute powershell for RSS measurement")?;
        if !output.status.success() {
            bail!("powershell exited with {}", output.status);
        }
        let raw = String::from_utf8_lossy(&output.stdout);
        let bytes: u64 = raw
            .trim()
            .parse()
            .with_context(|| format!("failed to parse WorkingSet64 output: {:?}", raw.trim()))?;
        Ok(bytes)
    }

    #[cfg(all(not(target_os = "linux"), not(target_os = "windows")))]
    {
        let output = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid.to_string()])
            .output()
            .context("failed to execute ps for RSS measurement")?;
        if !output.status.success() {
            bail!("ps exited with {}", output.status);
        }
        let raw = String::from_utf8_lossy(&output.stdout);
        let kb: u64 = raw
            .trim()
            .parse()
            .with_context(|| format!("failed to parse ps rss output: {:?}", raw.trim()))?;
        Ok(kb.saturating_mul(1024))
    }
}

fn bytes_to_mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn resolve_pkgwall_bin(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if p.exists() {
            return Ok(p);
        }
        bail!("specified --pkgwall-bin does not exist: {}", p.display());
    }

    let bin_name = format!("pkgwall{}", std::env::consts::EXE_SUFFIX);
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(&bin_name));
        }
    }
    candidates.push(PathBuf::from("target/release").join(&bin_name));
    if let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
        let p = Path::new(&manifest_dir)
            .join("../../target/release")
            .join(&bin_name);
        candidates.push(p);
    }

    for c in &candidates {
        if c.exists() {
            return Ok(c.clone());
        }
    }

    bail!(
        "could not locate pkgwall binary (checked {:?}); pass --pkgwall-bin or run `cargo build --release --bin pkgwall`",
        candidates
    );
}

fn reserve_ephemeral_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .context("failed to bind ephemeral TCP port for pkgwall")?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

fn spawn_rss_sampler(
    pid: u32,
    initial_rss_bytes: u64,
) -> (Arc<AtomicBool>, tokio::task::JoinHandle<u64>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = stop.clone();
    let handle = tokio::spawn(async move {
        let mut peak = initial_rss_bytes;
        let mut interval = tokio::time::interval(Duration::from_millis(50));
        while !stop_clone.load(Ordering::Relaxed) {
            interval.tick().await;
            if let Ok(rss) = read_process_rss_bytes(pid) {
                if rss > peak {
                    peak = rss;
                }
            }
        }
        if let Ok(rss) = read_process_rss_bytes(pid) {
            if rss > peak {
                peak = rss;
            }
        }
        peak
    });
    (stop, handle)
}

async fn stream_and_verify_blob(
    client: &reqwest::Client,
    url: &str,
    expected_total: usize,
    expected_digest: &str,
    expected_cache_header: &str,
    pid: u32,
    initial_rss_bytes: u64,
) -> Result<(f64, f64, u64)> {
    let (stop, sampler) = spawn_rss_sampler(pid, initial_rss_bytes);
    let started = Instant::now();

    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;

    let status = resp.status();
    if status != reqwest::StatusCode::OK {
        stop.store(true, Ordering::Relaxed);
        let _ = sampler.await;
        let err_body = resp.text().await.unwrap_or_default();
        bail!("expected 200 OK from {url}, got {status}: {err_body}");
    }

    let cache_hdr = resp
        .headers()
        .get("x-pkgwall-cache")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("<missing>")
        .to_string();
    if cache_hdr != expected_cache_header {
        stop.store(true, Ordering::Relaxed);
        let _ = sampler.await;
        bail!("expected X-Pkgwall-Cache: {expected_cache_header}, got {cache_hdr}");
    }

    let mut stream = resp.bytes_stream();
    let mut hasher = Sha256::new();
    let mut received: usize = 0;

    while let Some(item) = stream.next().await {
        let chunk = item.context("error while streaming response body")?;
        received += chunk.len();
        hasher.update(&chunk);
    }

    let elapsed = started.elapsed().as_secs_f64().max(1e-6);
    stop.store(true, Ordering::Relaxed);
    let peak_rss = sampler.await.context("RSS sampler task panicked")?;

    if received != expected_total {
        bail!("byte count mismatch: expected {expected_total} bytes, got {received}");
    }
    let got_digest = format!("sha256:{}", hex::encode(hasher.finalize()));
    if got_digest != expected_digest {
        bail!("SHA-256 mismatch: expected {expected_digest}, got {got_digest}");
    }

    let mbps = (received as f64 / (1024.0 * 1024.0)) / elapsed;
    Ok((elapsed, mbps, peak_rss))
}

async fn mock_npm_packument(
    State(state): State<MockUpstreamState>,
    AxumPath(pkg): AxumPath<String>,
) -> Response {
    let base = state
        .upstream_base
        .get()
        .map(String::as_str)
        .unwrap_or("http://127.0.0.1");
    let body = serde_json::json!({
        "name": pkg,
        "dist-tags": { "latest": "1.0.0" },
        "time": { "1.0.0": "2024-06-01T00:00:00Z" },
        "versions": {
            "1.0.0": {
                "name": pkg,
                "version": "1.0.0",
                "license": "MIT",
                "dist": {
                    "tarball": format!("{base}/npm/{pkg}/-/{pkg}-1.0.0.tgz")
                }
            }
        }
    })
    .to_string();
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response()
}

async fn mock_npm_tarball(State(state): State<MockUpstreamState>) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CONTENT_LENGTH, &state.npm_tarball.len().to_string()),
        ],
        state.npm_tarball.clone(),
    )
        .into_response()
}

async fn mock_pypi_simple(
    State(state): State<MockUpstreamState>,
    AxumPath(pkg): AxumPath<String>,
) -> Response {
    let base = state
        .upstream_base
        .get()
        .map(String::as_str)
        .unwrap_or("http://127.0.0.1");
    let filename = format!("{pkg}-1.0.0-py3-none-any.whl");
    let body = serde_json::json!({
        "meta": { "api-version": "1.1" },
        "name": pkg,
        "files": [{
            "filename": filename,
            "url": format!("{base}/pypi/files/{filename}"),
            "hashes": { "sha256": state.pypi_wheel_sha256 },
            "upload-time": "2024-06-01T00:00:00Z"
        }]
    })
    .to_string();
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/vnd.pypi.simple.v1+json")],
        body,
    )
        .into_response()
}

async fn mock_pypi_file(State(state): State<MockUpstreamState>) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CONTENT_LENGTH, &state.pypi_wheel.len().to_string()),
        ],
        state.pypi_wheel.clone(),
    )
        .into_response()
}

async fn run_pkg_burst(
    client: &reqwest::Client,
    pkgwall_base: &str,
    total_requests: usize,
    concurrency: usize,
    pid: u32,
    baseline_rss: u64,
) -> Result<(usize, f64, f64, u64)> {
    if total_requests == 0 {
        return Ok((0, 0.0, 0.0, baseline_rss));
    }

    // Warm 10 npm packages and 10 PyPI packages first so the burst exercises realistic mix of
    // metadata + artifact downloads across concurrent workers.
    let urls: Vec<(String, Option<&'static str>)> = (0..total_requests)
        .map(|i| {
            let slot = i % 10;
            match i % 4 {
                0 => (format!("{pkgwall_base}/npm/bench-pkg-{slot}"), None),
                1 => (
                    format!("{pkgwall_base}/npm/bench-pkg-{slot}/-/bench-pkg-{slot}-1.0.0.tgz"),
                    None,
                ),
                2 => (
                    format!("{pkgwall_base}/pypi/simple/bench-py-{slot}/"),
                    Some("application/vnd.pypi.simple.v1+json"),
                ),
                _ => (format!("{pkgwall_base}/npm/bench-pkg-{slot}"), None),
            }
        })
        .collect();

    let (stop_flag, sampler) = spawn_rss_sampler(pid, baseline_rss);
    let started = Instant::now();
    let sem = Arc::new(tokio::sync::Semaphore::new(concurrency.max(1)));
    let mut handles = Vec::with_capacity(urls.len());

    for (url, accept) in urls {
        let permit = sem.clone().acquire_owned().await?;
        let cli = client.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let t0 = Instant::now();
            let mut req = cli.get(&url);
            if let Some(a) = accept {
                req = req.header(reqwest::header::ACCEPT, a);
            }
            let resp = req
                .send()
                .await
                .with_context(|| format!("burst request failed: {url}"))?;
            let status = resp.status();
            let _bytes = resp.bytes().await?;
            if !status.is_success() {
                bail!("burst request {url} returned HTTP {status}");
            }
            Ok::<f64, anyhow::Error>(t0.elapsed().as_secs_f64() * 1000.0)
        }));
    }

    let mut latencies_ms = Vec::with_capacity(handles.len());
    for h in handles {
        let lat = h.await??;
        latencies_ms.push(lat);
    }

    let elapsed = started.elapsed().as_secs_f64().max(1e-6);
    stop_flag.store(true, Ordering::Relaxed);
    let peak_rss = sampler.await.unwrap_or(baseline_rss);

    latencies_ms.sort_by(|a, b| a.total_cmp(b));
    let p95_idx = ((latencies_ms.len() as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(latencies_ms.len().saturating_sub(1));
    let p95_ms = latencies_ms.get(p95_idx).copied().unwrap_or(0.0);
    let rps = total_requests as f64 / elapsed;

    Ok((total_requests, rps, p95_ms, peak_rss))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if args.blob_mb == 0 {
        bail!("--blob-mb must be > 0");
    }
    let total_bytes = args
        .blob_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| anyhow!("blob_mb overflow"))?;
    if total_bytes <= RANGE_END {
        bail!("--blob-mb must be >= 2 MiB to test byte range 1048576-2097151");
    }

    let pkgwall_bin = resolve_pkgwall_bin(args.pkgwall_bin.clone())?;
    println!("Using pkgwall binary: {}", pkgwall_bin.display());
    println!(
        "Computing procedural SHA-256 for {} MiB deterministic layer...",
        args.blob_mb
    );
    let expected_digest = compute_procedural_sha256(total_bytes);
    println!("Expected digest: {expected_digest}");

    // 1. Start in-process mock OCI Registry v2 upstream.
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_base_cell = Arc::new(std::sync::OnceLock::new());
    let npm_tarball = deterministic_chunk(0, 16 * 1024);
    let pypi_wheel = deterministic_chunk(16 * 1024, 16 * 1024);
    let pypi_wheel_sha256 = hex::encode(Sha256::digest(&pypi_wheel));
    let mock_state = MockUpstreamState {
        expected_digest: expected_digest.clone(),
        total_bytes,
        blob_hits: upstream_hits.clone(),
        upstream_base: upstream_base_cell.clone(),
        npm_tarball,
        pypi_wheel,
        pypi_wheel_sha256,
    };
    let app = Router::new()
        .route("/v2/", get(mock_v2_ping))
        .route("/v2/bench/layer/blobs/{digest}", get(mock_get_blob))
        .route("/npm/{pkg}", get(mock_npm_packument))
        .route("/npm/{pkg}/-/{file}", get(mock_npm_tarball))
        .route("/pypi/simple/{pkg}/", get(mock_pypi_simple))
        .route("/pypi/files/{file}", get(mock_pypi_file))
        .with_state(mock_state);

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream_listener.local_addr()?;
    let upstream_url = format!("http://{upstream_addr}");
    let _ = upstream_base_cell.set(upstream_url.clone());
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, app).await;
    });

    // 2. Write temporary pkgwall.toml pointing to mock upstream with local CAS + SQLite WAL.
    let tmp = TempDir::new().context("failed to create TempDir")?;
    let blobs_dir = tmp.path().join("blobs");
    let db_path = tmp.path().join("pkgwall.db");
    let config_path = tmp.path().join("pkgwall.toml");
    let pkgwall_port = reserve_ephemeral_port()?;
    let pkgwall_bind = format!("127.0.0.1:{pkgwall_port}");
    let pkgwall_base = format!("http://{pkgwall_bind}");

    let toml_body = format!(
        r#"[server]
bind = "{pkgwall_bind}"
public_url = "{pkgwall_base}"
stream_chunk_size = 65536
max_concurrent_streams = 64
upstream_timeout_secs = 60

[storage]
backend = "local"
root = "{blobs_root}"

[metadata]
backend = "sqlite"
path = "{db_path}"

[upstreams.oci]
default_registry = "{upstream_url}"
manifest_ttl_secs = 300
stale_while_revalidate_secs = 86400

[upstreams.npm]
url = "{upstream_url}/npm"
metadata_ttl_secs = 300

[upstreams.pypi]
url = "{upstream_url}/pypi"
metadata_ttl_secs = 300

[policy]
mode = "enforce"

[policy.malware]
enabled = false
feeds = []

[observability]
metrics_enabled = true
log_level = "warn"
"#,
        blobs_root = blobs_dir.to_string_lossy().replace('\\', "/"),
        db_path = db_path.to_string_lossy().replace('\\', "/"),
    );
    std::fs::write(&config_path, toml_body)?;

    // 3. Spawn real release pkgwall child process.
    let child = Command::new(&pkgwall_bin)
        .args(["serve", "--config"])
        .arg(&config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn {}", pkgwall_bin.display()))?;
    let mut guard = ChildGuard::new(child);
    let pid = guard.pid();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(600))
        .build()?;

    // 4. Wait until GET /readyz returns 200 OK.
    let readyz_url = format!("{pkgwall_base}/readyz");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(Some(status)) = guard.child.try_wait() {
            bail!("pkgwall exited prematurely with status {status}");
        }
        if let Ok(resp) = client.get(&readyz_url).send().await {
            if resp.status() == reqwest::StatusCode::OK {
                break;
            }
        }
        if Instant::now() >= deadline {
            bail!("timed out waiting for {readyz_url}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Settle 1s before idle RSS check.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let idle_rss_bytes = read_process_rss_bytes(pid)?;
    let idle_rss_mb = bytes_to_mib(idle_rss_bytes);

    let blob_url = format!("{pkgwall_base}/v2/bench/layer/blobs/{expected_digest}");

    // 5. Cold streaming cache-fill.
    let (cold_elapsed_secs, cold_throughput_mbps, peak_cold_rss_bytes) = stream_and_verify_blob(
        &client,
        &blob_url,
        total_bytes,
        &expected_digest,
        "MISS",
        pid,
        idle_rss_bytes,
    )
    .await
    .context("cold streaming cache-fill failed")?;
    let peak_cold_rss_mb = bytes_to_mib(peak_cold_rss_bytes);
    let hits_after_cold = upstream_hits.load(Ordering::SeqCst);

    // 6. Warm cache-hit streaming.
    let warm_baseline_rss = read_process_rss_bytes(pid).unwrap_or(idle_rss_bytes);
    let (warm_elapsed_secs, warm_throughput_mbps, peak_warm_rss_bytes) = stream_and_verify_blob(
        &client,
        &blob_url,
        total_bytes,
        &expected_digest,
        "HIT",
        pid,
        warm_baseline_rss,
    )
    .await
    .context("warm cache-hit streaming failed")?;
    let peak_warm_rss_mb = bytes_to_mib(peak_warm_rss_bytes);
    let hits_after_warm = upstream_hits.load(Ordering::SeqCst);

    // 7. Byte-range request verification: Range: bytes=1048576-2097151 (1 MiB).
    let range_resp = client
        .get(&blob_url)
        .header(
            reqwest::header::RANGE,
            format!("bytes={RANGE_START}-{RANGE_END}"),
        )
        .send()
        .await
        .context("byte-range request failed")?;
    if range_resp.status() != reqwest::StatusCode::PARTIAL_CONTENT {
        bail!(
            "expected 206 Partial Content for range request, got {}",
            range_resp.status()
        );
    }
    let expected_cr = format!("bytes {RANGE_START}-{RANGE_END}/{total_bytes}");
    let got_cr = range_resp
        .headers()
        .get(reqwest::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if got_cr != expected_cr {
        bail!("Content-Range mismatch: expected {expected_cr:?}, got {got_cr:?}");
    }
    let range_bytes = range_resp.bytes().await?;
    let expected_range_len = RANGE_END - RANGE_START + 1;
    if range_bytes.len() != expected_range_len {
        bail!(
            "Range body length mismatch: expected {expected_range_len}, got {}",
            range_bytes.len()
        );
    }
    for (i, &b) in range_bytes.iter().enumerate() {
        let expected_b = byte_at(RANGE_START + i);
        if b != expected_b {
            bail!(
                "Range byte mismatch at offset {}: expected {expected_b:#04x}, got {b:#04x}",
                RANGE_START + i
            );
        }
    }
    let hits_after_range = upstream_hits.load(Ordering::SeqCst);

    // 8. High-volume concurrent npm + PyPI request burst while sampling RSS.
    let pkg_baseline_rss = read_process_rss_bytes(pid).unwrap_or(idle_rss_bytes);
    let (pkg_requests_completed, pkg_requests_per_sec, pkg_p95_ms, peak_pkg_rss_bytes) =
        run_pkg_burst(
            &client,
            &pkgwall_base,
            args.pkg_requests,
            args.pkg_concurrency,
            pid,
            pkg_baseline_rss,
        )
        .await
        .context("high-volume npm/PyPI workload failed")?;
    let peak_pkg_rss_mb = bytes_to_mib(peak_pkg_rss_bytes);

    // Cleanly terminate child before reporting.
    guard.terminate();

    // Evaluate hard assertions.
    let mut failures = Vec::new();
    if idle_rss_mb >= args.max_idle_rss_mb {
        failures.push(format!(
            "idle_rss_mb ({idle_rss_mb:.2} MiB) >= max_idle_rss_mb ({:.2} MiB)",
            args.max_idle_rss_mb
        ));
    }
    if peak_cold_rss_mb >= args.max_peak_rss_mb {
        failures.push(format!(
            "peak_cold_rss_mb ({peak_cold_rss_mb:.2} MiB) >= max_peak_rss_mb ({:.2} MiB)",
            args.max_peak_rss_mb
        ));
    }
    if cold_throughput_mbps < args.min_cold_mbps {
        failures.push(format!(
            "cold_throughput_mbps ({cold_throughput_mbps:.2} MiB/s) < min_cold_mbps ({:.2} MiB/s)",
            args.min_cold_mbps
        ));
    }
    if hits_after_cold != 1 {
        failures.push(format!(
            "upstream_blob_hits after cold pull = {hits_after_cold} (expected 1)"
        ));
    }
    if hits_after_warm != 1 {
        failures.push(format!(
            "upstream_blob_hits after warm pull = {hits_after_warm} (expected 1)"
        ));
    }
    if hits_after_range != 1 {
        failures.push(format!(
            "upstream_blob_hits after range pull = {hits_after_range} (expected 1)"
        ));
    }
    if peak_warm_rss_mb >= args.max_peak_rss_mb {
        failures.push(format!(
            "peak_warm_rss_mb ({peak_warm_rss_mb:.2} MiB) >= max_peak_rss_mb ({:.2} MiB)",
            args.max_peak_rss_mb
        ));
    }
    if warm_throughput_mbps < args.min_warm_mbps {
        failures.push(format!(
            "warm_throughput_mbps ({warm_throughput_mbps:.2} MiB/s) < min_warm_mbps ({:.2} MiB/s)",
            args.min_warm_mbps
        ));
    }
    if pkg_requests_completed > 0 && peak_pkg_rss_mb >= args.max_peak_rss_mb {
        failures.push(format!(
            "peak_pkg_rss_mb ({peak_pkg_rss_mb:.2} MiB) >= max_peak_rss_mb ({:.2} MiB)",
            args.max_peak_rss_mb
        ));
    }

    let passed = failures.is_empty();
    let report = BenchReport {
        blob_mb: args.blob_mb,
        total_bytes,
        expected_sha256: expected_digest,
        idle_rss_mb,
        peak_cold_rss_mb,
        peak_warm_rss_mb,
        cold_elapsed_secs,
        cold_throughput_mbps,
        warm_elapsed_secs,
        warm_throughput_mbps,
        upstream_blob_hits: hits_after_range,
        range_bytes_verified: range_bytes.len(),
        pkg_requests_completed,
        pkg_requests_per_sec,
        pkg_p95_ms,
        peak_pkg_rss_mb,
        passed,
        failures: failures.clone(),
    };

    println!();
    if args.markdown {
        println!("| Metric | Measured | Budget Gate |");
        println!("| :--- | :---: | :---: |");
        println!(
            "| **Idle RSS** | **{idle_rss_mb:.2} MiB** | `< {:.2} MiB` |",
            args.max_idle_rss_mb
        );
        println!(
            "| **Cold {} MiB OCI Layer Peak RSS** | **{peak_cold_rss_mb:.2} MiB** | `< {:.2} MiB` |",
            args.blob_mb, args.max_peak_rss_mb
        );
        println!(
            "| **Cold Cache-Fill Throughput** | **{cold_throughput_mbps:.2} MiB/s** (`{cold_elapsed_secs:.2}s`) | `>= {:.2} MiB/s` |",
            args.min_cold_mbps
        );
        println!(
            "| **Warm {} MiB OCI Layer Peak RSS** | **{peak_warm_rss_mb:.2} MiB** | `< {:.2} MiB` |",
            args.blob_mb, args.max_peak_rss_mb
        );
        println!(
            "| **Warm Cache-Hit Throughput** | **{warm_throughput_mbps:.2} MiB/s** (`{warm_elapsed_secs:.2}s`) | `>= {:.2} MiB/s` |",
            args.min_warm_mbps
        );
        println!(
            "| **Upstream Blob Hits (Cold + Warm + Range)** | **{hits_after_range}** | `== 1` |"
        );
        println!(
            "| **Byte-Range (`bytes={RANGE_START}-{RANGE_END}`)** | **{} bytes (`206`)** | Exact SHA-256 & byte match |",
            range_bytes.len()
        );
        if pkg_requests_completed > 0 {
            println!(
                "| **npm + PyPI Burst ({pkg_requests_completed} reqs @ {}x conc.)** | **{pkg_requests_per_sec:.1} req/s** (`p95 {pkg_p95_ms:.1} ms`, peak **{peak_pkg_rss_mb:.2} MiB** RSS) | `< {:.2} MiB` RSS |",
                args.pkg_concurrency, args.max_peak_rss_mb
            );
        }
    } else {
        println!(
            "+------------------------------------------+-----------------------------+-------------------+"
        );
        println!(
            "| Metric                                   | Measured                    | Threshold         |"
        );
        println!(
            "+------------------------------------------+-----------------------------+-------------------+"
        );
        println!(
            "| Idle RSS (pid {pid:<6})                    | {:>8.2} MiB                | < {:>6.2} MiB      |",
            idle_rss_mb, args.max_idle_rss_mb
        );
        println!(
            "| Cold Stream Peak RSS ({:>4} MiB)         | {:>8.2} MiB                | < {:>6.2} MiB      |",
            args.blob_mb, peak_cold_rss_mb, args.max_peak_rss_mb
        );
        println!(
            "| Cold Cache-Fill Throughput               | {:>8.2} MiB/s ({:>5.2}s)     | >= {:>5.2} MiB/s    |",
            cold_throughput_mbps, cold_elapsed_secs, args.min_cold_mbps
        );
        println!(
            "| Warm Stream Peak RSS ({:>4} MiB)         | {:>8.2} MiB                | < {:>6.2} MiB      |",
            args.blob_mb, peak_warm_rss_mb, args.max_peak_rss_mb
        );
        println!(
            "| Warm Cache-Hit Throughput                | {:>8.2} MiB/s ({:>5.2}s)     | >= {:>5.2} MiB/s    |",
            warm_throughput_mbps, warm_elapsed_secs, args.min_warm_mbps
        );
        println!(
            "| Upstream Blob Hits                       | {:>8}                    | == 1              |",
            hits_after_range
        );
        println!(
            "| Byte-Range (1 MiB @ 1 MiB)               | {:>8} bytes (206)        | exact SHA/byte ok |",
            range_bytes.len()
        );
        if pkg_requests_completed > 0 {
            println!(
                "| npm+PyPI Burst ({:>4} reqs, peak RSS)    | {:>7.1} req/s ({:>5.2} MiB)  | < {:>6.2} MiB      |",
                pkg_requests_completed, pkg_requests_per_sec, peak_pkg_rss_mb, args.max_peak_rss_mb
            );
        }
        println!(
            "+------------------------------------------+-----------------------------+-------------------+"
        );
    }

    if let Some(ref json_path) = args.json {
        if let Some(parent) = json_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(json_path, serde_json::to_string_pretty(&report)?)?;
        println!("Wrote JSON report to {}", json_path.display());
    }

    if !passed {
        eprintln!("BENCHMARK FAILED:");
        for f in &failures {
            eprintln!("  - {f}");
        }
        std::process::exit(1);
    }

    println!("BENCHMARK PASSED: all RSS, throughput, SHA-256, and Range assertions satisfied.");
    Ok(())
}
