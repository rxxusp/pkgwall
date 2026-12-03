use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
#[cfg(not(target_os = "linux"))]
use std::sync::OnceLock;
#[cfg(not(target_os = "linux"))]
use std::time::{Duration, Instant};

use crate::ServerState;

#[cfg(not(target_os = "linux"))]
const RSS_CACHE_TTL: Duration = Duration::from_secs(5);

/// Returns the current process resident set size (RSS) in bytes using safe Rust.
pub fn current_rss_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
        let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
        Some(pages.saturating_mul(4096))
    }

    #[cfg(target_os = "windows")]
    {
        let pid = std::process::id();
        let output = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!("(Get-Process -Id {pid}).WorkingSet64"),
            ])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        String::from_utf8_lossy(&output.stdout).trim().parse().ok()
    }

    #[cfg(all(not(target_os = "linux"), not(target_os = "windows")))]
    {
        let pid = std::process::id().to_string();
        let output = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let kb: u64 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .ok()?;
        Some(kb.saturating_mul(1024))
    }
}

/// Returns RSS bytes asynchronously, caching non-Linux subprocess probes for 5 seconds
/// and running refreshes via `spawn_blocking` so the Tokio reactor is never stalled.
pub async fn cached_rss_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        current_rss_bytes()
    }

    #[cfg(not(target_os = "linux"))]
    {
        static CACHE: OnceLock<tokio::sync::Mutex<(Option<u64>, Option<Instant>)>> =
            OnceLock::new();
        let lock = CACHE.get_or_init(|| tokio::sync::Mutex::new((None, None)));
        let mut guard = lock.lock().await;
        if let Some(ts) = guard.1 {
            if ts.elapsed() < RSS_CACHE_TTL {
                return guard.0;
            }
        }
        let refreshed = tokio::task::spawn_blocking(current_rss_bytes)
            .await
            .ok()
            .flatten();
        *guard = (refreshed, Some(Instant::now()));
        refreshed
    }
}

pub async fn metrics_handler(State(state): State<ServerState>) -> Response {
    if !state.config.observability.metrics_enabled {
        return (
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": "metrics disabled" }).to_string(),
        )
            .into_response();
    }
    let rss = cached_rss_bytes().await;
    let body = state.telemetry.render_prometheus(rss);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        body,
    )
        .into_response()
}
