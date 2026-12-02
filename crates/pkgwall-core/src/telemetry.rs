use crate::types::{CacheStatus, DecisionOutcome, Ecosystem};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Lock-free atomic metrics registry shared across all `pkgwall` components.
pub struct Telemetry {
    started_at: Instant,
    pub requests_total: [AtomicU64; 7],
    pub cache_hits: [AtomicU64; 7],
    pub cache_misses: [AtomicU64; 7],
    pub cache_stale: [AtomicU64; 7],
    pub bytes_served: AtomicU64,
    pub bytes_fetched_upstream: AtomicU64,
    pub active_streams: AtomicU64,
    pub firewall_allow: AtomicU64,
    pub firewall_warn: AtomicU64,
    pub firewall_quarantine: AtomicU64,
    pub firewall_block: AtomicU64,
    pub firewall_waived: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub airgap_blocked: AtomicU64,
}

impl Default for Telemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl Telemetry {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            requests_total: std::array::from_fn(|_| AtomicU64::new(0)),
            cache_hits: std::array::from_fn(|_| AtomicU64::new(0)),
            cache_misses: std::array::from_fn(|_| AtomicU64::new(0)),
            cache_stale: std::array::from_fn(|_| AtomicU64::new(0)),
            bytes_served: AtomicU64::new(0),
            bytes_fetched_upstream: AtomicU64::new(0),
            active_streams: AtomicU64::new(0),
            firewall_allow: AtomicU64::new(0),
            firewall_warn: AtomicU64::new(0),
            firewall_quarantine: AtomicU64::new(0),
            firewall_block: AtomicU64::new(0),
            firewall_waived: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
            airgap_blocked: AtomicU64::new(0),
        }
    }

    fn idx(eco: Ecosystem) -> usize {
        match eco {
            Ecosystem::Oci => 0,
            Ecosystem::Npm => 1,
            Ecosystem::Pypi => 2,
            Ecosystem::Cargo => 3,
            Ecosystem::Maven => 4,
            Ecosystem::Go => 5,
            Ecosystem::Nuget => 6,
        }
    }

    pub fn record_request(&self, eco: Ecosystem, status: CacheStatus) {
        let i = Self::idx(eco);
        self.requests_total[i].fetch_add(1, Ordering::Relaxed);
        match status {
            CacheStatus::Hit => {
                self.cache_hits[i].fetch_add(1, Ordering::Relaxed);
            }
            CacheStatus::Miss => {
                self.cache_misses[i].fetch_add(1, Ordering::Relaxed);
            }
            CacheStatus::Stale => {
                self.cache_stale[i].fetch_add(1, Ordering::Relaxed);
            }
            CacheStatus::Bypass => {}
        }
    }

    pub fn record_bytes_served(&self, bytes: u64) {
        self.bytes_served.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_bytes_upstream(&self, bytes: u64) {
        self.bytes_fetched_upstream
            .fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn stream_started(&self) {
        self.active_streams.fetch_add(1, Ordering::Relaxed);
    }

    pub fn stream_finished(&self) {
        self.active_streams.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn record_firewall_decision(&self, outcome: DecisionOutcome) {
        match outcome {
            DecisionOutcome::Allow => self.firewall_allow.fetch_add(1, Ordering::Relaxed),
            DecisionOutcome::Warn => self.firewall_warn.fetch_add(1, Ordering::Relaxed),
            DecisionOutcome::Quarantine => self.firewall_quarantine.fetch_add(1, Ordering::Relaxed),
            DecisionOutcome::Block => self.firewall_block.fetch_add(1, Ordering::Relaxed),
            DecisionOutcome::Waived => self.firewall_waived.fetch_add(1, Ordering::Relaxed),
        };
    }

    pub fn record_upstream_error(&self) {
        self.upstream_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_airgap_blocked(&self) {
        self.airgap_blocked.fetch_add(1, Ordering::Relaxed);
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        let ecosystems = Ecosystem::ALL
            .iter()
            .map(|&eco| {
                let i = Self::idx(eco);
                EcosystemCounters {
                    ecosystem: eco,
                    requests: self.requests_total[i].load(Ordering::Relaxed),
                    hits: self.cache_hits[i].load(Ordering::Relaxed),
                    misses: self.cache_misses[i].load(Ordering::Relaxed),
                    stale: self.cache_stale[i].load(Ordering::Relaxed),
                }
            })
            .collect();

        TelemetrySnapshot {
            uptime_secs: self.uptime_secs(),
            ecosystems,
            bytes_served: self.bytes_served.load(Ordering::Relaxed),
            bytes_fetched_upstream: self.bytes_fetched_upstream.load(Ordering::Relaxed),
            active_streams: self.active_streams.load(Ordering::Relaxed),
            firewall_allow: self.firewall_allow.load(Ordering::Relaxed),
            firewall_warn: self.firewall_warn.load(Ordering::Relaxed),
            firewall_quarantine: self.firewall_quarantine.load(Ordering::Relaxed),
            firewall_block: self.firewall_block.load(Ordering::Relaxed),
            firewall_waived: self.firewall_waived.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            airgap_blocked: self.airgap_blocked.load(Ordering::Relaxed),
        }
    }

    /// Renders metrics in Prometheus text exposition format 0.0.4.
    pub fn render_prometheus(&self, rss_bytes: Option<u64>) -> String {
        let snap = self.snapshot();
        let mut out = String::with_capacity(2048);

        out.push_str("# HELP pkgwall_uptime_seconds Server uptime in seconds.\n");
        out.push_str("# TYPE pkgwall_uptime_seconds gauge\n");
        out.push_str(&format!("pkgwall_uptime_seconds {}\n", snap.uptime_secs));

        out.push_str("# HELP pkgwall_requests_total Total artifact requests by ecosystem.\n");
        out.push_str("# TYPE pkgwall_requests_total counter\n");
        for eco in &snap.ecosystems {
            out.push_str(&format!(
                "pkgwall_requests_total{{ecosystem=\"{}\"}} {}\n",
                eco.ecosystem, eco.requests
            ));
        }

        out.push_str("# HELP pkgwall_cache_events_total Cache hit/miss/stale counts.\n");
        out.push_str("# TYPE pkgwall_cache_events_total counter\n");
        for eco in &snap.ecosystems {
            out.push_str(&format!(
                "pkgwall_cache_events_total{{ecosystem=\"{}\",status=\"hit\"}} {}\n",
                eco.ecosystem, eco.hits
            ));
            out.push_str(&format!(
                "pkgwall_cache_events_total{{ecosystem=\"{}\",status=\"miss\"}} {}\n",
                eco.ecosystem, eco.misses
            ));
            out.push_str(&format!(
                "pkgwall_cache_events_total{{ecosystem=\"{}\",status=\"stale\"}} {}\n",
                eco.ecosystem, eco.stale
            ));
        }

        out.push_str("# HELP pkgwall_bytes_served_total Total bytes streamed to clients.\n");
        out.push_str("# TYPE pkgwall_bytes_served_total counter\n");
        out.push_str(&format!(
            "pkgwall_bytes_served_total {}\n",
            snap.bytes_served
        ));

        out.push_str(
            "# HELP pkgwall_bytes_fetched_upstream_total Total bytes streamed from upstreams.\n",
        );
        out.push_str("# TYPE pkgwall_bytes_fetched_upstream_total counter\n");
        out.push_str(&format!(
            "pkgwall_bytes_fetched_upstream_total {}\n",
            snap.bytes_fetched_upstream
        ));

        out.push_str("# HELP pkgwall_active_streams Current active streaming transfers.\n");
        out.push_str("# TYPE pkgwall_active_streams gauge\n");
        out.push_str(&format!("pkgwall_active_streams {}\n", snap.active_streams));

        out.push_str(
            "# HELP pkgwall_firewall_decisions_total Supply-chain firewall decisions by outcome.\n",
        );
        out.push_str("# TYPE pkgwall_firewall_decisions_total counter\n");
        out.push_str(&format!(
            "pkgwall_firewall_decisions_total{{outcome=\"allow\"}} {}\n",
            snap.firewall_allow
        ));
        out.push_str(&format!(
            "pkgwall_firewall_decisions_total{{outcome=\"warn\"}} {}\n",
            snap.firewall_warn
        ));
        out.push_str(&format!(
            "pkgwall_firewall_decisions_total{{outcome=\"quarantine\"}} {}\n",
            snap.firewall_quarantine
        ));
        out.push_str(&format!(
            "pkgwall_firewall_decisions_total{{outcome=\"block\"}} {}\n",
            snap.firewall_block
        ));
        out.push_str(&format!(
            "pkgwall_firewall_decisions_total{{outcome=\"waived\"}} {}\n",
            snap.firewall_waived
        ));

        out.push_str("# HELP pkgwall_upstream_errors_total Total upstream fetch errors.\n");
        out.push_str("# TYPE pkgwall_upstream_errors_total counter\n");
        out.push_str(&format!(
            "pkgwall_upstream_errors_total {}\n",
            snap.upstream_errors
        ));

        out.push_str(
            "# HELP pkgwall_airgap_blocked_total Outbound attempts blocked by air-gapped mode.\n",
        );
        out.push_str("# TYPE pkgwall_airgap_blocked_total counter\n");
        out.push_str(&format!(
            "pkgwall_airgap_blocked_total {}\n",
            snap.airgap_blocked
        ));

        if let Some(rss) = rss_bytes {
            out.push_str("# HELP pkgwall_process_resident_memory_bytes Process RSS in bytes.\n");
            out.push_str("# TYPE pkgwall_process_resident_memory_bytes gauge\n");
            out.push_str(&format!("pkgwall_process_resident_memory_bytes {rss}\n"));
        }

        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcosystemCounters {
    pub ecosystem: Ecosystem,
    pub requests: u64,
    pub hits: u64,
    pub misses: u64,
    pub stale: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub uptime_secs: u64,
    pub ecosystems: Vec<EcosystemCounters>,
    pub bytes_served: u64,
    pub bytes_fetched_upstream: u64,
    pub active_streams: u64,
    pub firewall_allow: u64,
    pub firewall_warn: u64,
    pub firewall_quarantine: u64,
    pub firewall_block: u64,
    pub firewall_waived: u64,
    pub upstream_errors: u64,
    pub airgap_blocked: u64,
}

impl TelemetrySnapshot {
    pub fn total_hits(&self) -> u64 {
        self.ecosystems.iter().map(|e| e.hits).sum()
    }

    pub fn total_misses(&self) -> u64 {
        self.ecosystems.iter().map(|e| e.misses).sum()
    }

    pub fn hit_ratio(&self) -> f64 {
        let hits = self.total_hits();
        let total = hits + self.total_misses();
        if total == 0 {
            0.0
        } else {
            hits as f64 / total as f64
        }
    }
}
