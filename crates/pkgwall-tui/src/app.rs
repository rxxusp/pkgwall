use chrono::{DateTime, Utc};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use pkgwall_core::{AuditEvent, CacheStats, EnforcementMode, TelemetrySnapshot};
use serde::{Deserialize, Serialize};

const MAX_SPARKLINE_SAMPLES: usize = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TuiStats {
    pub telemetry: TelemetrySnapshot,
    pub cache: CacheStats,
    pub rss_bytes: Option<u64>,
    pub airgapped: bool,
    pub policy_mode: EnforcementMode,
    pub version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    None,
    Refresh,
    Quit,
}

pub struct TuiApp {
    pub server_url: String,
    pub active_tab: usize,
    pub stats: Option<TuiStats>,
    pub audit_events: Vec<AuditEvent>,
    pub audit_scroll: usize,
    pub throughput_history: Vec<u64>,
    prev_bytes_served: Option<u64>,
    pub connection_error: Option<String>,
    pub last_updated: Option<DateTime<Utc>>,
    pub should_quit: bool,
}

impl TuiApp {
    pub fn new(server_url: impl Into<String>) -> Self {
        Self {
            server_url: server_url.into(),
            active_tab: 0,
            stats: None,
            audit_events: Vec::new(),
            audit_scroll: 0,
            throughput_history: Vec::new(),
            prev_bytes_served: None,
            connection_error: None,
            last_updated: None,
            should_quit: false,
        }
    }

    pub fn apply_stats(&mut self, stats: TuiStats) {
        let current_bytes = stats.telemetry.bytes_served;
        let delta = match self.prev_bytes_served {
            Some(prev) => current_bytes.saturating_sub(prev),
            None => current_bytes,
        };
        self.prev_bytes_served = Some(current_bytes);
        // Store KiB/tick for sparkline readability.
        let sample = if delta == 0 { 0 } else { (delta / 1024).max(1) };
        self.throughput_history.push(sample);
        if self.throughput_history.len() > MAX_SPARKLINE_SAMPLES {
            let excess = self.throughput_history.len() - MAX_SPARKLINE_SAMPLES;
            self.throughput_history.drain(0..excess);
        }

        self.stats = Some(stats);
        self.connection_error = None;
        self.last_updated = Some(Utc::now());
    }

    pub fn apply_audit(&mut self, events: Vec<AuditEvent>) {
        self.audit_events = events;
        if self.audit_events.is_empty() {
            self.audit_scroll = 0;
        } else if self.audit_scroll >= self.audit_events.len() {
            self.audit_scroll = self.audit_events.len() - 1;
        }
    }

    pub fn set_error(&mut self, err: impl Into<String>) {
        self.connection_error = Some(err.into());
    }

    pub fn hit_ratio_percent(&self) -> u16 {
        let Some(ref stats) = self.stats else {
            return 0;
        };
        (stats.telemetry.hit_ratio() * 100.0)
            .round()
            .clamp(0.0, 100.0) as u16
    }

    pub fn rss_mb(&self) -> Option<f64> {
        self.stats
            .as_ref()
            .and_then(|s| s.rss_bytes)
            .map(|b| b as f64 / (1024.0 * 1024.0))
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> KeyAction {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return KeyAction::Quit;
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                self.should_quit = true;
                KeyAction::Quit
            }
            KeyCode::Char('1') => {
                self.active_tab = 0;
                KeyAction::None
            }
            KeyCode::Char('2') => {
                self.active_tab = 1;
                KeyAction::None
            }
            KeyCode::Char('3') => {
                self.active_tab = 2;
                KeyAction::None
            }
            KeyCode::Tab => {
                self.active_tab = (self.active_tab + 1) % 3;
                KeyAction::None
            }
            KeyCode::Char('r') => KeyAction::Refresh,
            KeyCode::Up | KeyCode::Char('k') => {
                self.audit_scroll = self.audit_scroll.saturating_sub(1);
                KeyAction::None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if !self.audit_events.is_empty() {
                    self.audit_scroll =
                        (self.audit_scroll + 1).min(self.audit_events.len().saturating_sub(1));
                }
                KeyAction::None
            }
            KeyCode::PageUp => {
                self.audit_scroll = self.audit_scroll.saturating_sub(10);
                KeyAction::None
            }
            KeyCode::PageDown => {
                if !self.audit_events.is_empty() {
                    self.audit_scroll =
                        (self.audit_scroll + 10).min(self.audit_events.len().saturating_sub(1));
                }
                KeyAction::None
            }
            _ => KeyAction::None,
        }
    }
}
