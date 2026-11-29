//! Live `ratatui` terminal dashboard for `pkgwall`.

pub mod app;
pub mod ui;

use anyhow::Context;
use app::{KeyAction, TuiApp, TuiStats};
use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use pkgwall_core::AuditEvent;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io;
use std::time::Duration;

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

/// Runs the interactive live TUI dashboard polling `/api/v1/stats` and `/api/v1/audit?limit=30`.
pub async fn run_tui(
    server_url: String,
    api_token: Option<String>,
    refresh_ms: u64,
) -> anyhow::Result<()> {
    let base = server_url.trim_end_matches('/').to_string();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .context("failed to build HTTP client")?;

    enable_raw_mode().context("failed to enable terminal raw mode")?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen).context("failed to enter alternate screen")?;
    let _guard = TerminalGuard;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).context("failed to initialize ratatui terminal")?;
    let mut app = TuiApp::new(base.clone());

    refresh_data(&client, &base, api_token.as_deref(), &mut app).await;
    terminal.draw(|f| ui::render(f, &app))?;

    let poll_interval = Duration::from_millis(refresh_ms.max(100));
    let mut refresh_ticker = tokio::time::interval(poll_interval);
    refresh_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut input_ticker = tokio::time::interval(Duration::from_millis(50));
    input_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    while !app.should_quit {
        tokio::select! {
            _ = refresh_ticker.tick() => {
                refresh_data(&client, &base, api_token.as_deref(), &mut app).await;
                terminal.draw(|f| ui::render(f, &app))?;
            }
            _ = input_ticker.tick() => {
                while event::poll(Duration::ZERO)? {
                    if let Event::Key(key_ev) = event::read()? {
                        match app.handle_key(key_ev) {
                            KeyAction::Quit => break,
                            KeyAction::Refresh => {
                                refresh_data(&client, &base, api_token.as_deref(), &mut app).await;
                            }
                            KeyAction::None => {}
                        }
                    }
                }
                terminal.draw(|f| ui::render(f, &app))?;
            }
        }
    }

    Ok(())
}

async fn refresh_data(
    client: &reqwest::Client,
    base_url: &str,
    api_token: Option<&str>,
    app: &mut TuiApp,
) {
    let stats_url = format!("{base_url}/api/v1/stats");
    let mut stats_req = client.get(&stats_url);
    if let Some(tok) = api_token {
        stats_req = stats_req.bearer_auth(tok);
    }

    match stats_req.send().await {
        Ok(resp) if resp.status().is_success() => match resp.json::<TuiStats>().await {
            Ok(stats) => app.apply_stats(stats),
            Err(e) => {
                app.set_error(format!("invalid stats payload: {e}"));
                return;
            }
        },
        Ok(resp) => {
            app.set_error(format!("GET /api/v1/stats returned HTTP {}", resp.status()));
            return;
        }
        Err(e) => {
            app.set_error(format!("unreachable: {e}"));
            return;
        }
    }

    let audit_url = format!("{base_url}/api/v1/audit?limit=30");
    let mut audit_req = client.get(&audit_url);
    if let Some(tok) = api_token {
        audit_req = audit_req.bearer_auth(tok);
    }
    if let Ok(resp) = audit_req.send().await {
        if resp.status().is_success() {
            if let Ok(events) = resp.json::<Vec<AuditEvent>>().await {
                app.apply_audit(events);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use pkgwall_core::{
        CacheStats, DecisionOutcome, Ecosystem, EcosystemCounters, EnforcementMode,
        TelemetrySnapshot,
    };
    use ratatui::backend::TestBackend;

    fn sample_stats() -> TuiStats {
        TuiStats {
            telemetry: TelemetrySnapshot {
                uptime_secs: 3725,
                ecosystems: vec![
                    EcosystemCounters {
                        ecosystem: Ecosystem::Oci,
                        requests: 100,
                        hits: 90,
                        misses: 10,
                        stale: 0,
                    },
                    EcosystemCounters {
                        ecosystem: Ecosystem::Npm,
                        requests: 200,
                        hits: 180,
                        misses: 20,
                        stale: 2,
                    },
                    EcosystemCounters {
                        ecosystem: Ecosystem::Pypi,
                        requests: 50,
                        hits: 40,
                        misses: 10,
                        stale: 0,
                    },
                    EcosystemCounters {
                        ecosystem: Ecosystem::Cargo,
                        requests: 75,
                        hits: 70,
                        misses: 5,
                        stale: 1,
                    },
                    EcosystemCounters {
                        ecosystem: Ecosystem::Maven,
                        requests: 25,
                        hits: 20,
                        misses: 5,
                        stale: 0,
                    },
                ],
                bytes_served: 1024 * 1024 * 12,
                bytes_fetched_upstream: 1024 * 1024 * 2,
                active_streams: 3,
                firewall_allow: 440,
                firewall_warn: 5,
                firewall_quarantine: 3,
                firewall_block: 2,
                firewall_waived: 1,
                upstream_errors: 0,
                airgap_blocked: 0,
            },
            cache: CacheStats {
                total_blobs: 120,
                total_bytes: 1024 * 1024 * 256,
                total_artifacts: 140,
                total_advisories: 4500,
                total_waivers: 2,
                total_audit_events: 451,
            },
            rss_bytes: Some(32 * 1024 * 1024),
            airgapped: true,
            policy_mode: EnforcementMode::Enforce,
            version: "0.1.0".to_string(),
        }
    }

    fn sample_events() -> Vec<AuditEvent> {
        vec![
            AuditEvent {
                seq: 1,
                id: "ev-1".to_string(),
                timestamp: Utc::now(),
                ecosystem: Ecosystem::Npm,
                package_name: "evil-pkg".to_string(),
                version: Some("1.0.0".to_string()),
                action: "pull".to_string(),
                outcome: DecisionOutcome::Block,
                rule_ids: vec!["MAL-2026-0001".to_string()],
                reason: "Known malware".to_string(),
                actor: Some("ci-bot".to_string()),
                client_ip: None,
                waiver_id: None,
                digest: None,
                prev_hash: AuditEvent::GENESIS_HASH.to_string(),
                event_hash: "abc".to_string(),
            },
            AuditEvent {
                seq: 2,
                id: "ev-2".to_string(),
                timestamp: Utc::now(),
                ecosystem: Ecosystem::Cargo,
                package_name: "serde".to_string(),
                version: Some("1.0.200".to_string()),
                action: "pull".to_string(),
                outcome: DecisionOutcome::Allow,
                rule_ids: vec![],
                reason: "Passed all checks".to_string(),
                actor: None,
                client_ip: None,
                waiver_id: None,
                digest: None,
                prev_hash: "abc".to_string(),
                event_hash: "def".to_string(),
            },
        ]
    }

    #[test]
    fn tui_state_updates_and_navigation() {
        let mut app = TuiApp::new("http://127.0.0.1:8080");
        app.set_error("connection refused");
        assert!(app.connection_error.is_some());

        app.apply_stats(sample_stats());
        assert!(app.connection_error.is_none());
        assert_eq!(app.hit_ratio_percent(), 89); // 400 / 450 = 88.88%
        assert!((app.rss_mb().unwrap() - 32.0).abs() < 0.01);
        assert_eq!(app.throughput_history.len(), 1);

        app.apply_audit(sample_events());
        assert_eq!(app.audit_events.len(), 2);

        app.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
        assert_eq!(app.active_tab, 1);
        app.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        assert_eq!(app.audit_scroll, 1);
        app.handle_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
        assert_eq!(app.audit_scroll, 0);

        let action = app.handle_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));
        assert_eq!(action, KeyAction::Refresh);

        let quit = app.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
        assert_eq!(quit, KeyAction::Quit);
        assert!(app.should_quit);
    }

    #[test]
    fn tui_renders_all_tabs_and_offline_banner_into_test_backend() {
        let backend = TestBackend::new(120, 35);
        let mut terminal = Terminal::new(backend).unwrap();

        let mut app = TuiApp::new("http://127.0.0.1:8080");
        app.apply_stats(sample_stats());
        app.apply_audit(sample_events());

        for tab in 0..3 {
            app.active_tab = tab;
            terminal.draw(|f| ui::render(f, &app)).unwrap();
            let buf = terminal.backend().buffer();
            let rendered: String = buf.content().iter().map(|c| c.symbol()).collect();
            assert!(rendered.contains("pkgwall"));
            assert!(rendered.contains("AIR-GAPPED"));
        }

        // Offline banner rendering
        app.set_error("timed out");
        app.active_tab = 1;
        terminal.draw(|f| ui::render(f, &app)).unwrap();
        let buf = terminal.backend().buffer();
        let rendered: String = buf.content().iter().map(|c| c.symbol()).collect();
        assert!(rendered.contains("OFFLINE / RECONNECTING: timed out"));
        assert!(rendered.contains("evil-pkg"));
    }
}
