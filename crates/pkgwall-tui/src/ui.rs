use pkgwall_core::DecisionOutcome;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Gauge, Paragraph, Row, Sparkline, Table, Tabs, Wrap};
use ratatui::Frame;

use crate::app::TuiApp;

pub fn render(frame: &mut Frame, app: &TuiApp) {
    let has_err = app.connection_error.is_some();
    let mut constraints = vec![Constraint::Length(3), Constraint::Length(3)];
    if has_err {
        constraints.push(Constraint::Length(3));
    }
    constraints.push(Constraint::Min(10));
    constraints.push(Constraint::Length(3));

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(frame.area());

    render_header(frame, chunks[0], app);
    render_tabs(frame, chunks[1], app);

    let body_idx = if has_err {
        render_offline_banner(
            frame,
            chunks[2],
            app.connection_error.as_deref().unwrap_or(""),
        );
        3
    } else {
        2
    };

    match app.active_tab {
        0 => render_overview_tab(frame, chunks[body_idx], app),
        1 => render_firewall_audit_tab(frame, chunks[body_idx], app),
        _ => render_ecosystems_tab(frame, chunks[body_idx], app),
    }

    render_footer(frame, chunks[body_idx + 1], app);
}

fn render_header(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let (airgap_badge, uptime, rss_str, hit_str) = match &app.stats {
        Some(s) => {
            let badge = if s.airgapped {
                Span::styled(
                    " AIR-GAPPED ",
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(
                    " ONLINE ",
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                )
            };
            let up = format_uptime(s.telemetry.uptime_secs);
            let rss = app
                .rss_mb()
                .map(|m| format!("{m:.1} MB"))
                .unwrap_or_else(|| "n/a".to_string());
            let hit = format!("{:.1}%", s.telemetry.hit_ratio() * 100.0);
            (badge, up, rss, hit)
        }
        None => (
            Span::styled(
                " CONNECTING ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            ),
            "--".to_string(),
            "--".to_string(),
            "--".to_string(),
        ),
    };

    let line = Line::from(vec![
        Span::styled(
            " pkgwall ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("| {} | ", app.server_url)),
        airgap_badge,
        Span::raw(format!(
            " | Uptime: {uptime} | RSS: {rss_str} | Hit Ratio: {hit_str}"
        )),
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .title("Enterprise Artifact Proxy & Supply-Chain Firewall");
    let para = Paragraph::new(line).block(block);
    frame.render_widget(para, area);
}

fn render_tabs(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let titles = vec![
        Line::from("[1] Overview"),
        Line::from("[2] Firewall & Audit"),
        Line::from("[3] Ecosystems"),
    ];
    let tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL).title("Views"))
        .select(app.active_tab)
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, area);
}

fn render_offline_banner(frame: &mut Frame, area: Rect, err: &str) {
    let banner = Paragraph::new(format!("OFFLINE / RECONNECTING: {err}"))
        .style(
            Style::default()
                .fg(Color::White)
                .bg(Color::Red)
                .add_modifier(Modifier::BOLD),
        )
        .block(Block::default().borders(Borders::ALL).title("Connection"));
    frame.render_widget(banner, area);
}

fn render_overview_tab(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(7), Constraint::Min(8)])
        .split(area);

    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(rows[0]);

    let ratio = app.hit_ratio_percent();
    let gauge = Gauge::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Cache Hit Ratio"),
        )
        .gauge_style(Style::default().fg(Color::Green).bg(Color::Black))
        .percent(ratio)
        .label(format!("{ratio}%"));
    frame.render_widget(gauge, top_cols[0]);

    let spark_data: Vec<u64> = if app.throughput_history.is_empty() {
        vec![0]
    } else {
        app.throughput_history.clone()
    };
    let sparkline = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Throughput (KiB / poll)"),
        )
        .style(Style::default().fg(Color::Cyan))
        .data(&spark_data);
    frame.render_widget(sparkline, top_cols[1]);

    let bottom_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(rows[1]);

    render_ecosystem_table(frame, bottom_cols[0], app);
    render_firewall_summary(frame, bottom_cols[1], app);
}

fn render_firewall_audit_tab(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(8), Constraint::Min(8)])
        .split(area);

    render_firewall_summary(frame, rows[0], app);
    render_audit_table(frame, rows[1], app);
}

fn render_ecosystems_tab(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(10), Constraint::Length(7)])
        .split(area);

    render_ecosystem_table(frame, rows[0], app);

    let cache_text = match &app.stats {
        Some(s) => format!(
            "Blobs: {} | Total Stored: {} | Artifacts: {} | Advisories: {} | Active Waivers: {} | Audit Events: {}\nBytes Served: {} | Bytes Fetched Upstream: {} | Active Streams: {}",
            s.cache.total_blobs,
            format_bytes(s.cache.total_bytes),
            s.cache.total_artifacts,
            s.cache.total_advisories,
            s.cache.total_waivers,
            s.cache.total_audit_events,
            format_bytes(s.telemetry.bytes_served),
            format_bytes(s.telemetry.bytes_fetched_upstream),
            s.telemetry.active_streams,
        ),
        None => "Waiting for server metrics...".to_string(),
    };
    let para = Paragraph::new(cache_text).wrap(Wrap { trim: true }).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Storage & Streaming Totals"),
    );
    frame.render_widget(para, rows[1]);
}

fn render_ecosystem_table(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let header = Row::new(["Ecosystem", "Requests", "Hits", "Misses", "Stale", "Hit %"]).style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    let table_rows: Vec<Row> = match &app.stats {
        Some(s) => s
            .telemetry
            .ecosystems
            .iter()
            .map(|e| {
                let total = e.hits + e.misses;
                let pct = if total == 0 {
                    0.0
                } else {
                    (e.hits as f64 / total as f64) * 100.0
                };
                Row::new(vec![
                    Cell::from(e.ecosystem.as_str().to_string()),
                    Cell::from(e.requests.to_string()),
                    Cell::from(e.hits.to_string()),
                    Cell::from(e.misses.to_string()),
                    Cell::from(e.stale.to_string()),
                    Cell::from(format!("{pct:.1}%")),
                ])
            })
            .collect(),
        None => vec![Row::new(["--", "--", "--", "--", "--", "--"])],
    };

    let widths = [
        Constraint::Percentage(18),
        Constraint::Percentage(16),
        Constraint::Percentage(16),
        Constraint::Percentage(16),
        Constraint::Percentage(16),
        Constraint::Percentage(18),
    ];
    let table = Table::new(table_rows, widths).header(header).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Ecosystems (OCI / npm / PyPI / Cargo / Maven / Go / NuGet)"),
    );
    frame.render_widget(table, area);
}

fn render_firewall_summary(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let text = match &app.stats {
        Some(s) => {
            let t = &s.telemetry;
            vec![
                Line::from(vec![
                    Span::raw("Policy Mode: "),
                    Span::styled(
                        format!("{:?}", s.policy_mode),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!("  |  Advisories: {}", s.cache.total_advisories)),
                ]),
                Line::from(vec![
                    Span::styled(
                        format!("Allow: {}  ", t.firewall_allow),
                        Style::default().fg(Color::Green),
                    ),
                    Span::styled(
                        format!("Warn: {}  ", t.firewall_warn),
                        Style::default().fg(Color::Yellow),
                    ),
                    Span::styled(
                        format!("Waived: {}", t.firewall_waived),
                        Style::default().fg(Color::Cyan),
                    ),
                ]),
                Line::from(vec![
                    Span::styled(
                        format!("Quarantine: {}  ", t.firewall_quarantine),
                        Style::default().fg(Color::Magenta),
                    ),
                    Span::styled(
                        format!("Block: {}", t.firewall_block),
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    ),
                ]),
                Line::from(format!(
                    "Upstream Errors: {}  |  Airgap Blocked: {}  |  Active Streams: {}",
                    t.upstream_errors, t.airgap_blocked, t.active_streams
                )),
            ]
        }
        None => vec![Line::from("No firewall telemetry received yet.")],
    };

    let para = Paragraph::new(text).wrap(Wrap { trim: true }).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Supply-Chain Firewall Summary"),
    );
    frame.render_widget(para, area);
}

fn render_audit_table(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let header = Row::new(["Seq", "Time", "Eco", "Package", "Ver", "Outcome", "Reason"]).style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    let visible_events: Vec<Row> = if app.audit_events.is_empty() {
        vec![Row::new(["-", "-", "-", "No audit events", "-", "-", "-"])]
    } else {
        app.audit_events
            .iter()
            .skip(app.audit_scroll)
            .map(|e| {
                let outcome_style = match e.outcome {
                    DecisionOutcome::Block | DecisionOutcome::Quarantine => {
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
                    }
                    DecisionOutcome::Warn | DecisionOutcome::Waived => {
                        Style::default().fg(Color::Yellow)
                    }
                    DecisionOutcome::Allow => Style::default().fg(Color::Green),
                };
                Row::new(vec![
                    Cell::from(e.seq.to_string()),
                    Cell::from(e.timestamp.format("%H:%M:%S").to_string()),
                    Cell::from(e.ecosystem.as_str().to_string()),
                    Cell::from(e.package_name.clone()),
                    Cell::from(e.version.clone().unwrap_or_else(|| "*".to_string())),
                    Cell::from(Span::styled(e.outcome.as_str().to_string(), outcome_style)),
                    Cell::from(e.reason.clone()),
                ])
            })
            .collect()
    };

    let widths = [
        Constraint::Length(6),
        Constraint::Length(10),
        Constraint::Length(7),
        Constraint::Percentage(20),
        Constraint::Length(12),
        Constraint::Length(11),
        Constraint::Percentage(35),
    ];

    let title = if app.audit_events.is_empty() {
        "Audit Log".to_string()
    } else {
        format!(
            "Audit Log ({}/{})",
            app.audit_scroll + 1,
            app.audit_events.len()
        )
    };

    let table = Table::new(visible_events, widths)
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(title));
    frame.render_widget(table, area);
}

fn render_footer(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let updated = app
        .last_updated
        .map(|t| t.format("%H:%M:%S UTC").to_string())
        .unwrap_or_else(|| "never".to_string());
    let text = format!(
        "q: Quit | 1-3 / Tab: Switch View | r: Refresh | ↑/↓ (j/k): Scroll Audit | Last Sync: {updated}"
    );
    let footer = Paragraph::new(text).block(Block::default().borders(Borders::ALL));
    frame.render_widget(footer, area);
}

fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let rem = secs % 60;
    if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m")
    } else {
        format!("{hours:02}h {mins:02}m {rem:02}s")
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}
