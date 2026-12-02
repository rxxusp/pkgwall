//! OSV / OpenSSF Malicious Packages feed ingestion, offline bundles, and background sync.

use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use futures_util::StreamExt;
use pkgwall_core::{
    AdvisoryRecord, Ecosystem, FeedKind, MetadataStore, PkgwallError, PolicyConfig, Result,
    Severity,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tar::{Archive, Builder, Header};
use tracing::{info, warn};
use zip::ZipArchive;

const FEED_UPSERT_BATCH_SIZE: usize = 500;

/// Summary returned by [`sync_feeds`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FeedSyncReport {
    pub feeds_synced: usize,
    pub advisories_ingested: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct OsvEntry {
    id: String,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    details: Option<String>,
    #[serde(default)]
    published: Option<String>,
    #[serde(default)]
    modified: Option<String>,
    #[serde(default)]
    severity: Option<Vec<OsvSeverity>>,
    #[serde(default)]
    references: Option<Vec<OsvReference>>,
    #[serde(default)]
    affected: Option<Vec<OsvAffected>>,
    #[serde(default)]
    database_specific: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct OsvSeverity {
    #[serde(rename = "type")]
    kind: String,
    score: String,
}

#[derive(Debug, Deserialize)]
struct OsvReference {
    #[serde(rename = "type")]
    kind: Option<String>,
    url: String,
}

#[derive(Debug, Deserialize)]
struct OsvAffected {
    #[serde(default)]
    package: Option<OsvPackage>,
    #[serde(default)]
    versions: Option<Vec<String>>,
    #[serde(default)]
    ranges: Option<Vec<OsvRange>>,
    #[serde(default)]
    database_specific: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct OsvPackage {
    ecosystem: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct OsvRange {
    #[serde(rename = "type")]
    _kind: Option<String>,
    #[serde(default)]
    events: Vec<OsvRangeEvent>,
}

#[derive(Debug, Deserialize)]
struct OsvRangeEvent {
    #[serde(default)]
    introduced: Option<String>,
    #[serde(default)]
    fixed: Option<String>,
    #[serde(default)]
    last_affected: Option<String>,
}

/// Parses a single OSV JSON object into one or more [`AdvisoryRecord`]s (grouped per ecosystem + package).
pub fn parse_osv_entry_bytes(bytes: &[u8], source_name: &str) -> Result<Vec<AdvisoryRecord>> {
    let entry: OsvEntry = serde_json::from_slice(bytes)
        .map_err(|e| PkgwallError::Metadata(format!("invalid OSV JSON entry: {e}")))?;
    Ok(convert_osv_entry(entry, source_name))
}

/// Parses an OSV JSON payload (single entry, JSON array, `{"vulns": [...]}` wrapper, or NDJSON).
pub fn parse_osv_payload(bytes: &[u8], source_name: &str) -> Result<Vec<AdvisoryRecord>> {
    let trimmed = trim_ascii_whitespace(bytes);
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    if let Ok(entry) = serde_json::from_slice::<OsvEntry>(trimmed) {
        return Ok(convert_osv_entry(entry, source_name));
    }

    if let Ok(entries) = serde_json::from_slice::<Vec<OsvEntry>>(trimmed) {
        let mut out = Vec::new();
        for entry in entries {
            out.extend(convert_osv_entry(entry, source_name));
        }
        return Ok(out);
    }

    if let Ok(val) = serde_json::from_slice::<Value>(trimmed) {
        if let Some(arr) = val
            .get("vulns")
            .or_else(|| val.get("advisories"))
            .and_then(Value::as_array)
        {
            let mut out = Vec::new();
            for item in arr {
                let entry: OsvEntry = serde_json::from_value(item.clone()).map_err(|e| {
                    PkgwallError::Metadata(format!("invalid OSV entry in list: {e}"))
                })?;
                out.extend(convert_osv_entry(entry, source_name));
            }
            return Ok(out);
        }
        return Err(PkgwallError::Metadata(
            "unrecognized OSV JSON payload structure".to_string(),
        ));
    }

    // Fallback: NDJSON (one OSV JSON object per line)
    let text = std::str::from_utf8(trimmed)
        .map_err(|e| PkgwallError::Metadata(format!("invalid UTF-8 in OSV payload: {e}")))?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let entry: OsvEntry = serde_json::from_str(line).map_err(|e| {
            PkgwallError::Metadata(format!("invalid OSV NDJSON line {}: {e}", idx + 1))
        })?;
        out.extend(convert_osv_entry(entry, source_name));
    }
    Ok(out)
}

fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map(|i| i + 1)
        .unwrap_or(start);
    &bytes[start..end]
}

fn convert_osv_entry(entry: OsvEntry, source_name: &str) -> Vec<AdvisoryRecord> {
    let top_malicious = entry.id.starts_with("MAL-")
        || entry
            .database_specific
            .as_ref()
            .and_then(|v| v.get("malicious-packages-origins"))
            .is_some();

    let summary = entry
        .summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            entry
                .details
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|d| d.chars().take(240).collect())
        })
        .unwrap_or_else(|| format!("OSV advisory {}", entry.id));

    let published_at = entry
        .published
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));
    let updated_at = entry
        .modified
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);

    let reference_url = entry.references.as_ref().and_then(|refs| {
        refs.iter()
            .find(|r| r.kind.as_deref() == Some("ADVISORY"))
            .or_else(|| refs.iter().find(|r| r.kind.as_deref() == Some("WEB")))
            .or_else(|| refs.first())
            .map(|r| r.url.clone())
    });

    let top_cvss = extract_cvss_score(
        entry.severity.as_deref().unwrap_or(&[]),
        entry.database_specific.as_ref(),
    );
    let top_db_sev = entry
        .database_specific
        .as_ref()
        .and_then(extract_db_severity);

    let mut grouped: BTreeMap<(Ecosystem, String), AdvisoryRecord> = BTreeMap::new();

    for aff in entry.affected.unwrap_or_default() {
        let Some(pkg) = aff.package else {
            continue;
        };
        let Some(ecosystem) = Ecosystem::from_osv_name(&pkg.ecosystem) else {
            continue;
        };

        let aff_malicious = top_malicious
            || aff
                .database_specific
                .as_ref()
                .and_then(|v| v.get("malicious-packages-origins"))
                .is_some();

        let mut versions = aff.versions.unwrap_or_default();
        for range in aff.ranges.unwrap_or_default() {
            versions.extend(osv_events_to_ranges(&range.events));
        }
        if versions.is_empty() && aff_malicious {
            versions.push("*".to_string());
        }

        let aff_db_sev = aff
            .database_specific
            .as_ref()
            .and_then(extract_db_severity)
            .or(top_db_sev);

        let severity = if aff_malicious {
            Severity::Critical
        } else if let Some(score) = top_cvss {
            severity_from_cvss(score)
        } else {
            aff_db_sev.unwrap_or(Severity::Medium)
        };

        let key = (ecosystem, pkg.name.clone());
        grouped
            .entry(key)
            .and_modify(|existing| {
                for v in &versions {
                    if !existing.affected_versions.contains(v) {
                        existing.affected_versions.push(v.clone());
                    }
                }
                existing.is_malicious |= aff_malicious;
                if severity > existing.severity {
                    existing.severity = severity;
                }
            })
            .or_insert_with(|| AdvisoryRecord {
                id: entry.id.clone(),
                source: source_name.to_string(),
                ecosystem,
                package_name: pkg.name,
                affected_versions: dedup_preserving_order(versions),
                summary: summary.clone(),
                severity,
                is_malicious: aff_malicious,
                cvss_score: top_cvss,
                reference_url: reference_url.clone(),
                published_at,
                updated_at,
            });
    }

    grouped.into_values().collect()
}

fn dedup_preserving_order(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

fn osv_events_to_ranges(events: &[OsvRangeEvent]) -> Vec<String> {
    let mut ranges = Vec::new();
    let mut current_intro: Option<String> = None;

    for ev in events {
        if let Some(ref intro) = ev.introduced {
            if let Some(prev) = current_intro.take() {
                ranges.push(format!("{prev}.."));
            }
            current_intro = Some(intro.clone());
        }
        if let Some(ref fixed) = ev.fixed {
            let intro = current_intro.take().unwrap_or_else(|| "0".to_string());
            ranges.push(format!("{intro}..{fixed}"));
        }
        if let Some(ref last) = ev.last_affected {
            let intro = current_intro.take().unwrap_or_else(|| "0".to_string());
            ranges.push(format!("{intro}..={last}"));
        }
    }

    if let Some(intro) = current_intro {
        if intro == "0" {
            ranges.push("*".to_string());
        } else {
            ranges.push(format!("{intro}.."));
        }
    }

    ranges
}

fn extract_db_severity(db: &Value) -> Option<Severity> {
    let raw = db.get("severity").and_then(Value::as_str)?;
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Some(Severity::Critical),
        "HIGH" => Some(Severity::High),
        "MODERATE" | "MEDIUM" => Some(Severity::Medium),
        "LOW" => Some(Severity::Low),
        _ => None,
    }
}

fn severity_from_cvss(score: f32) -> Severity {
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

fn extract_cvss_score(severities: &[OsvSeverity], db: Option<&Value>) -> Option<f32> {
    let mut best: Option<f32> = None;

    for sev in severities {
        if sev.kind.to_ascii_uppercase().starts_with("CVSS") {
            let parsed = sev
                .score
                .trim()
                .parse::<f32>()
                .ok()
                .or_else(|| parse_cvss_v3_vector(&sev.score));
            if let Some(score) = parsed {
                best = Some(best.map_or(score, |b| b.max(score)));
            }
        }
    }

    if best.is_none() {
        if let Some(db_val) = db {
            if let Some(score) = db_val
                .get("cvss_score")
                .or_else(|| db_val.pointer("/cvss/score"))
                .and_then(Value::as_f64)
            {
                best = Some(score as f32);
            }
        }
    }

    best
}

/// Computes the CVSS v3.0 / v3.1 Base Score from a CVSS vector string.
pub(crate) fn parse_cvss_v3_vector(vector: &str) -> Option<f32> {
    let trimmed = vector.trim();
    if !trimmed.starts_with("CVSS:3.") {
        return None;
    }

    let mut av = None;
    let mut ac = None;
    let mut pr = None;
    let mut ui = None;
    let mut s = None;
    let mut c = None;
    let mut i = None;
    let mut a = None;

    for part in trimmed.split('/').skip(1) {
        let Some((k, v)) = part.split_once(':') else {
            continue;
        };
        match k {
            "AV" => av = Some(v),
            "AC" => ac = Some(v),
            "PR" => pr = Some(v),
            "UI" => ui = Some(v),
            "S" => s = Some(v),
            "C" => c = Some(v),
            "I" => i = Some(v),
            "A" => a = Some(v),
            _ => {}
        }
    }

    let scope_changed = match s? {
        "C" => true,
        "U" => false,
        _ => return None,
    };
    let av_val: f64 = match av? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.20,
        _ => return None,
    };
    let ac_val: f64 = match ac? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr_val: f64 = match (pr?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.50,
        _ => return None,
    };
    let ui_val: f64 = match ui? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia_weight = |metric: &str| -> Option<f64> {
        match metric {
            "H" => Some(0.56),
            "L" => Some(0.22),
            "N" => Some(0.0),
            _ => None,
        }
    };
    let c_val = cia_weight(c?)?;
    let i_val = cia_weight(i?)?;
    let a_val = cia_weight(a?)?;

    let iss = 1.0 - ((1.0 - c_val) * (1.0 - i_val) * (1.0 - a_val));
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powf(15.0)
    } else {
        6.42 * iss
    };

    if impact <= 0.0 {
        return Some(0.0);
    }

    let exploitability = 8.22 * av_val * ac_val * pr_val * ui_val;
    let raw = if scope_changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };

    Some(cvss_roundup(raw) as f32)
}

fn cvss_roundup(input: f64) -> f64 {
    let int_input = (input * 100_000.0).round() as i64;
    if int_input % 10_000 == 0 {
        (int_input as f64) / 100_000.0
    } else {
        ((int_input / 10_000) as f64 + 1.0) / 10.0
    }
}

/// Synchronizes enabled malware & vulnerability feeds into `metadata`.
///
/// When `airgapped == true`, ZERO outbound HTTP calls are made; only
/// `policy.malware.offline_bundle_path` (if configured) is imported.
pub async fn sync_feeds(
    policy: &PolicyConfig,
    metadata: &dyn MetadataStore,
    airgapped: bool,
) -> Result<FeedSyncReport> {
    let mut report = FeedSyncReport::default();
    if !policy.malware.enabled {
        return Ok(report);
    }

    if let Some(ref bundle_path) = policy.malware.offline_bundle_path {
        match import_offline_feed_bundle(bundle_path, metadata).await {
            Ok(count) => {
                report.feeds_synced += 1;
                report.advisories_ingested += count;
            }
            Err(err) => {
                warn!(path = %bundle_path.display(), error = %err, "offline feed bundle import failed");
                report
                    .errors
                    .push(format!("offline bundle {}: {}", bundle_path.display(), err));
            }
        }
    }

    if airgapped {
        return Ok(report);
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| PkgwallError::Internal(format!("failed to build HTTP client: {e}")))?;

    for feed in policy.malware.feeds.iter().filter(|f| f.enabled) {
        let res: Result<usize> = match feed.kind {
            FeedKind::OfflineBundle => {
                let path_str = feed.url.strip_prefix("file://").unwrap_or(&feed.url);
                import_offline_feed_bundle(Path::new(path_str), metadata).await
            }
            FeedKind::OsvJson => {
                fetch_and_ingest_osv_json(&client, &feed.name, &feed.url, metadata).await
            }
            FeedKind::OsvZip => {
                fetch_and_ingest_osv_zip(&client, &feed.name, &feed.url, metadata).await
            }
        };

        match res {
            Ok(count) => {
                report.feeds_synced += 1;
                report.advisories_ingested += count;
                info!(feed = %feed.name, count, "synced vulnerability/malware feed");
            }
            Err(err) => {
                warn!(feed = %feed.name, url = %feed.url, error = %err, "feed sync failed");
                report.errors.push(format!("feed {}: {}", feed.name, err));
            }
        }
    }

    Ok(report)
}

async fn fetch_and_ingest_osv_json(
    client: &reqwest::Client,
    source_name: &str,
    url: &str,
    metadata: &dyn MetadataStore,
) -> Result<usize> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| PkgwallError::UpstreamUnavailable(format!("GET {url} failed: {e}")))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(PkgwallError::Upstream {
            status: status.as_u16(),
            message: format!("GET {url} returned HTTP {status}"),
        });
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| PkgwallError::UpstreamUnavailable(format!("reading body from {url}: {e}")))?;

    let records = parse_osv_payload(&bytes, source_name)?;
    if records.is_empty() {
        return Ok(0);
    }
    metadata.upsert_advisories(&records).await
}

async fn fetch_and_ingest_osv_zip(
    client: &reqwest::Client,
    source_name: &str,
    url: &str,
    metadata: &dyn MetadataStore,
) -> Result<usize> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| PkgwallError::UpstreamUnavailable(format!("GET {url} failed: {e}")))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(PkgwallError::Upstream {
            status: status.as_u16(),
            message: format!("GET {url} returned HTTP {status}"),
        });
    }

    // Stream ZIP payload to a temporary file instead of buffering the entire archive in RAM.
    let mut tmp = tempfile::NamedTempFile::new().map_err(|e| {
        PkgwallError::Storage(format!("failed creating temp file for OSV zip: {e}"))
    })?;
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| {
            PkgwallError::UpstreamUnavailable(format!("reading zip stream from {url}: {e}"))
        })?;
        tmp.write_all(&chunk)
            .map_err(|e| PkgwallError::Storage(format!("writing temp OSV zip file failed: {e}")))?;
    }
    tmp.flush()
        .map_err(|e| PkgwallError::Storage(format!("flushing temp OSV zip failed: {e}")))?;
    let mut file = tmp.into_file();
    file.seek(SeekFrom::Start(0))
        .map_err(|e| PkgwallError::Storage(format!("seeking temp OSV zip failed: {e}")))?;

    let src = source_name.to_string();
    let (batch_tx, mut batch_rx) = tokio::sync::mpsc::channel::<Vec<AdvisoryRecord>>(4);
    let reader_task = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut archive = ZipArchive::new(file)
            .map_err(|e| PkgwallError::Metadata(format!("invalid OSV zip archive: {e}")))?;
        let total_entries = archive.len();
        let mut batch: Vec<AdvisoryRecord> = Vec::with_capacity(FEED_UPSERT_BATCH_SIZE);

        for i in 0..total_entries {
            let mut entry = archive.by_index(i).map_err(|e| {
                PkgwallError::Metadata(format!("failed reading zip entry {i}: {e}"))
            })?;
            let entry_name = entry
                .name()
                .map_err(|e| PkgwallError::Metadata(format!("invalid zip entry name {i}: {e}")))?
                .into_owned();
            if entry.is_dir() || !entry_name.ends_with(".json") {
                continue;
            }
            let mut buf = Vec::with_capacity((entry.size() as usize).min(1024 * 1024));
            entry.read_to_end(&mut buf).map_err(|e| {
                PkgwallError::Metadata(format!("failed reading zip entry {entry_name}: {e}"))
            })?;
            batch.extend(parse_osv_payload(&buf, &src)?);
            if batch.len() >= FEED_UPSERT_BATCH_SIZE {
                let to_send =
                    std::mem::replace(&mut batch, Vec::with_capacity(FEED_UPSERT_BATCH_SIZE));
                if batch_tx.blocking_send(to_send).is_err() {
                    break;
                }
            }
        }
        if !batch.is_empty() {
            let _ = batch_tx.blocking_send(batch);
        }
        Ok(())
    });

    let mut total_ingested: usize = 0;
    while let Some(batch) = batch_rx.recv().await {
        total_ingested += metadata.upsert_advisories(&batch).await?;
    }
    reader_task
        .await
        .map_err(|e| PkgwallError::Internal(format!("zip extraction task panicked: {e}")))??;

    Ok(total_ingested)
}

fn extract_osv_zip_bytes(bytes: &[u8], source_name: &str) -> Result<Vec<AdvisoryRecord>> {
    let reader = Cursor::new(bytes);
    let mut archive = ZipArchive::new(reader)
        .map_err(|e| PkgwallError::Metadata(format!("invalid OSV zip archive: {e}")))?;

    let mut records = Vec::new();
    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| PkgwallError::Metadata(format!("failed reading zip entry {i}: {e}")))?;
        let entry_name = file
            .name()
            .map_err(|e| PkgwallError::Metadata(format!("invalid zip entry name {i}: {e}")))?
            .into_owned();
        if file.is_dir() || !entry_name.ends_with(".json") {
            continue;
        }
        let mut buf = Vec::with_capacity(file.size() as usize);
        file.read_to_end(&mut buf).map_err(|e| {
            PkgwallError::Metadata(format!("failed reading zip entry {entry_name}: {e}"))
        })?;
        records.extend(parse_osv_payload(&buf, source_name)?);
    }

    Ok(records)
}

/// Imports an offline `.tar.gz`, `.tgz`, `.zip`, or `.json` advisory/OSV bundle into `metadata`.
pub async fn import_offline_feed_bundle(
    bundle_path: &Path,
    metadata: &dyn MetadataStore,
) -> Result<usize> {
    let path = bundle_path.to_path_buf();
    let records = tokio::task::spawn_blocking(move || read_offline_bundle_records(&path))
        .await
        .map_err(|e| {
            PkgwallError::Internal(format!("offline bundle import task panicked: {e}"))
        })??;

    if records.is_empty() {
        return Ok(0);
    }
    metadata.upsert_advisories(&records).await
}

fn read_offline_bundle_records(path: &Path) -> Result<Vec<AdvisoryRecord>> {
    let raw = std::fs::read(path).map_err(|e| {
        PkgwallError::Metadata(format!(
            "failed to read offline bundle {}: {e}",
            path.display()
        ))
    })?;

    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        let gz = GzDecoder::new(Cursor::new(raw));
        let mut archive = Archive::new(gz);
        let entries = archive.entries().map_err(|e| {
            PkgwallError::Metadata(format!(
                "invalid tar.gz offline bundle {}: {e}",
                path.display()
            ))
        })?;

        let mut records = Vec::new();
        for entry_res in entries {
            let mut entry = entry_res.map_err(|e| {
                PkgwallError::Metadata(format!("corrupt tar entry in {}: {e}", path.display()))
            })?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let entry_path = entry
                .path()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !entry_path.ends_with(".json") {
                continue;
            }
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).map_err(|e| {
                PkgwallError::Metadata(format!("failed reading tar entry {entry_path}: {e}"))
            })?;
            records.extend(parse_advisory_or_osv_json(&buf, "offline-bundle")?);
        }
        Ok(records)
    } else if name.ends_with(".zip") {
        extract_osv_zip_bytes(&raw, "offline-bundle")
    } else {
        parse_advisory_or_osv_json(&raw, "offline-bundle")
    }
}

fn parse_advisory_or_osv_json(bytes: &[u8], source_name: &str) -> Result<Vec<AdvisoryRecord>> {
    if let Ok(records) = serde_json::from_slice::<Vec<AdvisoryRecord>>(bytes) {
        return Ok(records);
    }
    if let Ok(record) = serde_json::from_slice::<AdvisoryRecord>(bytes) {
        return Ok(vec![record]);
    }
    parse_osv_payload(bytes, source_name)
}

/// Exports `advisories` to an offline `.tar.gz` (or `.json`) bundle for air-gapped environments.
pub async fn export_offline_feed_bundle(
    advisories: &[AdvisoryRecord],
    output_path: &Path,
) -> Result<usize> {
    let records = advisories.to_vec();
    let path = output_path.to_path_buf();
    let count = records.len();

    tokio::task::spawn_blocking(move || write_offline_bundle_records(&records, &path))
        .await
        .map_err(|e| {
            PkgwallError::Internal(format!("offline bundle export task panicked: {e}"))
        })??;

    Ok(count)
}

fn write_offline_bundle_records(advisories: &[AdvisoryRecord], output_path: &Path) -> Result<()> {
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                PkgwallError::Storage(format!(
                    "failed to create bundle directory {}: {e}",
                    parent.display()
                ))
            })?;
        }
    }

    let json_bytes = serde_json::to_vec_pretty(advisories)
        .map_err(|e| PkgwallError::Internal(format!("failed to serialize advisories: {e}")))?;

    let name = output_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        let file = std::fs::File::create(output_path).map_err(|e| {
            PkgwallError::Storage(format!(
                "failed to create offline bundle {}: {e}",
                output_path.display()
            ))
        })?;
        let encoder = GzEncoder::new(file, Compression::default());
        let mut tar = Builder::new(encoder);

        let mut header = Header::new_gnu();
        header.set_size(json_bytes.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(Utc::now().timestamp().max(0) as u64);
        header.set_cksum();

        tar.append_data(&mut header, "advisories.json", Cursor::new(&json_bytes))
            .map_err(|e| {
                PkgwallError::Storage(format!(
                    "failed to write tar entry to {}: {e}",
                    output_path.display()
                ))
            })?;
        let encoder = tar.into_inner().map_err(|e| {
            PkgwallError::Storage(format!(
                "failed to finalize tar archive {}: {e}",
                output_path.display()
            ))
        })?;
        let mut file = encoder.finish().map_err(|e| {
            PkgwallError::Storage(format!(
                "failed to finalize gzip stream {}: {e}",
                output_path.display()
            ))
        })?;
        file.flush().map_err(|e| {
            PkgwallError::Storage(format!(
                "failed to flush offline bundle {}: {e}",
                output_path.display()
            ))
        })?;
    } else {
        std::fs::write(output_path, &json_bytes).map_err(|e| {
            PkgwallError::Storage(format!(
                "failed to write JSON bundle {}: {e}",
                output_path.display()
            ))
        })?;
    }

    Ok(())
}

/// Spawns a periodic background task to sync feeds into `metadata`.
///
/// Returns `None` when malware feeds are disabled, or when `airgapped == true`
/// without an `offline_bundle_path`.
pub fn spawn_background_feed_sync(
    policy: PolicyConfig,
    metadata: Arc<dyn MetadataStore>,
    airgapped: bool,
) -> Option<tokio::task::JoinHandle<()>> {
    if !policy.malware.enabled {
        return None;
    }

    if airgapped && policy.malware.offline_bundle_path.is_none() {
        return None;
    }

    if !airgapped
        && policy.malware.offline_bundle_path.is_none()
        && policy.malware.feeds.iter().all(|f| !f.enabled)
    {
        return None;
    }

    let interval_secs = policy.malware.sync_interval_secs.max(1);
    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        loop {
            ticker.tick().await;
            match sync_feeds(&policy, metadata.as_ref(), airgapped).await {
                Ok(report) => {
                    if !report.errors.is_empty() {
                        warn!(
                            feeds_synced = report.feeds_synced,
                            advisories = report.advisories_ingested,
                            errors = ?report.errors,
                            "background feed sync completed with errors"
                        );
                    } else {
                        info!(
                            feeds_synced = report.feeds_synced,
                            advisories = report.advisories_ingested,
                            "background feed sync completed"
                        );
                    }
                }
                Err(err) => {
                    warn!(error = %err, "background feed sync failed");
                }
            }
        }
    }))
}
