use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::{DateTime, Duration, Utc};
use pkgwall_core::{
    AuditEvent, AuditQuery, CacheStats, DecisionOutcome, Ecosystem, EnforcementMode,
    FirewallDecision, PackageEvaluationInput, PkgwallConfig, PkgwallError, PolicyConfig,
    RequestContext, TelemetrySnapshot, WaiverRecord,
};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

use crate::auth::AuthIdentity;
use crate::metrics::cached_rss_bytes;
use crate::ServerState;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerStatsResponse {
    pub telemetry: TelemetrySnapshot,
    pub cache: CacheStats,
    pub rss_bytes: Option<u64>,
    pub airgapped: bool,
    pub policy_mode: EnforcementMode,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditChainVerification {
    pub valid: bool,
    pub total_events: usize,
    pub first_invalid_seq: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuditQueryParams {
    pub ecosystem: Option<String>,
    pub outcome: Option<String>,
    pub package: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub format: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct WaiverListParams {
    #[serde(default)]
    pub include_revoked: bool,
}

#[derive(Debug, Deserialize)]
pub struct CreateWaiverRequest {
    pub ecosystem: Ecosystem,
    pub package_pattern: String,
    #[serde(default = "default_star")]
    pub version_pattern: String,
    pub rule_id: Option<String>,
    pub reason: String,
    pub approved_by: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub ttl_hours: Option<u64>,
}

fn default_star() -> String {
    "*".to_string()
}

pub async fn healthz_handler(State(state): State<ServerState>) -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "airgapped": state.config.server.airgapped,
    }))
}

pub async fn readyz_handler(State(state): State<ServerState>) -> Response {
    match state.metadata.health_check().await {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "ready" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "not_ready",
                "error": e.to_string(),
            })),
        )
            .into_response(),
    }
}

pub async fn stats_handler(
    State(state): State<ServerState>,
) -> Result<Json<ServerStatsResponse>, ApiError> {
    let cache = state.metadata.stats().await?;
    let telemetry = state.telemetry.snapshot();
    Ok(Json(ServerStatsResponse {
        telemetry,
        cache,
        rss_bytes: cached_rss_bytes().await,
        airgapped: state.config.server.airgapped,
        policy_mode: state.config.policy.mode,
        version: env!("CARGO_PKG_VERSION").to_string(),
    }))
}

pub async fn audit_list_handler(
    State(state): State<ServerState>,
    Query(params): Query<AuditQueryParams>,
) -> Result<Response, ApiError> {
    let ecosystem = match params.ecosystem.as_deref() {
        Some(s) if !s.is_empty() => Some(Ecosystem::from_str(s)?),
        _ => None,
    };
    let outcome = match params.outcome.as_deref() {
        Some(s) if !s.is_empty() => Some(parse_outcome(s)?),
        _ => None,
    };
    let query = AuditQuery {
        ecosystem,
        outcome,
        package_name: params.package.filter(|s| !s.is_empty()),
        since: None,
        limit: params.limit.unwrap_or(50).min(1000),
        offset: params.offset.unwrap_or(0),
    };

    let events = state.metadata.query_audit_events(&query).await?;

    match params
        .format
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("sarif") => {
            let sarif = audit_events_to_sarif(&events);
            return Ok((
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/sarif+json")],
                sarif.to_string(),
            )
                .into_response());
        }
        Some("csv") => {
            let csv = audit_events_to_csv(&events);
            return Ok((
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/csv; charset=utf-8")],
                csv,
            )
                .into_response());
        }
        Some("ndjson") => {
            let ndjson = audit_events_to_ndjson(&events);
            return Ok((
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")],
                ndjson,
            )
                .into_response());
        }
        _ => {}
    }

    Ok(Json(events).into_response())
}

pub async fn audit_verify_handler(
    State(state): State<ServerState>,
) -> Result<Json<AuditChainVerification>, ApiError> {
    const PAGE_SIZE: usize = 1000;
    let mut after_seq: i64 = 0;
    let mut expected_prev = AuditEvent::GENESIS_HASH.to_string();
    let mut total_events: usize = 0;

    loop {
        let batch = state
            .metadata
            .list_audit_events_after_seq(after_seq, PAGE_SIZE)
            .await?;
        if batch.is_empty() {
            break;
        }
        let batch_len = batch.len();
        for event in &batch {
            total_events += 1;
            after_seq = event.seq;
            if event.prev_hash != expected_prev {
                return Ok(Json(AuditChainVerification {
                    valid: false,
                    total_events,
                    first_invalid_seq: Some(event.seq),
                    error: Some(format!(
                        "seq {} prev_hash mismatch: expected {}, got {}",
                        event.seq, expected_prev, event.prev_hash
                    )),
                }));
            }
            let computed = event.compute_hash();
            if event.event_hash != computed {
                return Ok(Json(AuditChainVerification {
                    valid: false,
                    total_events,
                    first_invalid_seq: Some(event.seq),
                    error: Some(format!(
                        "seq {} event_hash mismatch: expected {}, got {}",
                        event.seq, computed, event.event_hash
                    )),
                }));
            }
            expected_prev = event.event_hash.clone();
        }
        if batch_len < PAGE_SIZE {
            break;
        }
    }

    Ok(Json(AuditChainVerification {
        valid: true,
        total_events,
        first_invalid_seq: None,
        error: None,
    }))
}

pub async fn waivers_list_handler(
    State(state): State<ServerState>,
    Query(params): Query<WaiverListParams>,
) -> Result<Json<Vec<WaiverRecord>>, ApiError> {
    let waivers = state.metadata.list_waivers(params.include_revoked).await?;
    Ok(Json(waivers))
}

pub async fn waivers_create_handler(
    State(state): State<ServerState>,
    identity: Option<Extension<AuthIdentity>>,
    caller: Option<Extension<RequestContext>>,
    Json(req): Json<CreateWaiverRequest>,
) -> Result<(StatusCode, Json<WaiverRecord>), ApiError> {
    if req.package_pattern.trim().is_empty() {
        return Err(ApiError(PkgwallError::BadRequest(
            "package_pattern cannot be empty".into(),
        )));
    }
    if req.reason.trim().is_empty() {
        return Err(ApiError(PkgwallError::BadRequest(
            "reason cannot be empty".into(),
        )));
    }

    let now = Utc::now();
    let expires_at = match (req.expires_at, req.ttl_hours) {
        (Some(dt), _) => dt,
        (None, Some(hours)) => now + Duration::hours(hours.min(24 * 365 * 10) as i64),
        (None, None) => now + Duration::days(7),
    };

    let actor = req
        .approved_by
        .filter(|s| !s.trim().is_empty())
        .or_else(|| identity.as_ref().map(|Extension(id)| id.subject.clone()))
        .unwrap_or_else(|| "admin".to_string());
    let client_ip = caller.and_then(|Extension(c)| c.client_ip);

    let waiver = WaiverRecord {
        id: uuid::Uuid::new_v4().to_string(),
        ecosystem: req.ecosystem,
        package_pattern: req.package_pattern,
        version_pattern: req.version_pattern,
        rule_id: req.rule_id,
        reason: req.reason,
        approved_by: actor.clone(),
        created_at: now,
        expires_at,
        revoked: false,
    };

    state.metadata.create_waiver(&waiver).await?;

    let rule_ids = waiver.rule_id.iter().cloned().collect();
    append_admin_audit(
        &state,
        waiver.ecosystem,
        &waiver.package_pattern,
        Some(waiver.version_pattern.clone()),
        "waiver_create",
        DecisionOutcome::Waived,
        rule_ids,
        format!(
            "Created waiver {} (approved_by={}, expires={}): {}",
            waiver.id,
            actor,
            waiver.expires_at.to_rfc3339(),
            waiver.reason
        ),
        Some(actor),
        client_ip,
        Some(waiver.id.clone()),
    )
    .await;

    Ok((StatusCode::CREATED, Json(waiver)))
}

pub async fn waivers_delete_handler(
    State(state): State<ServerState>,
    identity: Option<Extension<AuthIdentity>>,
    caller: Option<Extension<RequestContext>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let existing = state
        .metadata
        .list_waivers(true)
        .await
        .ok()
        .and_then(|list| list.into_iter().find(|w| w.id == id));

    let revoked = state.metadata.revoke_waiver(&id).await?;
    if !revoked {
        return Err(ApiError(PkgwallError::NotFound(format!(
            "waiver '{id}' not found"
        ))));
    }

    let actor = identity
        .map(|Extension(i)| i.subject)
        .unwrap_or_else(|| "admin".to_string());
    let client_ip = caller.and_then(|Extension(c)| c.client_ip);
    let (eco, pkg, ver, rule_ids) = match existing {
        Some(w) => (
            w.ecosystem,
            w.package_pattern,
            Some(w.version_pattern),
            w.rule_id.into_iter().collect(),
        ),
        None => (Ecosystem::Npm, "*".to_string(), None, Vec::new()),
    };

    append_admin_audit(
        &state,
        eco,
        &pkg,
        ver,
        "waiver_revoke",
        DecisionOutcome::Allow,
        rule_ids,
        format!("Revoked waiver {id} (revoked_by={actor})"),
        Some(actor),
        client_ip,
        Some(id.clone()),
    )
    .await;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "revoked": true, "id": id })),
    )
        .into_response())
}

pub async fn policy_check_handler(
    State(state): State<ServerState>,
    Json(input): Json<PackageEvaluationInput>,
) -> Result<Json<FirewallDecision>, ApiError> {
    let decision = state.firewall.evaluate(&input).await?;
    Ok(Json(decision))
}

pub async fn policy_check_batch_handler(
    State(state): State<ServerState>,
    Json(inputs): Json<Vec<PackageEvaluationInput>>,
) -> Result<Json<Vec<FirewallDecision>>, ApiError> {
    if inputs.len() > 10_000 {
        return Err(ApiError(PkgwallError::BadRequest(format!(
            "batch size {} exceeds maximum of 10000 items",
            inputs.len()
        ))));
    }
    let decisions = state.firewall.evaluate_batch(&inputs).await?;
    Ok(Json(decisions))
}

pub async fn policy_reload_handler(
    State(state): State<ServerState>,
    identity: Option<Extension<AuthIdentity>>,
    caller: Option<Extension<RequestContext>>,
    maybe_body: Option<Json<PolicyConfig>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let new_policy = if let Some(Json(policy)) = maybe_body {
        policy
    } else if let Some(ref cfg_path) = state.config_path {
        let cfg = PkgwallConfig::from_file(cfg_path)?;
        cfg.policy
    } else {
        return Err(ApiError(PkgwallError::BadRequest(
            "server has no config_path configured and no PolicyConfig body was supplied".into(),
        )));
    };

    state.firewall.reload_policy(new_policy)?;
    let generation = state.firewall.policy_generation();

    let actor = identity
        .map(|Extension(i)| i.subject)
        .unwrap_or_else(|| "admin".to_string());
    let client_ip = caller.and_then(|Extension(c)| c.client_ip);

    append_admin_audit(
        &state,
        Ecosystem::Npm,
        "policy",
        None,
        "policy_reload",
        DecisionOutcome::Allow,
        Vec::new(),
        format!("Reloaded firewall policy (generation={generation})"),
        Some(actor),
        client_ip,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({
        "status": "reloaded",
        "generation": generation,
    })))
}

#[allow(clippy::too_many_arguments)]
async fn append_admin_audit(
    state: &ServerState,
    ecosystem: Ecosystem,
    package_name: &str,
    version: Option<String>,
    action: &str,
    outcome: DecisionOutcome,
    rule_ids: Vec<String>,
    reason: String,
    actor: Option<String>,
    client_ip: Option<String>,
    waiver_id: Option<String>,
) {
    let event = AuditEvent {
        seq: 0,
        id: uuid::Uuid::new_v4().to_string(),
        timestamp: Utc::now(),
        ecosystem,
        package_name: package_name.to_string(),
        version,
        action: action.to_string(),
        outcome,
        rule_ids,
        reason,
        actor,
        client_ip,
        waiver_id,
        digest: None,
        prev_hash: AuditEvent::GENESIS_HASH.to_string(),
        event_hash: String::new(),
    };
    let _ = state.metadata.append_chained_audit_event(event).await;
}

/// Verifies the tamper-evident SHA-256 hash chain over ordered audit events.
pub fn verify_audit_chain(events: &[AuditEvent]) -> AuditChainVerification {
    let mut expected_prev = AuditEvent::GENESIS_HASH.to_string();
    for event in events {
        if event.prev_hash != expected_prev {
            return AuditChainVerification {
                valid: false,
                total_events: events.len(),
                first_invalid_seq: Some(event.seq),
                error: Some(format!(
                    "seq {} prev_hash mismatch: expected {}, got {}",
                    event.seq, expected_prev, event.prev_hash
                )),
            };
        }
        let computed = event.compute_hash();
        if event.event_hash != computed {
            return AuditChainVerification {
                valid: false,
                total_events: events.len(),
                first_invalid_seq: Some(event.seq),
                error: Some(format!(
                    "seq {} event_hash mismatch: expected {}, got {}",
                    event.seq, computed, event.event_hash
                )),
            };
        }
        expected_prev = event.event_hash.clone();
    }
    AuditChainVerification {
        valid: true,
        total_events: events.len(),
        first_invalid_seq: None,
        error: None,
    }
}

/// Converts audit events into a SARIF 2.1.0 JSON report.
pub fn audit_events_to_sarif(events: &[AuditEvent]) -> serde_json::Value {
    let results: Vec<serde_json::Value> = events
        .iter()
        .filter(|e| {
            matches!(
                e.outcome,
                DecisionOutcome::Block | DecisionOutcome::Quarantine | DecisionOutcome::Warn
            )
        })
        .map(|e| {
            let level = match e.outcome {
                DecisionOutcome::Block | DecisionOutcome::Quarantine => "error",
                DecisionOutcome::Warn => "warning",
                _ => "note",
            };
            let rule_id = e
                .rule_ids
                .first()
                .cloned()
                .unwrap_or_else(|| format!("pkgwall/{}", e.action));
            serde_json::json!({
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": format!(
                        "{}:{}@{} — {} ({})",
                        e.ecosystem,
                        e.package_name,
                        e.version.as_deref().unwrap_or("*"),
                        e.reason,
                        e.outcome
                    )
                },
                "properties": {
                    "ecosystem": e.ecosystem,
                    "package": e.package_name,
                    "version": e.version,
                    "outcome": e.outcome,
                    "timestamp": e.timestamp.to_rfc3339(),
                    "eventId": e.id,
                }
            })
        })
        .collect();

    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pkgwall",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/rxxusp/pkgwall"
                }
            },
            "results": results
        }]
    })
}

/// Converts audit events into RFC 4180 CSV for compliance auditors and spreadsheet ingestion.
pub fn audit_events_to_csv(events: &[AuditEvent]) -> String {
    let mut out = String::from(
        "seq,id,timestamp,ecosystem,package,version,action,outcome,rule_ids,actor,waiver_id,digest,reason,prev_hash,event_hash\n",
    );
    for e in events {
        let fields = [
            e.seq.to_string(),
            e.id.clone(),
            e.timestamp.to_rfc3339(),
            e.ecosystem.to_string(),
            e.package_name.clone(),
            e.version.clone().unwrap_or_default(),
            e.action.clone(),
            e.outcome.to_string(),
            e.rule_ids.join(";"),
            e.actor.clone().unwrap_or_default(),
            e.waiver_id.clone().unwrap_or_default(),
            e.digest.clone().unwrap_or_default(),
            e.reason.clone(),
            e.prev_hash.clone(),
            e.event_hash.clone(),
        ];
        for (i, field) in fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&csv_escape(field));
        }
        out.push('\n');
    }
    out
}

/// Converts audit events into NDJSON (one JSON object per line) for Splunk/Datadog ingestion.
pub fn audit_events_to_ndjson(events: &[AuditEvent]) -> String {
    let mut out = String::new();
    for e in events {
        if let Ok(line) = serde_json::to_string(e) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn parse_outcome(s: &str) -> Result<DecisionOutcome, ApiError> {
    match s.to_ascii_lowercase().as_str() {
        "allow" => Ok(DecisionOutcome::Allow),
        "warn" => Ok(DecisionOutcome::Warn),
        "quarantine" => Ok(DecisionOutcome::Quarantine),
        "block" => Ok(DecisionOutcome::Block),
        "waived" => Ok(DecisionOutcome::Waived),
        other => Err(ApiError(PkgwallError::BadRequest(format!(
            "unknown audit outcome: {other}"
        )))),
    }
}

pub struct ApiError(pub PkgwallError);

impl From<PkgwallError> for ApiError {
    fn from(err: PkgwallError) -> Self {
        Self(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = serde_json::json!({
            "error": self.0.to_string(),
            "status": status.as_u16(),
        });
        (
            status,
            [(header::CONTENT_TYPE, "application/json")],
            body.to_string(),
        )
            .into_response()
    }
}
