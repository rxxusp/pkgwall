//! Tamper-evident hash-chained audit logging and chain verification.

use chrono::Utc;
use hmac::{Hmac, Mac};
use pkgwall_core::{
    AuditEvent, DecisionOutcome, FirewallDecision, MetadataStore, PackageEvaluationInput, Result,
    Telemetry, WebhookConfig,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tracing::warn;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const AUDIT_VERIFY_PAGE_SIZE: usize = 1000;

/// Summary of verifying the tamper-evident audit hash chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditChainReport {
    pub valid: bool,
    pub total_events: usize,
    pub first_invalid_seq: Option<i64>,
    pub error: Option<String>,
}

/// Appends a firewall decision to the tamper-evident audit log atomically and fires webhooks if enabled.
pub(crate) async fn record_decision(
    metadata: &dyn MetadataStore,
    telemetry: &Telemetry,
    http_client: &reqwest::Client,
    webhooks: &WebhookConfig,
    airgapped: bool,
    input: &PackageEvaluationInput,
    decision: &FirewallDecision,
) -> Result<AuditEvent> {
    let event = AuditEvent {
        seq: 0,
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now(),
        ecosystem: decision.ecosystem,
        package_name: decision.package_name.clone(),
        version: if decision.version.is_empty() {
            None
        } else {
            Some(decision.version.clone())
        },
        action: format!("firewall.{}", decision.outcome.as_str()),
        outcome: decision.outcome,
        rule_ids: decision
            .violations
            .iter()
            .map(|v| v.rule_id.clone())
            .collect(),
        reason: decision.summary(),
        actor: input.requested_by.clone(),
        client_ip: input.source_ip.clone(),
        waiver_id: decision.waiver_id.clone(),
        digest: input.digest.clone(),
        prev_hash: String::new(),
        event_hash: String::new(),
    };

    let stored = metadata.append_chained_audit_event(event).await?;
    telemetry.record_firewall_decision(decision.outcome);

    if webhooks.enabled && !airgapped && !webhooks.urls.is_empty() {
        let should_notify = if webhooks.outcomes.is_empty() {
            matches!(
                decision.outcome,
                DecisionOutcome::Block | DecisionOutcome::Quarantine
            )
        } else {
            webhooks.outcomes.contains(&decision.outcome)
        };
        if should_notify {
            spawn_webhook_notifications(http_client.clone(), webhooks.clone(), stored.clone());
        }
    }

    Ok(stored)
}

fn spawn_webhook_notifications(
    client: reqwest::Client,
    webhooks: WebhookConfig,
    event: AuditEvent,
) {
    let Ok(payload) = serde_json::to_vec(&event) else {
        return;
    };
    let sig_header = webhooks.secret.as_deref().and_then(|secret| {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
        mac.update(&payload);
        Some(format!(
            "sha256={}",
            hex::encode(mac.finalize().into_bytes())
        ))
    });

    tokio::spawn(async move {
        for url in &webhooks.urls {
            let mut req = client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(payload.clone());
            if let Some(ref sig) = sig_header {
                req = req.header("X-Pkgwall-Signature-256", sig.as_str());
            }
            if let Err(e) = req.send().await {
                warn!(url = %url, error = %e, "firewall webhook delivery failed");
            }
        }
    });
}

/// Verifies genesis link, `prev_hash` continuity, and recomputed `event_hash` in O(1)-RAM pages.
pub(crate) async fn verify_audit_chain(metadata: &dyn MetadataStore) -> Result<AuditChainReport> {
    let mut total_events: usize = 0;
    let mut expected_prev = AuditEvent::GENESIS_HASH.to_string();
    let mut last_seq: i64 = 0;

    loop {
        let page = metadata
            .list_audit_events_after_seq(last_seq, AUDIT_VERIFY_PAGE_SIZE)
            .await?;
        if page.is_empty() {
            break;
        }
        let page_len = page.len();
        for event in &page {
            total_events += 1;
            last_seq = event.seq;

            if event.prev_hash != expected_prev {
                return Ok(AuditChainReport {
                    valid: false,
                    total_events,
                    first_invalid_seq: Some(event.seq),
                    error: Some(format!(
                        "prev_hash mismatch at seq {}: expected {}, got {}",
                        event.seq, expected_prev, event.prev_hash
                    )),
                });
            }

            let recomputed = event.compute_hash();
            if event.event_hash != recomputed {
                return Ok(AuditChainReport {
                    valid: false,
                    total_events,
                    first_invalid_seq: Some(event.seq),
                    error: Some(format!(
                        "event_hash mismatch at seq {}: expected {}, got {}",
                        event.seq, recomputed, event.event_hash
                    )),
                });
            }

            expected_prev = event.event_hash.clone();
        }
        if page_len < AUDIT_VERIFY_PAGE_SIZE {
            break;
        }
    }

    Ok(AuditChainReport {
        valid: true,
        total_events,
        first_invalid_seq: None,
        error: None,
    })
}
