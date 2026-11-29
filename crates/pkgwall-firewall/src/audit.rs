//! Tamper-evident hash-chained audit logging and chain verification.

use chrono::Utc;
use pkgwall_core::{
    AuditEvent, FirewallDecision, MetadataStore, PackageEvaluationInput, Result, Telemetry,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use uuid::Uuid;

/// Summary of verifying the tamper-evident audit hash chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditChainReport {
    pub valid: bool,
    pub total_events: usize,
    pub first_invalid_seq: Option<i64>,
    pub error: Option<String>,
}

/// Appends a firewall decision to the tamper-evident audit log while holding `audit_lock`.
pub(crate) async fn record_decision(
    audit_lock: &Mutex<()>,
    metadata: &dyn MetadataStore,
    telemetry: &Telemetry,
    input: &PackageEvaluationInput,
    decision: &FirewallDecision,
) -> Result<AuditEvent> {
    let _guard = audit_lock.lock().await;

    let last_hash = metadata.last_audit_hash().await?;
    let prev_hash = if last_hash.trim().is_empty() {
        AuditEvent::GENESIS_HASH.to_string()
    } else {
        last_hash
    };

    let mut event = AuditEvent {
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
        prev_hash,
        event_hash: String::new(),
    };
    event.event_hash = event.compute_hash();

    let seq = metadata.append_audit_event(&event).await?;
    event.seq = seq;

    telemetry.record_firewall_decision(decision.outcome);

    Ok(event)
}

/// Verifies genesis link, `prev_hash` continuity, and recomputed `event_hash` for all audit events.
pub(crate) async fn verify_audit_chain(metadata: &dyn MetadataStore) -> Result<AuditChainReport> {
    let events = metadata.all_audit_events_ordered().await?;
    let total_events = events.len();
    let mut expected_prev = AuditEvent::GENESIS_HASH.to_string();

    for event in &events {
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

    Ok(AuditChainReport {
        valid: true,
        total_events,
        first_invalid_seq: None,
        error: None,
    })
}
