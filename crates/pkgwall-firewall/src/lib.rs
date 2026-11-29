//! Supply-chain firewall engine for `pkgwall`.

use async_trait::async_trait;
use pkgwall_core::{
    AdvisoryRecord, AuditEvent, FirewallDecision, FirewallEvaluator, MetadataStore,
    PackageEvaluationInput, PolicyConfig, Result, Telemetry,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditChainReport {
    pub valid: bool,
    pub total_events: usize,
    pub first_invalid_seq: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FeedSyncReport {
    pub feeds_synced: usize,
    pub advisories_ingested: usize,
    pub errors: Vec<String>,
}

pub struct SupplyChainFirewall {
    policy: PolicyConfig,
}

impl SupplyChainFirewall {
    pub fn new(
        policy: PolicyConfig,
        _metadata: Arc<dyn MetadataStore>,
        _telemetry: Arc<Telemetry>,
    ) -> Self {
        Self { policy }
    }

    pub async fn verify_audit_chain(&self) -> Result<AuditChainReport> {
        todo!("implemented by firewall worker")
    }

    pub fn export_sarif(_decisions: &[FirewallDecision]) -> serde_json::Value {
        todo!("implemented by firewall worker")
    }

    pub fn export_sarif_from_audit(_events: &[AuditEvent]) -> serde_json::Value {
        todo!("implemented by firewall worker")
    }
}

#[async_trait]
impl FirewallEvaluator for SupplyChainFirewall {
    async fn evaluate(&self, _input: &PackageEvaluationInput) -> Result<FirewallDecision> {
        todo!("implemented by firewall worker")
    }

    async fn record_decision(
        &self,
        _input: &PackageEvaluationInput,
        _decision: &FirewallDecision,
    ) -> Result<AuditEvent> {
        todo!("implemented by firewall worker")
    }

    fn policy(&self) -> &PolicyConfig {
        &self.policy
    }
}

pub async fn sync_feeds(
    _policy: &PolicyConfig,
    _metadata: &dyn MetadataStore,
    _airgapped: bool,
) -> Result<FeedSyncReport> {
    todo!("implemented by firewall worker")
}

pub async fn import_offline_feed_bundle(
    _bundle_path: &Path,
    _metadata: &dyn MetadataStore,
) -> Result<usize> {
    todo!("implemented by firewall worker")
}

pub async fn export_offline_feed_bundle(
    _advisories: &[AdvisoryRecord],
    _output_path: &Path,
) -> Result<usize> {
    todo!("implemented by firewall worker")
}

pub fn spawn_background_feed_sync(
    _policy: PolicyConfig,
    _metadata: Arc<dyn MetadataStore>,
    _airgapped: bool,
) -> Option<tokio::task::JoinHandle<()>> {
    todo!("implemented by firewall worker")
}
