use crate::feeds::{parse_cvss_v3_vector, parse_osv_payload};
use crate::provenance::dsse_pae;
use crate::{
    export_offline_feed_bundle, export_sarif, export_sarif_from_audit, import_offline_feed_bundle,
    spawn_background_feed_sync, sync_feeds, SupplyChainFirewall,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{Duration, Utc};
use ed25519_dalek::pkcs8::EncodePublicKey as _;
use ed25519_dalek::Signer as _;
use pkgwall_core::{
    AdvisoryRecord, AuditEvent, AuditQuery, CacheStats, CachedArtifact, DecisionOutcome, Ecosystem,
    EnforcementMode, FeedKind, FeedSourceConfig, FirewallDecision, FirewallEvaluator,
    LicensePolicy, MalwarePolicy, MetadataStore, PackageEvaluationInput, PolicyAction,
    PolicyConfig, ProvenanceBundle, ProvenanceFormat, ProvenanceMode, ProvenancePolicy,
    QuarantinePolicy, Result, Severity, Telemetry, TrustedKeyConfig, WaiverRecord,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, RwLock};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Lightweight in-memory [`MetadataStore`] for unit testing `pkgwall-firewall`.
#[derive(Default)]
struct MockMetadataStore {
    advisories: RwLock<HashMap<(Ecosystem, String, String), AdvisoryRecord>>,
    waivers: RwLock<Vec<WaiverRecord>>,
    audit_events: RwLock<Vec<AuditEvent>>,
}

impl MockMetadataStore {
    fn new() -> Self {
        Self::default()
    }

    fn tamper_audit_reason(&self, seq: i64, new_reason: &str) {
        let mut events = self.audit_events.write().unwrap();
        if let Some(ev) = events.iter_mut().find(|e| e.seq == seq) {
            ev.reason = new_reason.to_string();
        }
    }

    fn tamper_audit_prev_hash(&self, seq: i64, new_prev_hash: &str) {
        let mut events = self.audit_events.write().unwrap();
        if let Some(ev) = events.iter_mut().find(|e| e.seq == seq) {
            ev.prev_hash = new_prev_hash.to_string();
        }
    }
}

#[async_trait]
impl MetadataStore for MockMetadataStore {
    async fn get_artifact(
        &self,
        _ecosystem: Ecosystem,
        _path: &str,
    ) -> Result<Option<CachedArtifact>> {
        Ok(None)
    }

    async fn upsert_artifact(&self, _artifact: &CachedArtifact) -> Result<()> {
        Ok(())
    }

    async fn record_hit(&self, _ecosystem: Ecosystem, _path: &str) -> Result<()> {
        Ok(())
    }

    async fn delete_artifact(&self, _ecosystem: Ecosystem, _path: &str) -> Result<bool> {
        Ok(false)
    }

    async fn list_artifacts(
        &self,
        _ecosystem: Option<Ecosystem>,
        _limit: usize,
        _offset: usize,
    ) -> Result<Vec<CachedArtifact>> {
        Ok(Vec::new())
    }

    async fn list_lru_artifacts(&self, _limit: usize) -> Result<Vec<CachedArtifact>> {
        Ok(Vec::new())
    }

    async fn upsert_advisories(&self, advisories: &[AdvisoryRecord]) -> Result<usize> {
        let mut map = self.advisories.write().unwrap();
        for adv in advisories {
            map.insert(
                (adv.ecosystem, adv.package_name.clone(), adv.id.clone()),
                adv.clone(),
            );
        }
        Ok(advisories.len())
    }

    async fn find_advisories(
        &self,
        ecosystem: Ecosystem,
        package_name: &str,
    ) -> Result<Vec<AdvisoryRecord>> {
        let map = self.advisories.read().unwrap();
        Ok(map
            .iter()
            .filter(|((eco, pkg, _), _)| *eco == ecosystem && pkg == package_name)
            .map(|(_, adv)| adv.clone())
            .collect())
    }

    async fn advisory_count(&self) -> Result<u64> {
        Ok(self.advisories.read().unwrap().len() as u64)
    }

    async fn create_waiver(&self, waiver: &WaiverRecord) -> Result<()> {
        self.waivers.write().unwrap().push(waiver.clone());
        Ok(())
    }

    async fn list_waivers(&self, include_revoked: bool) -> Result<Vec<WaiverRecord>> {
        Ok(self
            .waivers
            .read()
            .unwrap()
            .iter()
            .filter(|w| include_revoked || !w.revoked)
            .cloned()
            .collect())
    }

    async fn find_matching_waiver(
        &self,
        ecosystem: Ecosystem,
        package_name: &str,
        version: &str,
        rule_id: Option<&str>,
    ) -> Result<Option<WaiverRecord>> {
        let now = Utc::now();
        let waivers = self.waivers.read().unwrap();
        Ok(waivers
            .iter()
            .find(|w| {
                !w.revoked
                    && w.expires_at > now
                    && w.ecosystem == ecosystem
                    && glob_match::glob_match(&w.package_pattern, package_name)
                    && glob_match::glob_match(&w.version_pattern, version)
                    && match (&w.rule_id, rule_id) {
                        (None, _) => true,
                        (Some(wr), Some(rr)) => wr == rr,
                        (Some(_), None) => true,
                    }
            })
            .cloned())
    }

    async fn revoke_waiver(&self, id: &str) -> Result<bool> {
        let mut waivers = self.waivers.write().unwrap();
        for w in waivers.iter_mut() {
            if w.id == id {
                w.revoked = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn append_audit_event(&self, event: &AuditEvent) -> Result<i64> {
        let mut events = self.audit_events.write().unwrap();
        let seq = (events.len() as i64) + 1;
        let mut stored = event.clone();
        stored.seq = seq;
        events.push(stored);
        Ok(seq)
    }

    async fn last_audit_hash(&self) -> Result<String> {
        let events = self.audit_events.read().unwrap();
        Ok(events
            .last()
            .map(|e| e.event_hash.clone())
            .unwrap_or_else(|| AuditEvent::GENESIS_HASH.to_string()))
    }

    async fn query_audit_events(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>> {
        let events = self.audit_events.read().unwrap();
        let filtered: Vec<AuditEvent> = events
            .iter()
            .filter(|e| {
                query.ecosystem.is_none_or(|eco| e.ecosystem == eco)
                    && query.outcome.is_none_or(|o| e.outcome == o)
                    && query
                        .package_name
                        .as_deref()
                        .is_none_or(|p| e.package_name == p)
                    && query.since.is_none_or(|s| e.timestamp >= s)
            })
            .skip(query.offset)
            .take(if query.limit == 0 {
                usize::MAX
            } else {
                query.limit
            })
            .cloned()
            .collect();
        Ok(filtered)
    }

    async fn all_audit_events_ordered(&self) -> Result<Vec<AuditEvent>> {
        let mut events = self.audit_events.read().unwrap().clone();
        events.sort_by_key(|e| e.seq);
        Ok(events)
    }

    async fn stats(&self) -> Result<CacheStats> {
        Ok(CacheStats {
            total_advisories: self.advisories.read().unwrap().len() as u64,
            total_waivers: self.waivers.read().unwrap().len() as u64,
            total_audit_events: self.audit_events.read().unwrap().len() as u64,
            ..Default::default()
        })
    }

    async fn health_check(&self) -> Result<()> {
        Ok(())
    }
}

fn permissive_policy() -> PolicyConfig {
    PolicyConfig {
        mode: EnforcementMode::Enforce,
        quarantine: QuarantinePolicy {
            enabled: false,
            ..Default::default()
        },
        malware: MalwarePolicy {
            enabled: false,
            feeds: Vec::new(),
            ..Default::default()
        },
        provenance: ProvenancePolicy::default(),
        license: LicensePolicy::default(),
        ..Default::default()
    }
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len();
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(value);
    out
}

/// Builds a minimal structurally valid X.509 v3 DER certificate embedding `spki_der`.
fn build_test_x509_der(spki_der: &[u8]) -> Vec<u8> {
    // Version [0] EXPLICIT INTEGER 2 (v3)
    let version = der_tlv(0xa0, &der_tlv(0x02, &[2]));
    // Serial number INTEGER 1
    let serial = der_tlv(0x02, &[1]);
    // ecdsa-with-SHA256 OID 1.2.840.10045.4.3.2
    let alg_id = der_tlv(
        0x30,
        &der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
    );
    // CN=pkgwall-test
    let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let cn_val = der_tlv(0x0c, b"pkgwall-test");
    let mut atv = cn_oid;
    atv.extend_from_slice(&cn_val);
    let name = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)));
    // Validity 2025..2035
    let mut validity_inner = der_tlv(0x17, b"250101000000Z");
    validity_inner.extend_from_slice(&der_tlv(0x17, b"350101000000Z"));
    let validity = der_tlv(0x30, &validity_inner);

    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&version);
    tbs_inner.extend_from_slice(&serial);
    tbs_inner.extend_from_slice(&alg_id);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(spki_der);
    let tbs = der_tlv(0x30, &tbs_inner);

    let sig_bitstring = der_tlv(0x03, &[0x00, 0x01, 0x02, 0x03]);
    let mut cert_inner = Vec::new();
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(&alg_id);
    cert_inner.extend_from_slice(&sig_bitstring);
    der_tlv(0x30, &cert_inner)
}

#[tokio::test]
async fn quarantine_cooldown_allowlist_and_waiver_override() {
    let store = Arc::new(MockMetadataStore::new());
    let telemetry = Arc::new(Telemetry::new());
    let mut policy = permissive_policy();
    policy.quarantine = QuarantinePolicy {
        enabled: true,
        min_age_hours: 72,
        action: PolicyAction::Quarantine,
        allowlist: vec!["npm:@internal/*".to_string(), "trusted-*".to_string()],
        ecosystems: vec![Ecosystem::Npm, Ecosystem::Cargo],
    };

    let fw = SupplyChainFirewall::new(policy, store.clone(), telemetry);

    // 1. Recent npm package (2h old) -> Quarantined
    let mut recent = PackageEvaluationInput::new(Ecosystem::Npm, "evil-new-pkg", "1.0.0");
    recent.published_at = Some(Utc::now() - Duration::hours(2));
    let d1 = fw.evaluate(&recent).await.unwrap();
    assert_eq!(d1.outcome, DecisionOutcome::Quarantine);
    assert_eq!(d1.violations.len(), 1);
    assert_eq!(d1.violations[0].rule_id, "quarantine.cooldown");
    assert!(d1.violations[0].message.contains("72h"));

    // 2. Aged npm package (80h old) -> Allowed
    let mut aged = PackageEvaluationInput::new(Ecosystem::Npm, "evil-new-pkg", "1.0.0");
    aged.published_at = Some(Utc::now() - Duration::hours(80));
    let d2 = fw.evaluate(&aged).await.unwrap();
    assert_eq!(d2.outcome, DecisionOutcome::Allow);

    // 3. Scoped allowlist matches npm:@internal/*, plain allowlist matches cargo:trusted-*
    let mut internal_npm = PackageEvaluationInput::new(Ecosystem::Npm, "@internal/auth", "0.1.0");
    internal_npm.published_at = Some(Utc::now() - Duration::minutes(10));
    assert_eq!(
        fw.evaluate(&internal_npm).await.unwrap().outcome,
        DecisionOutcome::Allow
    );

    let mut trusted_cargo = PackageEvaluationInput::new(Ecosystem::Cargo, "trusted-core", "0.1.0");
    trusted_cargo.published_at = Some(Utc::now() - Duration::minutes(10));
    assert_eq!(
        fw.evaluate(&trusted_cargo).await.unwrap().outcome,
        DecisionOutcome::Allow
    );

    // 4. Ecosystem filter: PyPI is not in quarantine.ecosystems -> Allow even if brand new
    let mut pypi_new = PackageEvaluationInput::new(Ecosystem::Pypi, "new-py", "0.1.0");
    pypi_new.published_at = Some(Utc::now() - Duration::minutes(5));
    assert_eq!(
        fw.evaluate(&pypi_new).await.unwrap().outcome,
        DecisionOutcome::Allow
    );

    // 5. Waiver overrides quarantine.cooldown
    store
        .create_waiver(&WaiverRecord {
            id: "waiver-q1".to_string(),
            ecosystem: Ecosystem::Npm,
            package_pattern: "evil-new-*".to_string(),
            version_pattern: "1.0.*".to_string(),
            rule_id: Some("quarantine.cooldown".to_string()),
            reason: "emergency patch approved".to_string(),
            approved_by: "secops".to_string(),
            created_at: Utc::now() - Duration::minutes(5),
            expires_at: Utc::now() + Duration::hours(24),
            revoked: false,
        })
        .await
        .unwrap();

    let d_waived = fw.evaluate(&recent).await.unwrap();
    assert_eq!(d_waived.outcome, DecisionOutcome::Waived);
    assert_eq!(d_waived.waiver_id.as_deref(), Some("waiver-q1"));
    assert_eq!(d_waived.violations.len(), 1);

    // 6. Revoking waiver restores Quarantine outcome
    store.revoke_waiver("waiver-q1").await.unwrap();
    let d_after_revoke = fw.evaluate(&recent).await.unwrap();
    assert_eq!(d_after_revoke.outcome, DecisionOutcome::Quarantine);
    assert!(d_after_revoke.waiver_id.is_none());
}

#[tokio::test]
async fn audit_and_disabled_enforcement_modes() {
    let store = Arc::new(MockMetadataStore::new());
    let telemetry = Arc::new(Telemetry::new());

    let mut audit_policy = permissive_policy();
    audit_policy.mode = EnforcementMode::Audit;
    audit_policy.quarantine.enabled = true;
    audit_policy.quarantine.min_age_hours = 48;

    let fw_audit = SupplyChainFirewall::new(audit_policy, store.clone(), telemetry.clone());
    let mut input = PackageEvaluationInput::new(Ecosystem::Npm, "brand-new", "1.0.0");
    input.published_at = Some(Utc::now() - Duration::hours(1));

    let dec = fw_audit.evaluate(&input).await.unwrap();
    assert_eq!(dec.outcome, DecisionOutcome::Warn);
    assert_eq!(dec.violations.len(), 1);

    let mut disabled_policy = permissive_policy();
    disabled_policy.mode = EnforcementMode::Disabled;
    disabled_policy.quarantine.enabled = true;
    let fw_disabled = SupplyChainFirewall::new(disabled_policy, store, telemetry);
    assert_eq!(
        fw_disabled.evaluate(&input).await.unwrap().outcome,
        DecisionOutcome::Allow
    );
}

#[tokio::test]
async fn malware_and_advisory_version_matching_and_partial_waiver() {
    let store = Arc::new(MockMetadataStore::new());
    let telemetry = Arc::new(Telemetry::new());
    let mut policy = permissive_policy();
    policy.quarantine.enabled = true;
    policy.quarantine.min_age_hours = 72;
    policy.malware.enabled = true;
    policy.malware.block_malicious = true;
    policy.malware.block_critical_advisories = true;
    policy.malware.min_cvss_block = Some(8.5);

    store
        .upsert_advisories(&[
            AdvisoryRecord {
                id: "MAL-2025-0001".to_string(),
                source: "openssf".to_string(),
                ecosystem: Ecosystem::Npm,
                package_name: "bad-pkg".to_string(),
                affected_versions: vec!["1.0.0..1.2.0".to_string()],
                summary: "Credential stealer".to_string(),
                severity: Severity::Critical,
                is_malicious: true,
                cvss_score: None,
                reference_url: Some("https://osv.dev/MAL-2025-0001".to_string()),
                published_at: None,
                updated_at: Utc::now(),
            },
            AdvisoryRecord {
                id: "GHSA-9999".to_string(),
                source: "osv".to_string(),
                ecosystem: Ecosystem::Cargo,
                package_name: "vuln-crate".to_string(),
                affected_versions: vec![">=0.5.0, <0.8.0".to_string()],
                summary: "RCE via deserialization".to_string(),
                severity: Severity::High,
                is_malicious: false,
                cvss_score: Some(8.8),
                reference_url: None,
                published_at: None,
                updated_at: Utc::now(),
            },
        ])
        .await
        .unwrap();

    let fw = SupplyChainFirewall::new(policy, store.clone(), telemetry);

    // Affected version 1.1.0 in 1.0.0..1.2.0 -> blocked as malware
    let bad = PackageEvaluationInput::new(Ecosystem::Npm, "bad-pkg", "1.1.0");
    let d_bad = fw.evaluate(&bad).await.unwrap();
    assert_eq!(d_bad.outcome, DecisionOutcome::Block);
    assert_eq!(d_bad.violations[0].rule_id, "malware.known_malicious");

    // Fixed version 1.2.0 -> allowed
    let fixed = PackageEvaluationInput::new(Ecosystem::Npm, "bad-pkg", "1.2.0");
    assert_eq!(
        fw.evaluate(&fixed).await.unwrap().outcome,
        DecisionOutcome::Allow
    );

    // Cargo semver range + CVSS >= 8.5 -> blocked as advisory
    let vuln = PackageEvaluationInput::new(Ecosystem::Cargo, "vuln-crate", "0.7.2");
    let d_vuln = fw.evaluate(&vuln).await.unwrap();
    assert_eq!(d_vuln.outcome, DecisionOutcome::Block);
    assert_eq!(d_vuln.violations[0].rule_id, "advisory.vulnerability");

    // Partial waiver (waives quarantine only, NOT malware) -> still Block
    store
        .create_waiver(&WaiverRecord {
            id: "waiver-partial".to_string(),
            ecosystem: Ecosystem::Npm,
            package_pattern: "bad-pkg".to_string(),
            version_pattern: "*".to_string(),
            rule_id: Some("quarantine.cooldown".to_string()),
            reason: "only waive cooldown".to_string(),
            approved_by: "admin".to_string(),
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::hours(1),
            revoked: false,
        })
        .await
        .unwrap();

    let mut both_hit = PackageEvaluationInput::new(Ecosystem::Npm, "bad-pkg", "1.1.0");
    both_hit.published_at = Some(Utc::now() - Duration::hours(1));
    let d_both = fw.evaluate(&both_hit).await.unwrap();
    assert_eq!(d_both.outcome, DecisionOutcome::Block);
    assert!(d_both.waiver_id.is_none());
    assert_eq!(d_both.violations.len(), 2);
}

#[tokio::test]
async fn osv_json_zip_openssf_and_offline_bundles() {
    // 1. Verify CVSS v3.1 vector math + OpenSSF MAL-* detection
    let cvss_crit = parse_cvss_v3_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H").unwrap();
    assert!((cvss_crit - 10.0).abs() < 0.01);

    let mal_json = json!({
        "id": "MAL-2024-4242",
        "summary": "Malicious npm package exfiltrating env vars",
        "published": "2024-05-01T00:00:00Z",
        "modified": "2024-05-02T00:00:00Z",
        "references": [{"type": "ADVISORY", "url": "https://osv.dev/MAL-2024-4242"}],
        "affected": [{
            "package": {"ecosystem": "npm", "name": "steal-env"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
            "database_specific": {
                "malicious-packages-origins": [{"source": "ghsa-malware"}]
            }
        }]
    });
    let osv_vuln_json = json!({
        "id": "GHSA-abcd-1234",
        "summary": "Prototype pollution",
        "modified": "2024-06-01T00:00:00Z",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{
            "package": {"ecosystem": "PyPI", "name": "demo-lib"},
            "versions": ["1.0.0"],
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.5"}]}]
        }]
    });

    let parsed_mal = parse_osv_payload(mal_json.to_string().as_bytes(), "openssf").unwrap();
    assert_eq!(parsed_mal.len(), 1);
    assert!(parsed_mal[0].is_malicious);
    assert_eq!(parsed_mal[0].severity, Severity::Critical);
    assert_eq!(parsed_mal[0].ecosystem, Ecosystem::Npm);

    let parsed_vuln = parse_osv_payload(osv_vuln_json.to_string().as_bytes(), "osv").unwrap();
    assert_eq!(parsed_vuln.len(), 1);
    assert!(!parsed_vuln[0].is_malicious);
    assert_eq!(parsed_vuln[0].severity, Severity::Critical);
    assert!((parsed_vuln[0].cvss_score.unwrap() - 9.8).abs() < 0.05);
    assert!(parsed_vuln[0]
        .affected_versions
        .contains(&"1.0.0..1.2.5".to_string()));

    // 2. Spin up local mock HTTP server serving OSV JSON and OSV ZIP
    let mut zip_buf = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_buf));
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("MAL-2024-4242.json", opts).unwrap();
        zw.write_all(mal_json.to_string().as_bytes()).unwrap();
        zw.start_file("README.txt", opts).unwrap();
        zw.write_all(b"ignored").unwrap();
        zw.finish().unwrap();
    }
    let json_bytes = osv_vuln_json.to_string().into_bytes();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let zip_clone = zip_buf.clone();
    let json_clone = json_bytes.clone();
    let server_handle = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let n = sock.read(&mut req_buf).await.unwrap();
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let (ctype, body) = if req.contains("GET /all.zip") {
                ("application/zip", zip_clone.as_slice())
            } else {
                ("application/json", json_clone.as_slice())
            };
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            sock.write_all(hdr.as_bytes()).await.unwrap();
            sock.write_all(body).await.unwrap();
        }
    });

    let store = Arc::new(MockMetadataStore::new());
    let mut policy = permissive_policy();
    policy.malware.enabled = true;
    policy.malware.feeds = vec![
        FeedSourceConfig {
            name: "local-osv-zip".to_string(),
            kind: FeedKind::OsvZip,
            url: format!("http://{addr}/all.zip"),
            enabled: true,
        },
        FeedSourceConfig {
            name: "local-osv-json".to_string(),
            kind: FeedKind::OsvJson,
            url: format!("http://{addr}/osv.json"),
            enabled: true,
        },
    ];

    let report = sync_feeds(&policy, store.as_ref(), false).await.unwrap();
    server_handle.await.unwrap();
    assert_eq!(report.feeds_synced, 2);
    assert_eq!(report.advisories_ingested, 2);
    assert!(report.errors.is_empty());
    assert_eq!(store.advisory_count().await.unwrap(), 2);

    // 3. Export offline .tar.gz bundle and sync in air-gapped mode (dead URL MUST NOT be called)
    let tmp = TempDir::new().unwrap();
    let bundle_path = tmp.path().join("offline-bundle.tar.gz");
    let all_advs = [parsed_mal[0].clone(), parsed_vuln[0].clone()];
    let exported = export_offline_feed_bundle(&all_advs, &bundle_path)
        .await
        .unwrap();
    assert_eq!(exported, 2);

    let airgap_store = Arc::new(MockMetadataStore::new());
    let mut airgap_policy = permissive_policy();
    airgap_policy.malware.enabled = true;
    airgap_policy.malware.offline_bundle_path = Some(bundle_path.clone());
    airgap_policy.malware.feeds = vec![FeedSourceConfig {
        name: "unreachable".to_string(),
        kind: FeedKind::OsvJson,
        url: "http://127.0.0.1:1/must-not-connect".to_string(),
        enabled: true,
    }];

    let airgap_report = sync_feeds(&airgap_policy, airgap_store.as_ref(), true)
        .await
        .unwrap();
    assert_eq!(airgap_report.feeds_synced, 1);
    assert_eq!(airgap_report.advisories_ingested, 2);
    assert!(airgap_report.errors.is_empty());
    assert_eq!(airgap_store.advisory_count().await.unwrap(), 2);

    // 4. Plain JSON offline import
    let json_bundle = tmp.path().join("bundle.json");
    export_offline_feed_bundle(&all_advs, &json_bundle)
        .await
        .unwrap();
    let json_store = Arc::new(MockMetadataStore::new());
    assert_eq!(
        import_offline_feed_bundle(&json_bundle, json_store.as_ref())
            .await
            .unwrap(),
        2
    );

    // 5. spawn_background_feed_sync returns None when airgapped without bundle, Some when configured
    let mut no_bundle = airgap_policy.clone();
    no_bundle.malware.offline_bundle_path = None;
    assert!(spawn_background_feed_sync(no_bundle, airgap_store.clone(), true).is_none());

    let handle = spawn_background_feed_sync(airgap_policy, airgap_store, true)
        .expect("should spawn airgapped offline bundle sync");
    handle.abort();
}

#[tokio::test]
async fn provenance_ecdsa_p256_ed25519_sigstore_dsse_and_pep740() {
    // Generate real deterministic ECDSA P-256 keys
    let p256_sk = p256::ecdsa::SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap();
    let p256_vk = p256_sk.verifying_key();
    let p256_pub_pem = p256_vk
        .to_public_key_pem(p256::pkcs8::LineEnding::LF)
        .unwrap();
    let p256_spki_der = p256_vk.to_public_key_der().unwrap();
    let p256_cert_der = build_test_x509_der(p256_spki_der.as_bytes());

    let untrusted_p256_sk = p256::ecdsa::SigningKey::from_bytes(&[0x77u8; 32].into()).unwrap();

    // Generate real deterministic Ed25519 key
    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
    let ed_vk = ed_sk.verifying_key();
    let ed_pub_pem = ed_vk
        .to_public_key_pem(p256::pkcs8::LineEnding::LF)
        .unwrap();

    let artifact_bytes = b"tarball-content-v1";
    let artifact_hex = hex::encode(Sha256::digest(artifact_bytes));
    let statement = serde_json::to_vec(&json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": "pkg.tgz",
            "digest": { "sha256": artifact_hex }
        }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {}
    }))
    .unwrap();

    let pae = dsse_pae("application/vnd.in-toto+json", &statement);
    let p256_sig: p256::ecdsa::DerSignature = p256_sk.sign(&pae);
    let sigstore_bundle_json = json!({
        "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2",
        "verificationMaterial": {
            "x509CertificateChain": {
                "certificates": [{ "rawBytes": B64.encode(&p256_cert_der) }]
            }
        },
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": B64.encode(&statement),
            "signatures": [{ "sig": B64.encode(p256_sig.as_bytes()) }]
        }
    });

    let store = Arc::new(MockMetadataStore::new());
    let telemetry = Arc::new(Telemetry::new());
    let mut policy = permissive_policy();
    policy.provenance = ProvenancePolicy {
        enabled: true,
        mode: ProvenanceMode::Block,
        trusted_public_keys: vec![
            TrustedKeyConfig {
                id: "p256-key".to_string(),
                algorithm: "ecdsa-p256".to_string(),
                public_key_pem: p256_pub_pem.clone(),
                scopes: Vec::new(),
            },
            TrustedKeyConfig {
                id: "ed25519-key".to_string(),
                algorithm: "ed25519".to_string(),
                public_key_pem: ed_pub_pem,
                scopes: Vec::new(),
            },
        ],
        require_ecosystems: vec![Ecosystem::Npm, Ecosystem::Pypi],
        allow_unsigned: vec!["npm:legacy-*".to_string()],
        ..Default::default()
    };
    let fw = SupplyChainFirewall::new(policy.clone(), store.clone(), telemetry.clone());

    // 1. Valid Sigstore DSSE ECDSA P-256 bundle with X.509 cert + matching digest -> Allow
    let mut valid_input = PackageEvaluationInput::new(Ecosystem::Npm, "secure-lib", "1.0.0");
    valid_input.digest = Some(format!("sha256:{artifact_hex}"));
    valid_input.provenance_bundle = Some(ProvenanceBundle {
        format: ProvenanceFormat::SigstoreBundle,
        payload: Vec::new(),
        signature: Vec::new(),
        public_key_pem: None,
        cert_pem: None,
        rekor_log_id: None,
        raw_json: Some(sigstore_bundle_json.to_string()),
    });
    assert_eq!(
        fw.evaluate(&valid_input).await.unwrap().outcome,
        DecisionOutcome::Allow
    );

    // 2. Digest mismatch -> Block (provenance.invalid)
    let mut wrong_digest = valid_input.clone();
    wrong_digest.digest = Some(format!("sha256:{}", "f".repeat(64)));
    let d_digest = fw.evaluate(&wrong_digest).await.unwrap();
    assert_eq!(d_digest.outcome, DecisionOutcome::Block);
    assert_eq!(d_digest.violations[0].rule_id, "provenance.invalid");

    // 3. Tampered payload inside dsseEnvelope -> Block (provenance.invalid)
    let mut tampered_stmt = statement.clone();
    tampered_stmt.extend_from_slice(b" ");
    let mut tampered_json = sigstore_bundle_json.clone();
    tampered_json["dsseEnvelope"]["payload"] = json!(B64.encode(&tampered_stmt));
    let mut tampered_input = valid_input.clone();
    tampered_input.provenance_bundle.as_mut().unwrap().raw_json = Some(tampered_json.to_string());
    let d_tampered = fw.evaluate(&tampered_input).await.unwrap();
    assert_eq!(d_tampered.outcome, DecisionOutcome::Block);
    assert_eq!(d_tampered.violations[0].rule_id, "provenance.invalid");

    // 4. Untrusted key -> Block (provenance.invalid)
    let untrusted_sig: p256::ecdsa::DerSignature = untrusted_p256_sk.sign(&pae);
    let untrusted_cert_der = build_test_x509_der(
        untrusted_p256_sk
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes(),
    );
    let mut untrusted_json = sigstore_bundle_json;
    untrusted_json["verificationMaterial"]["x509CertificateChain"]["certificates"][0]["rawBytes"] =
        json!(B64.encode(&untrusted_cert_der));
    untrusted_json["dsseEnvelope"]["signatures"][0]["sig"] =
        json!(B64.encode(untrusted_sig.as_bytes()));
    let mut untrusted_input = valid_input.clone();
    untrusted_input.provenance_bundle.as_mut().unwrap().raw_json = Some(untrusted_json.to_string());
    let d_untrusted = fw.evaluate(&untrusted_input).await.unwrap();
    assert_eq!(d_untrusted.outcome, DecisionOutcome::Block);
    assert_eq!(d_untrusted.violations[0].rule_id, "provenance.invalid");

    // 5. Real Ed25519 PyPI PEP 740 attestation -> Allow
    let ed_sig = ed_sk.sign(&pae);
    let pep740_json = json!({
        "version": 1,
        "envelope": {
            "statement": B64.encode(&statement),
            "signature": B64.encode(ed_sig.to_bytes()),
        }
    });
    let mut pep_input = PackageEvaluationInput::new(Ecosystem::Pypi, "py-attested", "2.0.0");
    pep_input.digest = Some(artifact_hex.clone());
    pep_input.provenance_bundle = Some(ProvenanceBundle {
        format: ProvenanceFormat::PypiPep740,
        payload: Vec::new(),
        signature: Vec::new(),
        public_key_pem: None,
        cert_pem: None,
        rekor_log_id: None,
        raw_json: Some(pep740_json.to_string()),
    });
    assert_eq!(
        fw.evaluate(&pep_input).await.unwrap().outcome,
        DecisionOutcome::Allow
    );

    // 6. Fixed-size 64-byte P-256 signature on npm attestation -> Allow
    let p256_raw_sig: p256::ecdsa::Signature = p256_sk.sign(&pae);
    let npm_att_json = json!({
        "bundle": {
            "dsseEnvelope": {
                "payloadType": "application/vnd.in-toto+json",
                "payload": B64.encode(&statement),
                "signatures": [{ "sig": B64.encode(p256_raw_sig.to_bytes()) }]
            }
        }
    });
    let mut npm_att_input = PackageEvaluationInput::new(Ecosystem::Npm, "npm-attested", "1.0.0");
    npm_att_input.digest = Some(format!("sha256:{artifact_hex}"));
    npm_att_input.provenance_bundle = Some(ProvenanceBundle {
        format: ProvenanceFormat::NpmAttestation,
        payload: Vec::new(),
        signature: Vec::new(),
        public_key_pem: Some(p256_pub_pem),
        cert_pem: None,
        rekor_log_id: None,
        raw_json: Some(npm_att_json.to_string()),
    });
    assert_eq!(
        fw.evaluate(&npm_att_input).await.unwrap().outcome,
        DecisionOutcome::Allow
    );

    // 7. Missing provenance: Block mode vs Warn mode vs allow_unsigned
    let unsigned = PackageEvaluationInput::new(Ecosystem::Npm, "unsigned-pkg", "1.0.0");
    let d_missing_block = fw.evaluate(&unsigned).await.unwrap();
    assert_eq!(d_missing_block.outcome, DecisionOutcome::Block);
    assert_eq!(d_missing_block.violations[0].rule_id, "provenance.missing");

    let legacy_unsigned = PackageEvaluationInput::new(Ecosystem::Npm, "legacy-pkg", "1.0.0");
    assert_eq!(
        fw.evaluate(&legacy_unsigned).await.unwrap().outcome,
        DecisionOutcome::Allow
    );

    policy.provenance.mode = ProvenanceMode::Warn;
    let fw_warn = SupplyChainFirewall::new(policy, store, telemetry);
    let d_missing_warn = fw_warn.evaluate(&unsigned).await.unwrap();
    assert_eq!(d_missing_warn.outcome, DecisionOutcome::Warn);
    assert_eq!(d_missing_warn.violations[0].rule_id, "provenance.missing");
}

#[tokio::test]
async fn provenance_cosign_simple_and_key_scopes() {
    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]);
    let ed_pub_pem = ed_sk
        .verifying_key()
        .to_public_key_pem(p256::pkcs8::LineEnding::LF)
        .unwrap();

    let digest_hex = "a".repeat(64);
    let cosign_payload = serde_json::to_vec(&json!({
        "critical": {
            "identity": { "docker-reference": "ghcr.io/org/app" },
            "image": { "docker-manifest-digest": format!("sha256:{digest_hex}") },
            "type": "cosign container image signature"
        },
        "optional": { "creator": "ci" }
    }))
    .unwrap();
    let cosign_sig = ed_sk.sign(&cosign_payload);

    let store = Arc::new(MockMetadataStore::new());
    let telemetry = Arc::new(Telemetry::new());
    let mut policy = permissive_policy();
    policy.provenance = ProvenancePolicy {
        enabled: true,
        mode: ProvenanceMode::Block,
        trusted_public_keys: vec![TrustedKeyConfig {
            id: "oci-ed25519".to_string(),
            algorithm: "ed25519".to_string(),
            public_key_pem: ed_pub_pem,
            scopes: vec!["oci:ghcr.io/org/*".to_string()],
        }],
        require_ecosystems: vec![Ecosystem::Oci],
        allow_unsigned: Vec::new(),
        ..Default::default()
    };
    let fw = SupplyChainFirewall::new(policy, store, telemetry);

    // Matching scope + valid CosignSimple signature + matching digest -> Allow
    let mut ok_input = PackageEvaluationInput::new(Ecosystem::Oci, "ghcr.io/org/app", "v1");
    ok_input.digest = Some(format!("sha256:{digest_hex}"));
    ok_input.provenance_bundle = Some(ProvenanceBundle {
        format: ProvenanceFormat::CosignSimple,
        payload: cosign_payload.clone(),
        signature: cosign_sig.to_bytes().to_vec(),
        public_key_pem: None,
        cert_pem: None,
        rekor_log_id: None,
        raw_json: None,
    });
    assert_eq!(
        fw.evaluate(&ok_input).await.unwrap().outcome,
        DecisionOutcome::Allow
    );

    // Out-of-scope package -> Block (no trusted key applies to scope)
    let mut out_of_scope = ok_input.clone();
    out_of_scope.package_name = "docker.io/library/alpine".to_string();
    let d_scope = fw.evaluate(&out_of_scope).await.unwrap();
    assert_eq!(d_scope.outcome, DecisionOutcome::Block);
    assert_eq!(d_scope.violations[0].rule_id, "provenance.invalid");

    // Digest mismatch on CosignSimple -> Block
    let mut bad_digest = ok_input;
    bad_digest.digest = Some(format!("sha256:{}", "b".repeat(64)));
    let d_digest = fw.evaluate(&bad_digest).await.unwrap();
    assert_eq!(d_digest.outcome, DecisionOutcome::Block);
    assert_eq!(d_digest.violations[0].rule_id, "provenance.invalid");
}

#[tokio::test]
async fn license_spdx_compound_expressions_and_unknown_handling() {
    let store = Arc::new(MockMetadataStore::new());
    let telemetry = Arc::new(Telemetry::new());
    let mut policy = permissive_policy();
    policy.license = LicensePolicy {
        enabled: true,
        allow: vec![
            "MIT".to_string(),
            "Apache-2.0".to_string(),
            "Apache-2.0 WITH LLVM-exception".to_string(),
        ],
        deny: vec!["AGPL-3.0-only".to_string(), "GPL-3.0-only".to_string()],
        require_known: true,
        action: PolicyAction::Block,
    };

    let fw = SupplyChainFirewall::new(policy, store, telemetry);

    // MIT OR AGPL-3.0-only -> MIT satisfies allow and is not denied -> Allow
    let mut dual = PackageEvaluationInput::new(Ecosystem::Npm, "dual-licensed", "1.0.0");
    dual.license = Some("MIT OR AGPL-3.0-only".to_string());
    assert_eq!(
        fw.evaluate(&dual).await.unwrap().outcome,
        DecisionOutcome::Allow
    );

    // MIT AND GPL-3.0-only -> GPL-3.0-only is denied -> Block (license.denied)
    let mut conj = PackageEvaluationInput::new(Ecosystem::Npm, "both-required", "1.0.0");
    conj.license = Some("MIT AND GPL-3.0-only".to_string());
    let d_conj = fw.evaluate(&conj).await.unwrap();
    assert_eq!(d_conj.outcome, DecisionOutcome::Block);
    assert_eq!(d_conj.violations[0].rule_id, "license.denied");

    // BSD-3-Clause -> not denied, not in allowlist -> Block (license.not_allowed)
    let mut bsd = PackageEvaluationInput::new(Ecosystem::Cargo, "bsd-pkg", "1.0.0");
    bsd.license = Some("BSD-3-Clause".to_string());
    let d_bsd = fw.evaluate(&bsd).await.unwrap();
    assert_eq!(d_bsd.outcome, DecisionOutcome::Block);
    assert_eq!(d_bsd.violations[0].rule_id, "license.not_allowed");

    // Apache-2.0 WITH LLVM-exception -> Allow
    let mut llvm = PackageEvaluationInput::new(Ecosystem::Cargo, "llvm-pkg", "1.0.0");
    llvm.license = Some("Apache-2.0 WITH LLVM-exception".to_string());
    assert_eq!(
        fw.evaluate(&llvm).await.unwrap().outcome,
        DecisionOutcome::Allow
    );

    // Missing license with require_known = true -> Block (license.unknown)
    let missing = PackageEvaluationInput::new(Ecosystem::Pypi, "no-lic", "1.0.0");
    let d_missing = fw.evaluate(&missing).await.unwrap();
    assert_eq!(d_missing.outcome, DecisionOutcome::Block);
    assert_eq!(d_missing.violations[0].rule_id, "license.unknown");
}

#[tokio::test]
async fn audit_hash_chain_tamper_detection_and_sarif_export() {
    let store = Arc::new(MockMetadataStore::new());
    let telemetry = Arc::new(Telemetry::new());
    let mut policy = permissive_policy();
    policy.quarantine.enabled = true;
    policy.quarantine.min_age_hours = 72;
    policy.license.enabled = true;
    policy.license.deny = vec!["GPL-3.0-only".to_string()];

    let fw = Arc::new(SupplyChainFirewall::new(
        policy,
        store.clone(),
        telemetry.clone(),
    ));

    // Record decisions concurrently + sequentially
    let mut inputs = Vec::new();
    for i in 0..4 {
        let mut inp = PackageEvaluationInput::new(Ecosystem::Npm, format!("pkg-{i}"), "1.0.0");
        if i == 1 {
            inp.published_at = Some(Utc::now() - Duration::hours(2));
        }
        if i == 2 {
            inp.license = Some("GPL-3.0-only".to_string());
        }
        inp.requested_by = Some("ci-bot".to_string());
        inp.digest = Some(format!("sha256:{:064x}", i + 1));
        inputs.push(inp);
    }

    let mut decisions = Vec::new();
    for inp in &inputs {
        let dec = fw.evaluate(inp).await.unwrap();
        decisions.push((inp.clone(), dec));
    }

    let mut handles = Vec::new();
    for (inp, dec) in &decisions {
        let fw_c = fw.clone();
        let inp_c = inp.clone();
        let dec_c = dec.clone();
        handles.push(tokio::spawn(async move {
            fw_c.record_decision(&inp_c, &dec_c).await.unwrap()
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // Telemetry counts recorded
    let snap = telemetry.snapshot();
    assert_eq!(snap.firewall_allow, 2);
    assert_eq!(snap.firewall_quarantine, 1);
    assert_eq!(snap.firewall_block, 1);

    // Audit chain is valid
    let report = fw.verify_audit_chain().await.unwrap();
    assert!(report.valid);
    assert_eq!(report.total_events, 4);
    assert!(report.first_invalid_seq.is_none());

    // SARIF 2.1.0 export from decisions and audit events
    let dec_refs: Vec<FirewallDecision> = decisions.iter().map(|(_, d)| d.clone()).collect();
    let sarif_dec = export_sarif(&dec_refs);
    assert_eq!(sarif_dec["version"], "2.1.0");
    assert!(sarif_dec["$schema"].as_str().unwrap().contains("sarif"));
    assert_eq!(sarif_dec["runs"][0]["tool"]["driver"]["name"], "pkgwall");
    assert_eq!(sarif_dec["runs"][0]["results"].as_array().unwrap().len(), 2);
    assert_eq!(
        sarif_dec["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let audit_events = store.all_audit_events_ordered().await.unwrap();
    let sarif_audit = export_sarif_from_audit(&audit_events);
    assert_eq!(sarif_audit["version"], "2.1.0");
    assert_eq!(
        sarif_audit["runs"][0]["results"].as_array().unwrap().len(),
        2
    );

    // Tamper with event #3's reason -> detects event_hash mismatch at seq 3
    store.tamper_audit_reason(3, "forged allow");
    let tampered_report = fw.verify_audit_chain().await.unwrap();
    assert!(!tampered_report.valid);
    assert_eq!(tampered_report.first_invalid_seq, Some(3));
    assert!(tampered_report
        .error
        .as_deref()
        .unwrap()
        .contains("event_hash mismatch"));

    // Tamper with event #2's prev_hash -> detects prev_hash mismatch at seq 2
    store.tamper_audit_prev_hash(2, "deadbeef");
    let tampered_prev = fw.verify_audit_chain().await.unwrap();
    assert!(!tampered_prev.valid);
    assert_eq!(tampered_prev.first_invalid_seq, Some(2));
    assert!(tampered_prev
        .error
        .as_deref()
        .unwrap()
        .contains("prev_hash mismatch"));
}

#[tokio::test]
async fn evaluate_batch_reload_policy_and_hmac_webhook() {
    let store = Arc::new(MockMetadataStore::new());
    let telemetry = Arc::new(Telemetry::new());
    let mut policy = permissive_policy();
    policy.license.enabled = true;
    policy.license.deny = vec!["GPL-3.0-only".to_string()];
    policy.license.action = PolicyAction::Block;

    // Spin up local TCP listener capturing a single webhook HTTP request
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured_req = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
    let cap_clone = Arc::clone(&captured_req);
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0u8; 16 * 1024];
            if let Ok(n) = sock.read(&mut buf).await {
                buf.truncate(n);
                *cap_clone.lock().await = buf;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        }
    });

    policy.webhooks = pkgwall_core::WebhookConfig {
        enabled: true,
        urls: vec![format!("http://{addr}/hook")],
        secret: Some("super-secret-hmac-key".to_string()),
        outcomes: vec![DecisionOutcome::Block],
    };

    let fw = SupplyChainFirewall::new(policy, store, telemetry);
    assert_eq!(fw.policy_generation(), 1);

    let mut blocked_in = PackageEvaluationInput::new(Ecosystem::Npm, "gpl-pkg", "1.0.0");
    blocked_in.license = Some("GPL-3.0-only".to_string());
    let mut allow_in = PackageEvaluationInput::new(Ecosystem::Npm, "mit-pkg", "1.0.0");
    allow_in.license = Some("MIT".to_string());

    let batch = fw
        .evaluate_batch(&[blocked_in.clone(), allow_in])
        .await
        .unwrap();
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0].outcome, DecisionOutcome::Block);
    assert_eq!(batch[1].outcome, DecisionOutcome::Allow);

    // Record blocked decision -> delivers webhook signed with X-Pkgwall-Signature: sha256=<hmac>
    let _ = fw.record_decision(&blocked_in, &batch[0]).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let raw_http = String::from_utf8_lossy(&captured_req.lock().await).to_string();
    assert!(
        raw_http
            .to_ascii_lowercase()
            .contains("x-pkgwall-signature-256: sha256="),
        "expected HMAC signature header in webhook HTTP request, got: {raw_http}"
    );
    let body_pos = raw_http.find("\r\n\r\n").expect("HTTP body separator");
    let body_str = &raw_http[body_pos + 4..];
    assert!(body_str.contains("gpl-pkg"));

    // Reload policy dynamically without restart
    let mut relaxed = permissive_policy();
    relaxed.mode = EnforcementMode::Disabled;
    fw.reload_policy(relaxed).unwrap();
    assert_eq!(fw.policy_generation(), 2);
    let after = fw.evaluate(&blocked_in).await.unwrap();
    assert_eq!(after.outcome, DecisionOutcome::Allow);
}

#[tokio::test]
async fn keyless_sigstore_fulcio_oidc_and_rekor_verification() {
    let dir = TempDir::new().unwrap();
    let ca_key = dir.path().join("fulcio-ca.key");
    let ca_csr = dir.path().join("fulcio-ca.csr");
    let ca_ext = dir.path().join("fulcio-ca.ext");
    let ca_cert = dir.path().join("fulcio-ca.pem");
    let leaf_key = dir.path().join("leaf.key");
    let leaf_csr = dir.path().join("leaf.csr");
    let leaf_ext = dir.path().join("leaf.ext");
    let leaf_cert_pem = dir.path().join("leaf.pem");
    let pae_file = dir.path().join("pae.bin");
    let sig_file = dir.path().join("pae.sig");

    let run_openssl = |args: &[&str]| {
        let out = std::process::Command::new("openssl")
            .args(args)
            .output()
            .expect("openssl command");
        assert!(
            out.status.success(),
            "openssl {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_openssl(&[
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
        ca_key.to_str().unwrap(),
    ]);
    run_openssl(&[
        "req",
        "-new",
        "-key",
        ca_key.to_str().unwrap(),
        "-out",
        ca_csr.to_str().unwrap(),
        "-subj",
        "/CN=Test-Fulcio-Root",
    ]);
    std::fs::write(
        &ca_ext,
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
    )
    .unwrap();
    run_openssl(&[
        "x509",
        "-req",
        "-sha256",
        "-in",
        ca_csr.to_str().unwrap(),
        "-signkey",
        ca_key.to_str().unwrap(),
        "-out",
        ca_cert.to_str().unwrap(),
        "-days",
        "7",
        "-extfile",
        ca_ext.to_str().unwrap(),
    ]);
    run_openssl(&[
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
        leaf_key.to_str().unwrap(),
    ]);
    run_openssl(&[
        "req",
        "-new",
        "-key",
        leaf_key.to_str().unwrap(),
        "-out",
        leaf_csr.to_str().unwrap(),
        "-subj",
        "/CN=sigstore-leaf",
    ]);
    std::fs::write(
        &leaf_ext,
        "subjectAltName=URI:https://github.com/org/repo/.github/workflows/ci.yml@refs/tags/v1.0.0\n\
         1.3.6.1.4.1.57264.1.8=ASN1:UTF8String:https://token.actions.githubusercontent.com\n",
    )
    .unwrap();
    run_openssl(&[
        "x509",
        "-req",
        "-sha256",
        "-in",
        leaf_csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        leaf_cert_pem.to_str().unwrap(),
        "-days",
        "1",
        "-extfile",
        leaf_ext.to_str().unwrap(),
    ]);

    let digest_hex = "c".repeat(64);
    let statement = serde_json::to_vec(&json!({
        "_type": "https://in-toto.io/Statement/v0.1",
        "subject": [{ "name": "pkg", "digest": { "sha256": digest_hex } }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {}
    }))
    .unwrap();
    let pae = dsse_pae("application/vnd.in-toto+json", &statement);
    std::fs::write(&pae_file, &pae).unwrap();
    run_openssl(&[
        "dgst",
        "-sha256",
        "-sign",
        leaf_key.to_str().unwrap(),
        "-out",
        sig_file.to_str().unwrap(),
        pae_file.to_str().unwrap(),
    ]);

    let ca_pem_str = std::fs::read_to_string(&ca_cert).unwrap();
    let leaf_pem_str = std::fs::read_to_string(&leaf_cert_pem).unwrap();
    let (_, parsed_leaf) = x509_parser::pem::parse_x509_pem(leaf_pem_str.as_bytes()).unwrap();
    let sig_bytes = std::fs::read(&sig_file).unwrap();

    let bundle_json = json!({
        "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2",
        "verificationMaterial": {
            "x509CertificateChain": {
                "certificates": [{ "rawBytes": B64.encode(&parsed_leaf.contents) }]
            },
            "tlogEntries": [{ "logIndex": "42" }]
        },
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": B64.encode(&statement),
            "signatures": [{ "sig": B64.encode(&sig_bytes) }]
        }
    });

    let mut policy = permissive_policy();
    policy.provenance = ProvenancePolicy {
        enabled: true,
        mode: ProvenanceMode::Block,
        trusted_public_keys: Vec::new(),
        trusted_root_certs_pem: vec![ca_pem_str],
        allowed_oidc_issuers: vec!["https://token.actions.githubusercontent.com".to_string()],
        allowed_identities: vec!["https://github.com/org/repo/*".to_string()],
        require_rekor_entry: true,
        require_ecosystems: vec![Ecosystem::Npm],
        allow_unsigned: Vec::new(),
    };

    let fw = SupplyChainFirewall::new(
        policy.clone(),
        Arc::new(MockMetadataStore::new()),
        Arc::new(Telemetry::new()),
    );

    let mut input = PackageEvaluationInput::new(Ecosystem::Npm, "sig-pkg", "1.0.0");
    input.digest = Some(digest_hex);
    input.provenance_bundle = Some(ProvenanceBundle {
        format: ProvenanceFormat::SigstoreBundle,
        payload: Vec::new(),
        signature: Vec::new(),
        public_key_pem: None,
        cert_pem: None,
        rekor_log_id: None,
        raw_json: Some(bundle_json.to_string()),
    });
    let dec = fw.evaluate(&input).await.unwrap();
    assert_eq!(
        dec.outcome,
        DecisionOutcome::Allow,
        "summary: {}",
        dec.summary()
    );

    // Mismatched identity SAN pattern -> Block
    let mut strict_policy = policy.clone();
    strict_policy.provenance.allowed_identities = vec!["https://github.com/other/*".to_string()];
    let fw_strict = SupplyChainFirewall::new(
        strict_policy,
        Arc::new(MockMetadataStore::new()),
        Arc::new(Telemetry::new()),
    );
    assert_eq!(
        fw_strict.evaluate(&input).await.unwrap().outcome,
        DecisionOutcome::Block
    );

    // Missing Rekor entry when require_rekor_entry = true -> Block
    let mut no_rekor = bundle_json.clone();
    no_rekor["verificationMaterial"]["tlogEntries"] = json!([]);
    let mut input_no_rekor = input;
    input_no_rekor.provenance_bundle.as_mut().unwrap().raw_json = Some(no_rekor.to_string());
    assert_eq!(
        fw.evaluate(&input_no_rekor).await.unwrap().outcome,
        DecisionOutcome::Block
    );
}
