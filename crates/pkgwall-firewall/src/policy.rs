//! Supply-chain firewall evaluator: release quarantine, malware/advisory blocking,
//! provenance verification, SPDX license enforcement, waivers, and mode mapping.

use crate::{audit, license, provenance, sarif, AuditChainReport};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use glob_match::glob_match;
use pkgwall_core::{
    AdvisoryRecord, AuditEvent, DecisionOutcome, Ecosystem, EnforcementMode, FirewallDecision,
    FirewallEvaluator, MetadataStore, PackageEvaluationInput, PolicyAction, PolicyConfig,
    PolicyViolation, ProvenanceMode, Result, Severity, Telemetry, ViolationCategory, WaiverRecord,
};
use semver::{Version, VersionReq};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Main supply-chain firewall engine implementing [`FirewallEvaluator`].
pub struct SupplyChainFirewall {
    policy: RwLock<Arc<PolicyConfig>>,
    generation: AtomicU64,
    metadata: Arc<dyn MetadataStore>,
    telemetry: Arc<Telemetry>,
    http_client: reqwest::Client,
    airgapped: bool,
}

impl SupplyChainFirewall {
    pub fn new(
        policy: PolicyConfig,
        metadata: Arc<dyn MetadataStore>,
        telemetry: Arc<Telemetry>,
    ) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            policy: RwLock::new(Arc::new(policy)),
            generation: AtomicU64::new(1),
            metadata,
            telemetry,
            http_client,
            airgapped: false,
        }
    }

    pub fn with_airgapped(mut self, airgapped: bool) -> Self {
        self.airgapped = airgapped;
        self
    }

    fn current_policy(&self) -> Arc<PolicyConfig> {
        self.policy
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|e| Arc::clone(&e.into_inner()))
    }

    /// Verifies the tamper-evident audit hash chain stored in `metadata`.
    pub async fn verify_audit_chain(&self) -> Result<AuditChainReport> {
        audit::verify_audit_chain(self.metadata.as_ref()).await
    }

    /// Exports firewall decisions as SARIF v2.1.0 JSON.
    pub fn export_sarif(decisions: &[FirewallDecision]) -> serde_json::Value {
        sarif::export_sarif(decisions)
    }

    /// Exports audit events as SARIF v2.1.0 JSON.
    pub fn export_sarif_from_audit(events: &[AuditEvent]) -> serde_json::Value {
        sarif::export_sarif_from_audit(events)
    }
}

fn evaluate_single_with_data(
    policy: &PolicyConfig,
    input: &PackageEvaluationInput,
    advisories: &[AdvisoryRecord],
    active_waivers: &[WaiverRecord],
    now: DateTime<Utc>,
) -> FirewallDecision {
    if policy.mode == EnforcementMode::Disabled {
        return FirewallDecision {
            outcome: DecisionOutcome::Allow,
            ecosystem: input.ecosystem,
            package_name: input.package_name.clone(),
            version: input.version.clone(),
            violations: Vec::new(),
            waiver_id: None,
            evaluated_at: now,
        };
    }

    let mut collected: Vec<(PolicyViolation, PolicyAction)> = Vec::new();

    // 1. Release Quarantine / Cooldown
    if policy.quarantine.enabled {
        let eco_matches = policy.quarantine.ecosystems.is_empty()
            || policy.quarantine.ecosystems.contains(&input.ecosystem);
        let allowlisted = policy.quarantine.allowlist.iter().any(|pat| {
            provenance::matches_scoped_pattern(input.ecosystem, &input.package_name, pat)
        });

        if eco_matches && !allowlisted {
            if let Some(published_at) = input.published_at {
                let required = chrono::Duration::hours(policy.quarantine.min_age_hours as i64);
                let age = now.signed_duration_since(published_at);
                if age < required {
                    let age_hours = age.num_hours().max(0);
                    let age_mins = age.num_minutes().max(0);
                    let msg = if age_hours == 0 {
                        format!(
                            "package {}@{} was published {}m ago, inside the {}h release quarantine window",
                            input.package_name,
                            input.version,
                            age_mins,
                            policy.quarantine.min_age_hours
                        )
                    } else {
                        format!(
                            "package {}@{} was published {}h ago, inside the {}h release quarantine window",
                            input.package_name,
                            input.version,
                            age_hours,
                            policy.quarantine.min_age_hours
                        )
                    };
                    collected.push((
                        PolicyViolation {
                            rule_id: "quarantine.cooldown".to_string(),
                            category: ViolationCategory::Quarantine,
                            severity: Severity::High,
                            message: msg,
                            reference_url: None,
                            advisory_id: None,
                        },
                        policy.quarantine.action,
                    ));
                }
            }
        }
    }

    // 2. Malware & Vulnerability Advisories
    if policy.malware.enabled {
        for adv in advisories {
            if !version_matches(&input.version, &adv.affected_versions) {
                continue;
            }

            if adv.is_malicious && policy.malware.block_malicious {
                collected.push((
                    PolicyViolation {
                        rule_id: "malware.known_malicious".to_string(),
                        category: ViolationCategory::Malware,
                        severity: Severity::Critical,
                        message: format!(
                            "known malicious package {}@{} ({}): {}",
                            input.package_name, input.version, adv.id, adv.summary
                        ),
                        reference_url: adv.reference_url.clone(),
                        advisory_id: Some(adv.id.clone()),
                    },
                    PolicyAction::Block,
                ));
                continue;
            }

            let critical_hit =
                policy.malware.block_critical_advisories && adv.severity == Severity::Critical;
            let cvss_hit = matches!(
                (policy.malware.min_cvss_block, adv.cvss_score),
                (Some(min), Some(score)) if score >= min
            );

            if critical_hit || cvss_hit {
                let cvss_note = adv
                    .cvss_score
                    .map(|s| format!(" (CVSS {s:.1})"))
                    .unwrap_or_default();
                collected.push((
                    PolicyViolation {
                        rule_id: "advisory.vulnerability".to_string(),
                        category: ViolationCategory::Advisory,
                        severity: adv.severity,
                        message: format!(
                            "{} advisory {}{} affects {}@{}: {}",
                            adv.severity,
                            adv.id,
                            cvss_note,
                            input.package_name,
                            input.version,
                            adv.summary
                        ),
                        reference_url: adv.reference_url.clone(),
                        advisory_id: Some(adv.id.clone()),
                    },
                    PolicyAction::Block,
                ));
            }
        }
    }

    // 3. Provenance Verification
    if policy.provenance.enabled {
        let eco_matches = policy.provenance.require_ecosystems.is_empty()
            || policy
                .provenance
                .require_ecosystems
                .contains(&input.ecosystem);
        let unsigned_allowed = policy.provenance.allow_unsigned.iter().any(|pat| {
            provenance::matches_scoped_pattern(input.ecosystem, &input.package_name, pat)
        });

        if eco_matches && !unsigned_allowed {
            let (prov_action, prov_severity) = match policy.provenance.mode {
                ProvenanceMode::Warn => (PolicyAction::Warn, Severity::Medium),
                ProvenanceMode::Block => (PolicyAction::Block, Severity::High),
            };

            match &input.provenance_bundle {
                None => {
                    collected.push((
                        PolicyViolation {
                            rule_id: "provenance.missing".to_string(),
                            category: ViolationCategory::Provenance,
                            severity: prov_severity,
                            message: format!(
                                "missing provenance attestation for {}@{}",
                                input.package_name, input.version
                            ),
                            reference_url: None,
                            advisory_id: None,
                        },
                        prov_action,
                    ));
                }
                Some(bundle) => {
                    if let Err(reason) = provenance::verify_provenance_with_policy(
                        bundle,
                        &policy.provenance,
                        input.digest.as_deref(),
                        input.ecosystem,
                        &input.package_name,
                    ) {
                        collected.push((
                            PolicyViolation {
                                rule_id: "provenance.invalid".to_string(),
                                category: ViolationCategory::Provenance,
                                severity: prov_severity,
                                message: format!(
                                    "provenance verification failed for {}@{}: {}",
                                    input.package_name, input.version, reason
                                ),
                                reference_url: None,
                                advisory_id: None,
                            },
                            prov_action,
                        ));
                    }
                }
            }
        }
    }

    // 4. SPDX License Enforcement
    if let Some(lic_viol) = license::evaluate_license(&policy.license, input) {
        collected.push((lic_viol.violation, lic_viol.action));
    }

    if collected.is_empty() {
        return FirewallDecision {
            outcome: DecisionOutcome::Allow,
            ecosystem: input.ecosystem,
            package_name: input.package_name.clone(),
            version: input.version.clone(),
            violations: Vec::new(),
            waiver_id: None,
            evaluated_at: now,
        };
    }

    // 5. Audited Waiver Resolution
    let mut waiver_matches: Vec<Option<String>> = Vec::with_capacity(collected.len());
    for (violation, _) in &collected {
        let active_id = active_waivers
            .iter()
            .find(|w| {
                !w.revoked
                    && w.expires_at > now
                    && w.ecosystem == input.ecosystem
                    && match (&w.rule_id, Some(violation.rule_id.as_str())) {
                        (None, _) => true,
                        (Some(wr), Some(req_r)) => wr == req_r,
                        (Some(_), None) => false,
                    }
                    && glob_match(&w.package_pattern, &input.package_name)
                    && glob_match(&w.version_pattern, &input.version)
            })
            .map(|w| w.id.clone());
        waiver_matches.push(active_id);
    }

    let has_blocking = collected
        .iter()
        .any(|(_, action)| matches!(action, PolicyAction::Block | PolicyAction::Quarantine));

    let all_blocking_waived = has_blocking
        && collected
            .iter()
            .zip(waiver_matches.iter())
            .filter(|((_, action), _)| {
                matches!(action, PolicyAction::Block | PolicyAction::Quarantine)
            })
            .all(|(_, w)| w.is_some());

    let all_warnings_waived = !has_blocking && waiver_matches.iter().all(Option::is_some);

    let (outcome, waiver_id) = if all_blocking_waived {
        let wid = collected
            .iter()
            .zip(waiver_matches.iter())
            .find(|((_, action), w)| {
                matches!(action, PolicyAction::Block | PolicyAction::Quarantine) && w.is_some()
            })
            .and_then(|(_, w)| w.clone());
        (DecisionOutcome::Waived, wid)
    } else if all_warnings_waived {
        let wid = waiver_matches.iter().flatten().next().cloned();
        (DecisionOutcome::Waived, wid)
    } else {
        let strictest = collected
            .iter()
            .zip(waiver_matches.iter())
            .filter(|(_, w)| w.is_none())
            .map(|((_, action), _)| *action)
            .max_by_key(|a| action_rank(*a))
            .unwrap_or(PolicyAction::Warn);

        let mut outcome = match strictest {
            PolicyAction::Block => DecisionOutcome::Block,
            PolicyAction::Quarantine => DecisionOutcome::Quarantine,
            PolicyAction::Warn => DecisionOutcome::Warn,
        };

        if policy.mode == EnforcementMode::Audit
            && matches!(
                outcome,
                DecisionOutcome::Block | DecisionOutcome::Quarantine
            )
        {
            outcome = DecisionOutcome::Warn;
        }

        (outcome, None)
    };

    let violations = collected.into_iter().map(|(v, _)| v).collect();

    FirewallDecision {
        outcome,
        ecosystem: input.ecosystem,
        package_name: input.package_name.clone(),
        version: input.version.clone(),
        violations,
        waiver_id,
        evaluated_at: now,
    }
}

#[async_trait]
impl FirewallEvaluator for SupplyChainFirewall {
    async fn evaluate(&self, input: &PackageEvaluationInput) -> Result<FirewallDecision> {
        let policy = self.current_policy();
        let now = Utc::now();
        if policy.mode == EnforcementMode::Disabled {
            return Ok(evaluate_single_with_data(&policy, input, &[], &[], now));
        }

        let advisories = if policy.malware.enabled {
            self.metadata
                .find_advisories(input.ecosystem, &input.package_name)
                .await?
        } else {
            Vec::new()
        };

        // Fast-path: run preliminary evaluation with empty waivers to avoid querying waivers when clean.
        let prelim = evaluate_single_with_data(&policy, input, &advisories, &[], now);
        if prelim.violations.is_empty() {
            return Ok(prelim);
        }

        let waivers = self.metadata.list_waivers(false).await?;
        Ok(evaluate_single_with_data(
            &policy,
            input,
            &advisories,
            &waivers,
            now,
        ))
    }

    async fn evaluate_batch(
        &self,
        inputs: &[PackageEvaluationInput],
    ) -> Result<Vec<FirewallDecision>> {
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        let policy = self.current_policy();
        let now = Utc::now();
        if policy.mode == EnforcementMode::Disabled {
            return Ok(inputs
                .iter()
                .map(|inp| evaluate_single_with_data(&policy, inp, &[], &[], now))
                .collect());
        }

        let mut advisory_cache: HashMap<(Ecosystem, String), Vec<AdvisoryRecord>> = HashMap::new();
        if policy.malware.enabled {
            let mut unique_pkgs: HashSet<(Ecosystem, String)> = HashSet::new();
            for inp in inputs {
                unique_pkgs.insert((inp.ecosystem, inp.package_name.clone()));
            }
            for (eco, pkg) in unique_pkgs {
                let advs = self.metadata.find_advisories(eco, &pkg).await?;
                advisory_cache.insert((eco, pkg), advs);
            }
        }

        let mut decisions = Vec::with_capacity(inputs.len());
        let mut any_violations = false;
        for inp in inputs {
            let advs = advisory_cache
                .get(&(inp.ecosystem, inp.package_name.clone()))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let d = evaluate_single_with_data(&policy, inp, advs, &[], now);
            if !d.violations.is_empty() {
                any_violations = true;
            }
            decisions.push(d);
        }

        if !any_violations {
            return Ok(decisions);
        }

        let waivers = self.metadata.list_waivers(false).await?;
        Ok(inputs
            .iter()
            .map(|inp| {
                let advs = advisory_cache
                    .get(&(inp.ecosystem, inp.package_name.clone()))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                evaluate_single_with_data(&policy, inp, advs, &waivers, now)
            })
            .collect())
    }

    async fn record_decision(
        &self,
        input: &PackageEvaluationInput,
        decision: &FirewallDecision,
    ) -> Result<AuditEvent> {
        let policy = self.current_policy();
        audit::record_decision(
            self.metadata.as_ref(),
            self.telemetry.as_ref(),
            &self.http_client,
            &policy.webhooks,
            self.airgapped,
            input,
            decision,
        )
        .await
    }

    fn policy(&self) -> Arc<PolicyConfig> {
        self.current_policy()
    }

    fn policy_generation(&self) -> u64 {
        self.generation.load(AtomicOrdering::Acquire)
    }

    fn reload_policy(&self, new_policy: PolicyConfig) -> Result<()> {
        let mut guard = self
            .policy
            .write()
            .map_err(|_| pkgwall_core::PkgwallError::Internal("policy lock poisoned".into()))?;
        *guard = Arc::new(new_policy);
        self.generation.fetch_add(1, AtomicOrdering::Release);
        Ok(())
    }
}

fn action_rank(action: PolicyAction) -> u8 {
    match action {
        PolicyAction::Warn => 1,
        PolicyAction::Quarantine => 2,
        PolicyAction::Block => 3,
    }
}

/// Checks whether `version` matches any version specification in `affected_versions`.
pub(crate) fn version_matches(version: &str, affected_versions: &[String]) -> bool {
    let target = version.trim();
    if target.is_empty() {
        return false;
    }

    affected_versions.iter().any(|raw_spec| {
        let spec = raw_spec.trim();
        if spec.is_empty() {
            return false;
        }
        if spec == "*" || spec == target {
            return true;
        }

        if let Some((intro, last)) = spec.split_once("..=") {
            let intro = intro.trim();
            let last = last.trim();
            let lower_ok = intro.is_empty()
                || intro == "0"
                || compare_versions(target, intro) != Ordering::Less;
            let upper_ok = last.is_empty() || compare_versions(target, last) != Ordering::Greater;
            return lower_ok && upper_ok;
        }

        if let Some((intro, fixed)) = spec.split_once("..") {
            let intro = intro.trim();
            let fixed = fixed.trim();
            let lower_ok = intro.is_empty()
                || intro == "0"
                || compare_versions(target, intro) != Ordering::Less;
            let upper_ok = fixed.is_empty() || compare_versions(target, fixed) == Ordering::Less;
            return lower_ok && upper_ok;
        }

        if let (Ok(req), Some(ver)) = (VersionReq::parse(spec), parse_lenient_semver(target)) {
            return req.matches(&ver);
        }

        false
    })
}

fn parse_lenient_semver(raw: &str) -> Option<Version> {
    let cleaned = raw
        .trim()
        .strip_prefix('v')
        .or_else(|| raw.trim().strip_prefix('V'))
        .unwrap_or(raw.trim());
    if let Ok(v) = Version::parse(cleaned) {
        return Some(v);
    }
    // Pad 2-part versions like "1.2" -> "1.2.0"
    let (core, rest) = match cleaned.find(['-', '+']) {
        Some(idx) => (&cleaned[..idx], &cleaned[idx..]),
        None => (cleaned, ""),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() == 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        let padded = format!("{}.{}.0{}", parts[0], parts[1], rest);
        return Version::parse(&padded).ok();
    }
    if parts.len() == 1 && !parts[0].is_empty() && parts[0].bytes().all(|b| b.is_ascii_digit()) {
        let padded = format!("{}.0.0{}", parts[0], rest);
        return Version::parse(&padded).ok();
    }
    None
}

fn compare_versions(a: &str, b: &str) -> Ordering {
    if let (Some(va), Some(vb)) = (parse_lenient_semver(a), parse_lenient_semver(b)) {
        return va.cmp(&vb);
    }

    let a_parts: Vec<&str> = a.trim().split(['.', '-', '+']).collect();
    let b_parts: Vec<&str> = b.trim().split(['.', '-', '+']).collect();
    let len = a_parts.len().max(b_parts.len());

    for i in 0..len {
        let pa = a_parts.get(i).copied().unwrap_or("0");
        let pb = b_parts.get(i).copied().unwrap_or("0");
        let ord = match (pa.parse::<u64>(), pb.parse::<u64>()) {
            (Ok(na), Ok(nb)) => na.cmp(&nb),
            _ => pa.cmp(pb),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}
