//! SARIF v2.1.0 report export for firewall decisions and audit events.

use pkgwall_core::{AuditEvent, DecisionOutcome, FirewallDecision};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const SARIF_SCHEMA: &str =
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";

#[derive(Debug, Clone)]
struct RuleMeta {
    id: String,
    level: &'static str,
    description: String,
}

/// Exports firewall evaluation decisions as a SARIF v2.1.0 JSON document.
pub fn export_sarif(decisions: &[FirewallDecision]) -> Value {
    let mut rules: BTreeMap<String, RuleMeta> = BTreeMap::new();
    let mut results = Vec::new();

    for decision in decisions {
        let purl = format_purl(
            decision.ecosystem.as_str(),
            &decision.package_name,
            &decision.version,
        );

        for violation in &decision.violations {
            let level = violation.severity.sarif_level();
            rules
                .entry(violation.rule_id.clone())
                .or_insert_with(|| RuleMeta {
                    id: violation.rule_id.clone(),
                    level,
                    description: format!(
                        "pkgwall {} policy check ({})",
                        violation.category, violation.rule_id
                    ),
                });

            results.push(json!({
                "ruleId": violation.rule_id,
                "level": level,
                "message": {
                    "text": violation.message,
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": purl,
                            }
                        }
                    }
                ],
                "properties": {
                    "ecosystem": decision.ecosystem.as_str(),
                    "package": decision.package_name,
                    "version": decision.version,
                    "outcome": decision.outcome.as_str(),
                    "category": violation.category.to_string(),
                    "severity": violation.severity.as_str(),
                    "advisory_id": violation.advisory_id,
                    "reference_url": violation.reference_url,
                    "waiver_id": decision.waiver_id,
                    "evaluated_at": decision.evaluated_at.to_rfc3339(),
                }
            }));
        }
    }

    build_sarif_envelope(rules, results)
}

/// Exports persisted audit events as a SARIF v2.1.0 JSON document.
pub fn export_sarif_from_audit(events: &[AuditEvent]) -> Value {
    let mut rules: BTreeMap<String, RuleMeta> = BTreeMap::new();
    let mut results = Vec::new();

    for event in events {
        if event.outcome == DecisionOutcome::Allow && event.rule_ids.is_empty() {
            continue;
        }

        let version = event.version.as_deref().unwrap_or("unknown");
        let purl = format_purl(event.ecosystem.as_str(), &event.package_name, version);
        let level = sarif_level_for_outcome(event.outcome);

        let rule_ids: Vec<String> = if event.rule_ids.is_empty() {
            vec![format!("firewall.{}", event.outcome.as_str())]
        } else {
            event.rule_ids.clone()
        };

        for rule_id in rule_ids {
            rules.entry(rule_id.clone()).or_insert_with(|| RuleMeta {
                id: rule_id.clone(),
                level,
                description: format!("pkgwall supply-chain firewall rule ({rule_id})"),
            });

            results.push(json!({
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": event.reason,
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": purl,
                            }
                        }
                    }
                ],
                "properties": {
                    "seq": event.seq,
                    "audit_id": event.id,
                    "ecosystem": event.ecosystem.as_str(),
                    "package": event.package_name,
                    "version": event.version,
                    "outcome": event.outcome.as_str(),
                    "actor": event.actor,
                    "waiver_id": event.waiver_id,
                    "digest": event.digest,
                    "timestamp": event.timestamp.to_rfc3339(),
                    "event_hash": event.event_hash,
                }
            }));
        }
    }

    build_sarif_envelope(rules, results)
}

fn build_sarif_envelope(rules: BTreeMap<String, RuleMeta>, results: Vec<Value>) -> Value {
    let driver_rules: Vec<Value> = rules
        .into_values()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.id,
                "shortDescription": {
                    "text": r.description,
                },
                "defaultConfiguration": {
                    "level": r.level,
                }
            })
        })
        .collect();

    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pkgwall",
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": "https://github.com/pkgwall/pkgwall",
                        "rules": driver_rules,
                    }
                },
                "results": results,
            }
        ]
    })
}

fn format_purl(ecosystem: &str, package_name: &str, version: &str) -> String {
    format!("pkg:{ecosystem}/{package_name}@{version}")
}

fn sarif_level_for_outcome(outcome: DecisionOutcome) -> &'static str {
    match outcome {
        DecisionOutcome::Block | DecisionOutcome::Quarantine => "error",
        DecisionOutcome::Warn => "warning",
        DecisionOutcome::Allow | DecisionOutcome::Waived => "note",
    }
}
