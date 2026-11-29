//! SPDX license expression parsing and policy evaluation.

use pkgwall_core::{
    LicensePolicy, PackageEvaluationInput, PolicyAction, PolicyViolation, Severity,
    ViolationCategory,
};
use spdx::{Expression, LicenseItem, LicenseReq};

/// A license rule violation paired with the configured policy action.
#[derive(Debug, Clone)]
pub(crate) struct LicenseCheckViolation {
    pub violation: PolicyViolation,
    pub action: PolicyAction,
}

/// Evaluates `input.license` against `policy`.
pub(crate) fn evaluate_license(
    policy: &LicensePolicy,
    input: &PackageEvaluationInput,
) -> Option<LicenseCheckViolation> {
    if !policy.enabled {
        return None;
    }

    let raw_license = input.license.as_deref().map(str::trim).unwrap_or("");
    if raw_license.is_empty()
        || raw_license.eq_ignore_ascii_case("NONE")
        || raw_license.eq_ignore_ascii_case("NOASSERTION")
        || raw_license.eq_ignore_ascii_case("UNKNOWN")
    {
        if policy.require_known {
            return Some(LicenseCheckViolation {
                violation: PolicyViolation {
                    rule_id: "license.unknown".to_string(),
                    category: ViolationCategory::License,
                    severity: severity_for_action(policy.action, Severity::Medium),
                    message: format!(
                        "package {}@{} has no known declared SPDX license",
                        input.package_name, input.version
                    ),
                    reference_url: None,
                    advisory_id: None,
                },
                action: policy.action,
            });
        }
        return None;
    }

    let expr = match Expression::parse(raw_license) {
        Ok(expr) => expr,
        Err(err) => {
            if matches_raw_list(raw_license, &policy.deny) {
                return Some(LicenseCheckViolation {
                    violation: PolicyViolation {
                        rule_id: "license.denied".to_string(),
                        category: ViolationCategory::License,
                        severity: severity_for_action(policy.action, Severity::High),
                        message: format!(
                            "package {}@{} declares denied license '{}'",
                            input.package_name, input.version, raw_license
                        ),
                        reference_url: None,
                        advisory_id: None,
                    },
                    action: policy.action,
                });
            }

            if policy.require_known || !policy.allow.is_empty() {
                return Some(LicenseCheckViolation {
                    violation: PolicyViolation {
                        rule_id: "license.unknown".to_string(),
                        category: ViolationCategory::License,
                        severity: severity_for_action(policy.action, Severity::Medium),
                        message: format!(
                            "package {}@{} has invalid or unrecognized SPDX license '{}': {}",
                            input.package_name, input.version, raw_license, err
                        ),
                        reference_url: None,
                        advisory_id: None,
                    },
                    action: policy.action,
                });
            }

            return None;
        }
    };

    let allowed = expr.evaluate(|req| {
        let denied = is_req_in_list(req, &policy.deny);
        if denied {
            return false;
        }
        if policy.allow.is_empty() {
            true
        } else {
            is_req_in_list(req, &policy.allow)
        }
    });

    if allowed {
        return None;
    }

    // Distinguish explicit denial from not being present in the allowlist.
    let avoids_denied = expr.evaluate(|req| !is_req_in_list(req, &policy.deny));
    if !avoids_denied {
        Some(LicenseCheckViolation {
            violation: PolicyViolation {
                rule_id: "license.denied".to_string(),
                category: ViolationCategory::License,
                severity: severity_for_action(policy.action, Severity::High),
                message: format!(
                    "package {}@{} license '{}' includes a denied SPDX license",
                    input.package_name, input.version, raw_license
                ),
                reference_url: None,
                advisory_id: None,
            },
            action: policy.action,
        })
    } else {
        Some(LicenseCheckViolation {
            violation: PolicyViolation {
                rule_id: "license.not_allowed".to_string(),
                category: ViolationCategory::License,
                severity: severity_for_action(policy.action, Severity::High),
                message: format!(
                    "package {}@{} license '{}' does not satisfy the allowed SPDX license policy",
                    input.package_name, input.version, raw_license
                ),
                reference_url: None,
                advisory_id: None,
            },
            action: policy.action,
        })
    }
}

fn severity_for_action(action: PolicyAction, default_high: Severity) -> Severity {
    match action {
        PolicyAction::Warn => Severity::Medium,
        PolicyAction::Block | PolicyAction::Quarantine => default_high,
    }
}

fn is_req_in_list(req: &LicenseReq, list: &[String]) -> bool {
    let full = req.to_string();
    let id_only = match &req.license {
        LicenseItem::Spdx { id, .. } => id.name,
        LicenseItem::Other { lic_ref, .. } => lic_ref.as_str(),
    };

    list.iter().any(|entry| {
        let pat = entry.trim();
        if pat.is_empty() {
            return false;
        }
        if let Ok(parsed_entry) = Expression::parse(pat) {
            let mut reqs = parsed_entry.requirements();
            if let (Some(first), None) = (reqs.next(), reqs.next()) {
                if &first.req == req {
                    return true;
                }
            }
        }
        if full.eq_ignore_ascii_case(pat) {
            return true;
        }
        if req.exception.is_none() && id_only.eq_ignore_ascii_case(pat) {
            return true;
        }
        if pat.contains('*') || pat.contains('?') {
            let pat_lower = pat.to_ascii_lowercase();
            let full_lower = full.to_ascii_lowercase();
            let id_lower = id_only.to_ascii_lowercase();
            return glob_match::glob_match(&pat_lower, &full_lower)
                || (req.exception.is_none() && glob_match::glob_match(&pat_lower, &id_lower));
        }
        false
    })
}

fn matches_raw_list(raw: &str, list: &[String]) -> bool {
    list.iter().any(|entry| {
        let pat = entry.trim();
        !pat.is_empty() && raw.eq_ignore_ascii_case(pat)
    })
}
