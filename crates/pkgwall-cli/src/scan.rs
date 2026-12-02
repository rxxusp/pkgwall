use anyhow::{bail, Context, Result};
use clap::Args;
use pkgwall_core::{
    DecisionOutcome, Ecosystem, FirewallDecision, FirewallEvaluator, PackageEvaluationInput,
    PkgwallConfig, Telemetry,
};
use pkgwall_firewall::{export_sarif, SupplyChainFirewall};
use pkgwall_meta::build_metadata_store;
use quick_xml::events::Event;
use quick_xml::Reader;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Args)]
pub struct PolicyScanArgs {
    /// Path to a lockfile, manifest, CycloneDX/SPDX SBOM JSON, or project directory
    pub path: PathBuf,
    /// Path to pkgwall configuration TOML
    #[arg(long, default_value = "pkgwall.toml")]
    pub config: PathBuf,
    /// Write SARIF 2.1.0 report to file
    #[arg(long)]
    pub sarif: Option<PathBuf>,
    /// Print JSON scan report to stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct ScannedPackage {
    pub ecosystem: Ecosystem,
    pub package_name: String,
    pub version: String,
    pub license: Option<String>,
    #[allow(dead_code)]
    pub source_file: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub files_scanned: Vec<String>,
    pub total: usize,
    pub allowed: usize,
    pub warned: usize,
    pub blocked: usize,
    pub waived: usize,
    pub decisions: Vec<FirewallDecision>,
}

const DISCOVERY_FILENAMES: &[&str] = &[
    "package-lock.json",
    "pnpm-lock.yaml",
    "uv.lock",
    "requirements.txt",
    "Cargo.lock",
    "go.sum",
    "go.mod",
    "pom.xml",
    "packages.lock.json",
    "bom.json",
    "sbom.spdx.json",
    "spdx.json",
];

pub async fn cmd_policy_scan(args: PolicyScanArgs) -> Result<()> {
    let cfg = if args.config.exists() {
        PkgwallConfig::from_file(&args.config)
            .with_context(|| format!("failed loading config {}", args.config.display()))?
    } else {
        PkgwallConfig::default()
    };

    let report = scan_path(&args.path, &cfg).await?;

    if let Some(ref sarif_path) = args.sarif {
        let sarif = export_sarif(&report.decisions);
        std::fs::write(sarif_path, serde_json::to_string_pretty(&sarif)?)
            .with_context(|| format!("failed to write SARIF to {}", sarif_path.display()))?;
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Scanned {} file(s), {} package(s): {} allow, {} warn, {} waived, {} blocked/quarantined",
            report.files_scanned.len(),
            report.total,
            report.allowed,
            report.warned,
            report.waived,
            report.blocked
        );
        for d in &report.decisions {
            if matches!(
                d.outcome,
                DecisionOutcome::Block | DecisionOutcome::Quarantine | DecisionOutcome::Warn
            ) {
                println!(
                    "  [{:?}] {}:{}@{} -> {}",
                    d.outcome,
                    d.ecosystem,
                    d.package_name,
                    d.version,
                    d.summary()
                );
            }
        }
    }

    if report.blocked > 0 {
        std::process::exit(2);
    }
    Ok(())
}

/// Discovers lockfiles/SBOMs under `target`, parses packages, and evaluates them against `cfg`.
pub async fn scan_path(target: &Path, cfg: &PkgwallConfig) -> Result<ScanReport> {
    if !target.exists() {
        bail!("scan path does not exist: {}", target.display());
    }

    let files = if target.is_dir() {
        let mut found = Vec::new();
        for name in DISCOVERY_FILENAMES {
            let candidate = target.join(name);
            if candidate.is_file() {
                found.push(candidate);
            }
        }
        if found.is_empty() {
            bail!(
                "no supported lockfiles, manifests, or SBOMs found in {}",
                target.display()
            );
        }
        found
    } else {
        vec![target.to_path_buf()]
    };

    let mut parsed: Vec<ScannedPackage> = Vec::new();
    let mut seen: HashSet<(Ecosystem, String, String)> = HashSet::new();

    for file in &files {
        let items = parse_scan_file(file)?;
        for item in items {
            let key = (
                item.ecosystem,
                item.package_name.clone(),
                item.version.clone(),
            );
            if seen.insert(key) {
                parsed.push(item);
            }
        }
    }

    let metadata = build_metadata_store(&cfg.metadata)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let telemetry = Arc::new(Telemetry::new());
    let firewall = SupplyChainFirewall::new(cfg.policy.clone(), metadata, telemetry);

    let inputs: Vec<PackageEvaluationInput> = parsed
        .iter()
        .map(|p| {
            let mut input = PackageEvaluationInput::new(p.ecosystem, &p.package_name, &p.version);
            input.license = p.license.clone();
            input
        })
        .collect();

    let decisions = firewall
        .evaluate_batch(&inputs)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let mut allowed = 0usize;
    let mut warned = 0usize;
    let mut blocked = 0usize;
    let mut waived = 0usize;
    for d in &decisions {
        match d.outcome {
            DecisionOutcome::Allow => allowed += 1,
            DecisionOutcome::Warn => warned += 1,
            DecisionOutcome::Block | DecisionOutcome::Quarantine => blocked += 1,
            DecisionOutcome::Waived => waived += 1,
        }
    }

    Ok(ScanReport {
        files_scanned: files.iter().map(|p| p.display().to_string()).collect(),
        total: decisions.len(),
        allowed,
        warned,
        blocked,
        waived,
        decisions,
    })
}

pub fn parse_scan_file(path: &Path) -> Result<Vec<ScannedPackage>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed reading {}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if name == "package-lock.json" {
        return parse_package_lock_json(&raw, path);
    }
    if name == "pnpm-lock.yaml" {
        return Ok(parse_pnpm_lock_yaml(&raw, path));
    }
    if name == "uv.lock" {
        return parse_toml_lock(&raw, Ecosystem::Pypi, path);
    }
    if name == "cargo.lock" {
        return parse_toml_lock(&raw, Ecosystem::Cargo, path);
    }
    if name == "requirements.txt" || name.ends_with(".txt") {
        return Ok(parse_requirements_txt(&raw, path));
    }
    if name == "go.sum" {
        return Ok(parse_go_sum(&raw, path));
    }
    if name == "go.mod" {
        return Ok(parse_go_mod(&raw, path));
    }
    if name == "pom.xml" {
        return parse_pom_xml(&raw, path);
    }
    if name == "packages.lock.json" {
        return parse_nuget_lock_json(&raw, path);
    }

    if let Ok(json) = serde_json::from_str::<Value>(&raw) {
        if json.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
            return Ok(parse_cyclonedx(&json, path));
        }
        if json.get("spdxVersion").is_some() {
            return Ok(parse_spdx(&json, path));
        }
    }

    bail!("unsupported lockfile or SBOM format: {}", path.display())
}

fn parse_package_lock_json(raw: &str, path: &Path) -> Result<Vec<ScannedPackage>> {
    let v: Value = serde_json::from_str(raw).context("invalid package-lock.json")?;
    let mut out = Vec::new();
    if let Some(pkgs) = v.get("packages").and_then(Value::as_object) {
        for (pkg_path, obj) in pkgs {
            if pkg_path.is_empty() {
                continue;
            }
            let version = match obj.get("version").and_then(Value::as_str) {
                Some(ver) if !ver.is_empty() => ver.to_string(),
                _ => continue,
            };
            let pkg_name = obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| {
                    pkg_path
                        .rsplit("node_modules/")
                        .next()
                        .unwrap_or(pkg_path)
                        .to_string()
                });
            let license = obj
                .get("license")
                .and_then(Value::as_str)
                .map(str::to_string);
            out.push(ScannedPackage {
                ecosystem: Ecosystem::Npm,
                package_name: pkg_name,
                version,
                license,
                source_file: path.to_path_buf(),
            });
        }
    } else if let Some(deps) = v.get("dependencies").and_then(Value::as_object) {
        for (pkg_name, obj) in deps {
            if let Some(ver) = obj.get("version").and_then(Value::as_str) {
                out.push(ScannedPackage {
                    ecosystem: Ecosystem::Npm,
                    package_name: pkg_name.clone(),
                    version: ver.to_string(),
                    license: None,
                    source_file: path.to_path_buf(),
                });
            }
        }
    }
    Ok(out)
}

fn parse_pnpm_lock_yaml(raw: &str, path: &Path) -> Vec<ScannedPackage> {
    let mut out = Vec::new();
    let mut in_packages = false;
    for line in raw.lines() {
        let trimmed_end = line.trim_end();
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_packages = trimmed_end == "packages:" || trimmed_end == "snapshots:";
            continue;
        }
        if !in_packages {
            continue;
        }
        if line.starts_with("  ") && !line.starts_with("   ") {
            let key = trimmed_end
                .trim()
                .trim_end_matches(':')
                .trim_matches('\'')
                .trim_matches('"')
                .trim_start_matches('/');
            let key_no_peer = key.split('(').next().unwrap_or(key);
            if let Some((pkg, ver)) = split_pnpm_pkg_ver(key_no_peer) {
                out.push(ScannedPackage {
                    ecosystem: Ecosystem::Npm,
                    package_name: pkg.to_string(),
                    version: ver.to_string(),
                    license: None,
                    source_file: path.to_path_buf(),
                });
            }
        }
    }
    out
}

fn split_pnpm_pkg_ver(s: &str) -> Option<(&str, &str)> {
    // Support `@scope/name@1.2.3`, `name@1.2.3`, or legacy v5 `/@scope/name/1.2.3`
    if let Some((left, right)) = s.rsplit_once('@') {
        if !left.is_empty() && !right.is_empty() {
            return Some((left, right));
        }
    }
    if let Some((left, right)) = s.rsplit_once('/') {
        if !left.is_empty() && right.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return Some((left, right));
        }
    }
    None
}

fn parse_toml_lock(raw: &str, ecosystem: Ecosystem, path: &Path) -> Result<Vec<ScannedPackage>> {
    let val: toml::Value =
        toml::from_str(raw).with_context(|| format!("invalid TOML in {}", path.display()))?;
    let mut out = Vec::new();
    if let Some(pkgs) = val.get("package").and_then(|v| v.as_array()) {
        for item in pkgs {
            let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(version) = item.get("version").and_then(|v| v.as_str()) else {
                continue;
            };
            out.push(ScannedPackage {
                ecosystem,
                package_name: name.to_string(),
                version: version.to_string(),
                license: None,
                source_file: path.to_path_buf(),
            });
        }
    }
    Ok(out)
}

fn parse_requirements_txt(raw: &str, path: &Path) -> Vec<ScannedPackage> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let no_comment = line.split('#').next().unwrap_or("").trim();
        let no_marker = no_comment.split(';').next().unwrap_or("").trim();
        if no_marker.is_empty() || no_marker.starts_with('-') {
            continue;
        }
        if let Some((name, ver)) = no_marker.split_once("==") {
            let pkg = name.split('[').next().unwrap_or(name).trim();
            let v = ver.split_whitespace().next().unwrap_or("").trim();
            if !pkg.is_empty() && !v.is_empty() {
                out.push(ScannedPackage {
                    ecosystem: Ecosystem::Pypi,
                    package_name: pkg.to_string(),
                    version: v.to_string(),
                    license: None,
                    source_file: path.to_path_buf(),
                });
            }
        }
    }
    out
}

fn parse_go_sum(raw: &str, path: &Path) -> Vec<ScannedPackage> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(module) = parts.next() else {
            continue;
        };
        let Some(ver_raw) = parts.next() else {
            continue;
        };
        let version = ver_raw.strip_suffix("/go.mod").unwrap_or(ver_raw);
        if version.starts_with('v') {
            out.push(ScannedPackage {
                ecosystem: Ecosystem::Go,
                package_name: module.to_string(),
                version: version.to_string(),
                license: None,
                source_file: path.to_path_buf(),
            });
        }
    }
    out
}

fn parse_go_mod(raw: &str, path: &Path) -> Vec<ScannedPackage> {
    let mut out = Vec::new();
    let mut in_require_block = false;
    for line in raw.lines() {
        let clean = line.split("//").next().unwrap_or("").trim();
        if clean.is_empty() {
            continue;
        }
        if clean.starts_with("require (") {
            in_require_block = true;
            continue;
        }
        if in_require_block && clean == ")" {
            in_require_block = false;
            continue;
        }
        let body = if let Some(rest) = clean.strip_prefix("require ") {
            if rest.trim() == "(" {
                in_require_block = true;
                continue;
            }
            rest
        } else if in_require_block {
            clean
        } else {
            continue;
        };

        let mut parts = body.split_whitespace();
        if let (Some(module), Some(version)) = (parts.next(), parts.next()) {
            if version.starts_with('v') {
                out.push(ScannedPackage {
                    ecosystem: Ecosystem::Go,
                    package_name: module.to_string(),
                    version: version.to_string(),
                    license: None,
                    source_file: path.to_path_buf(),
                });
            }
        }
    }
    out
}

fn parse_pom_xml(raw: &str, path: &Path) -> Result<Vec<ScannedPackage>> {
    let mut reader = Reader::from_str(raw);
    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut out = Vec::new();

    let mut group_id: Option<String> = None;
    let mut artifact_id: Option<String> = None;
    let mut version: Option<String> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => {
                let tag = e.name().as_ref().to_owned();
                if tag == "dependency" {
                    group_id = None;
                    artifact_id = None;
                    version = None;
                }
                stack.push(tag);
                current.clear();
            }
            Ok(Event::Text(e)) => {
                current.push_str(&e.xml_content(quick_xml::XmlVersion::default()));
            }
            Ok(Event::End(_)) => {
                let val = current.trim().to_string();
                let n = stack.len();
                if n >= 2 && stack[n - 2] == "dependency" {
                    match stack[n - 1].as_str() {
                        "groupId" if !val.is_empty() => group_id = Some(val),
                        "artifactId" if !val.is_empty() => artifact_id = Some(val),
                        "version" if !val.is_empty() => version = Some(val),
                        _ => {}
                    }
                } else if n >= 1 && stack[n - 1] == "dependency" {
                    if let (Some(g), Some(a), Some(v)) =
                        (group_id.take(), artifact_id.take(), version.take())
                    {
                        if !v.starts_with("${") {
                            out.push(ScannedPackage {
                                ecosystem: Ecosystem::Maven,
                                package_name: format!("{g}:{a}"),
                                version: v,
                                license: None,
                                source_file: path.to_path_buf(),
                            });
                        }
                    }
                }
                stack.pop();
                current.clear();
            }
            Ok(_) => {}
            Err(e) => bail!("malformed pom.xml {}: {e}", path.display()),
        }
        buf.clear();
    }
    Ok(out)
}

fn parse_nuget_lock_json(raw: &str, path: &Path) -> Result<Vec<ScannedPackage>> {
    let val: Value = serde_json::from_str(raw).context("invalid packages.lock.json")?;
    let mut out = Vec::new();
    if let Some(deps_map) = val.get("dependencies").and_then(Value::as_object) {
        for (_tfm, pkgs_val) in deps_map {
            if let Some(pkgs) = pkgs_val.as_object() {
                for (id, meta) in pkgs {
                    if let Some(resolved) = meta.get("resolved").and_then(Value::as_str) {
                        out.push(ScannedPackage {
                            ecosystem: Ecosystem::Nuget,
                            package_name: id.clone(),
                            version: resolved.to_string(),
                            license: None,
                            source_file: path.to_path_buf(),
                        });
                    }
                }
            }
        }
    }
    Ok(out)
}

fn parse_cyclonedx(val: &Value, path: &Path) -> Vec<ScannedPackage> {
    let mut out = Vec::new();
    let Some(comps) = val.get("components").and_then(Value::as_array) else {
        return out;
    };
    for comp in comps {
        let license = comp
            .get("licenses")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|l| {
                l.pointer("/license/id")
                    .or_else(|| l.pointer("/license/name"))
                    .or_else(|| l.get("expression"))
                    .and_then(Value::as_str)
            })
            .map(str::to_string);

        if let Some(purl) = comp.get("purl").and_then(Value::as_str) {
            if let Some((eco, pkg, ver)) = parse_purl(purl) {
                out.push(ScannedPackage {
                    ecosystem: eco,
                    package_name: pkg,
                    version: ver,
                    license,
                    source_file: path.to_path_buf(),
                });
                continue;
            }
        }

        if let (Some(eco_str), Some(name), Some(ver)) = (
            comp.get("type").and_then(Value::as_str),
            comp.get("name").and_then(Value::as_str),
            comp.get("version").and_then(Value::as_str),
        ) {
            if let Some(eco) = map_purl_type(eco_str) {
                out.push(ScannedPackage {
                    ecosystem: eco,
                    package_name: name.to_string(),
                    version: ver.to_string(),
                    license,
                    source_file: path.to_path_buf(),
                });
            }
        }
    }
    out
}

fn parse_spdx(val: &Value, path: &Path) -> Vec<ScannedPackage> {
    let mut out = Vec::new();
    let Some(pkgs) = val.get("packages").and_then(Value::as_array) else {
        return out;
    };
    for pkg in pkgs {
        let license = pkg
            .get("licenseDeclared")
            .or_else(|| pkg.get("licenseConcluded"))
            .and_then(Value::as_str)
            .filter(|s| *s != "NOASSERTION" && *s != "NONE")
            .map(str::to_string);

        if let Some(refs) = pkg.get("externalRefs").and_then(Value::as_array) {
            let mut matched = false;
            for r in refs {
                if r.get("referenceType").and_then(Value::as_str) == Some("purl") {
                    if let Some(locator) = r.get("referenceLocator").and_then(Value::as_str) {
                        if let Some((eco, name, ver)) = parse_purl(locator) {
                            out.push(ScannedPackage {
                                ecosystem: eco,
                                package_name: name,
                                version: ver,
                                license: license.clone(),
                                source_file: path.to_path_buf(),
                            });
                            matched = true;
                            break;
                        }
                    }
                }
            }
            if matched {
                continue;
            }
        }
    }
    out
}

fn parse_purl(purl: &str) -> Option<(Ecosystem, String, String)> {
    let rest = purl.strip_prefix("pkg:")?;
    let no_qual = rest.split(['?', '#']).next()?;
    let (purl_type, coord) = no_qual.split_once('/')?;
    let eco = map_purl_type(purl_type)?;
    let (name_raw, ver_raw) = coord.rsplit_once('@')?;
    if name_raw.is_empty() || ver_raw.is_empty() {
        return None;
    }
    let name = name_raw.replace("%40", "@").replace("%2F", "/");
    let final_name = match eco {
        Ecosystem::Maven => {
            if let Some((g, a)) = name.split_once('/') {
                format!("{g}:{a}")
            } else {
                name
            }
        }
        _ => name,
    };
    Some((eco, final_name, ver_raw.to_string()))
}

fn map_purl_type(raw: &str) -> Option<Ecosystem> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "npm" => Some(Ecosystem::Npm),
        "pypi" => Some(Ecosystem::Pypi),
        "cargo" => Some(Ecosystem::Cargo),
        "maven" => Some(Ecosystem::Maven),
        "oci" | "docker" => Some(Ecosystem::Oci),
        "golang" | "go" => Some(Ecosystem::Go),
        "nuget" => Some(Ecosystem::Nuget),
        _ => None,
    }
}
