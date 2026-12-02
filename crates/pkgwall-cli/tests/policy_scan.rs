use chrono::Utc;
use pkgwall_core::MetadataStore;
use pkgwall_core::{
    AdvisoryRecord, Ecosystem, LicensePolicy, MetadataConfig, PkgwallConfig, PolicyAction,
    PolicyConfig, QuarantinePolicy, Severity,
};
use pkgwall_meta::SqliteMetadataStore;
use std::process::Command;
use tempfile::TempDir;

#[tokio::test]
async fn policy_scan_lockfiles_and_sboms_exit_codes_json_and_sarif() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("repo");
    std::fs::create_dir_all(&workspace).unwrap();

    // Write lockfiles & SBOMs across ecosystems
    std::fs::write(
        workspace.join("package-lock.json"),
        r#"{
  "name": "demo",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "demo" },
    "node_modules/lodash": { "version": "4.17.21", "license": "MIT" },
    "node_modules/gpl-evil": { "version": "1.0.0", "license": "GPL-3.0-only" }
  }
}"#,
    )
    .unwrap();
    std::fs::write(
        workspace.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.210\"\n",
    )
    .unwrap();
    std::fs::write(
        workspace.join("requirements.txt"),
        "requests==2.32.3 # HTTP lib\n",
    )
    .unwrap();
    std::fs::write(
        workspace.join("go.sum"),
        "golang.org/x/text v0.18.0 h1:abc=\ngolang.org/x/text v0.18.0/go.mod h1:def=\n",
    )
    .unwrap();
    std::fs::write(
        workspace.join("pom.xml"),
        "<project><dependencies><dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>33.2.1-jre</version></dependency></dependencies></project>",
    )
    .unwrap();
    std::fs::write(
        workspace.join("packages.lock.json"),
        r#"{ "version": 1, "dependencies": { "net8.0": { "Newtonsoft.Json": { "resolved": "13.0.3" } } } }"#,
    )
    .unwrap();
    std::fs::write(
        workspace.join("bom.json"),
        r#"{ "bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{ "purl": "pkg:npm/evil-dep@0.0.1" }] }"#,
    )
    .unwrap();

    // Seed SQLite DB with a malicious advisory on npm:evil-dep
    let db_path = dir.path().join("pkgwall.db");
    let meta = SqliteMetadataStore::open(&db_path).unwrap();
    meta.upsert_advisories(&[AdvisoryRecord {
        id: "MAL-scan-1".into(),
        source: "osv".into(),
        ecosystem: Ecosystem::Npm,
        package_name: "evil-dep".into(),
        affected_versions: vec!["=0.0.1".into()],
        summary: "Malicious test component".into(),
        severity: Severity::Critical,
        is_malicious: true,
        cvss_score: None,
        reference_url: None,
        published_at: None,
        updated_at: Utc::now(),
    }])
    .await
    .unwrap();
    drop(meta);

    // 1. Permissive config -> exit 0
    let allow_cfg_path = dir.path().join("allow.toml");
    let allow_cfg = PkgwallConfig {
        metadata: MetadataConfig::Sqlite { path: db_path },
        policy: PolicyConfig {
            quarantine: QuarantinePolicy {
                enabled: false,
                ..Default::default()
            },
            malware: pkgwall_core::MalwarePolicy {
                enabled: false,
                ..Default::default()
            },
            provenance: pkgwall_core::ProvenancePolicy {
                enabled: false,
                ..Default::default()
            },
            license: LicensePolicy {
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    std::fs::write(&allow_cfg_path, allow_cfg.to_toml_string().unwrap()).unwrap();

    let ok_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args([
            "policy",
            "scan",
            workspace.to_str().unwrap(),
            "--config",
            allow_cfg_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "expected exit 0, got {:?}: {}",
        ok_out.status.code(),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["total"], 8);
    assert_eq!(ok_json["blocked"], 0);

    // 2. Enforce GPL-3.0-only license deny + malware advisory block -> exit 2 + SARIF output
    let strict_cfg_path = dir.path().join("strict.toml");
    let sarif_path = dir.path().join("scan.sarif.json");
    let mut strict_cfg = allow_cfg;
    strict_cfg.policy.malware.enabled = true;
    strict_cfg.policy.malware.block_malicious = true;
    strict_cfg.policy.license = LicensePolicy {
        enabled: true,
        deny: vec!["GPL-3.0-only".into()],
        allow: Vec::new(),
        require_known: false,
        action: PolicyAction::Block,
    };
    std::fs::write(&strict_cfg_path, strict_cfg.to_toml_string().unwrap()).unwrap();

    let block_out = Command::new(env!("CARGO_BIN_EXE_pkgwall"))
        .args([
            "policy",
            "scan",
            workspace.to_str().unwrap(),
            "--config",
            strict_cfg_path.to_str().unwrap(),
            "--sarif",
            sarif_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(block_out.status.code(), Some(2));
    let block_json: serde_json::Value = serde_json::from_slice(&block_out.stdout).unwrap();
    assert_eq!(block_json["blocked"], 2);

    let sarif: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&sarif_path).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 2);
}
