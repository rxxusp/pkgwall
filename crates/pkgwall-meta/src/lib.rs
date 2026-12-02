//! Metadata, advisory, waiver, and tamper-evident audit store (SQLite WAL + PostgreSQL).

mod postgres;
mod sqlite;

pub use postgres::PostgresMetadataStore;
pub use sqlite::SqliteMetadataStore;

use pkgwall_core::{MetadataConfig, MetadataStore, Result};
use std::sync::Arc;

/// Builds a concrete [`MetadataStore`] backend from [`MetadataConfig`].
pub async fn build_metadata_store(config: &MetadataConfig) -> Result<Arc<dyn MetadataStore>> {
    match config {
        MetadataConfig::Sqlite { path } => Ok(Arc::new(SqliteMetadataStore::open(path)?)),
        MetadataConfig::Postgres {
            url,
            max_connections,
            tls,
            ca_cert_path,
        } => Ok(Arc::new(
            PostgresMetadataStore::connect_with_options(
                url,
                *max_connections,
                *tls,
                ca_cert_path.as_deref(),
            )
            .await?,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use pkgwall_core::{
        AdvisoryRecord, AuditEvent, AuditQuery, BlobDigest, CachedArtifact, DecisionOutcome,
        Ecosystem, Severity, WaiverRecord,
    };
    use tempfile::tempdir;

    fn sample_artifact(eco: Ecosystem, pkg: &str, path: &str, secs_ago: i64) -> CachedArtifact {
        let now = Utc::now();
        CachedArtifact {
            id: format!("{eco}-{pkg}"),
            ecosystem: eco,
            package_name: pkg.to_string(),
            version: Some("1.0.0".to_string()),
            path: path.to_string(),
            digest: BlobDigest::from_bytes(path.as_bytes()),
            size: 1024,
            content_type: "application/octet-stream".to_string(),
            etag: Some("\"etag-1\"".to_string()),
            upstream_url: Some("https://example.test/pkg".to_string()),
            published_at: Some(now - Duration::days(3)),
            license: Some("MIT".to_string()),
            fetched_at: now - Duration::seconds(secs_ago),
            expires_at: Some(now + Duration::hours(1)),
            last_accessed_at: now - Duration::seconds(secs_ago),
            hit_count: 0,
            extra_json: None,
        }
    }

    #[tokio::test]
    async fn sqlite_wal_persistence_and_artifacts_lru() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("meta.db");

        {
            let store = SqliteMetadataStore::open(&db_path).unwrap();
            store.health_check().await.unwrap();

            let a1 = sample_artifact(
                Ecosystem::Npm,
                "old-pkg",
                "old-pkg/-/old-pkg-1.0.0.tgz",
                300,
            );
            let a2 = sample_artifact(Ecosystem::Npm, "new-pkg", "new-pkg/-/new-pkg-1.0.0.tgz", 10);
            let a3 = sample_artifact(
                Ecosystem::Cargo,
                "serde",
                "crates/serde/serde-1.0.0.crate",
                100,
            );

            store.upsert_artifact(&a1).await.unwrap();
            store.upsert_artifact(&a2).await.unwrap();
            store.upsert_artifact(&a3).await.unwrap();

            // Record hit on a1 so it becomes the most recently accessed!
            store.record_hit(Ecosystem::Npm, &a1.path).await.unwrap();
            let got_a1 = store
                .get_artifact(Ecosystem::Npm, &a1.path)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got_a1.hit_count, 1);

            // LRU should now list a3 (100s ago) before a2 (10s ago) before a1 (just hit)
            let lru = store.list_lru_artifacts(10).await.unwrap();
            assert_eq!(lru.len(), 3);
            assert_eq!(lru[0].package_name, "serde");
            assert_eq!(lru[1].package_name, "new-pkg");
            assert_eq!(lru[2].package_name, "old-pkg");

            // Filter list_artifacts by ecosystem
            let npm_arts = store
                .list_artifacts(Some(Ecosystem::Npm), 10, 0)
                .await
                .unwrap();
            assert_eq!(npm_arts.len(), 2);

            // Delete
            assert!(store
                .delete_artifact(Ecosystem::Cargo, &a3.path)
                .await
                .unwrap());
            assert!(!store
                .delete_artifact(Ecosystem::Cargo, &a3.path)
                .await
                .unwrap());
        }

        // Re-open from disk to confirm WAL persistence
        let reopened = SqliteMetadataStore::open(&db_path).unwrap();
        let listed = reopened.list_artifacts(None, 10, 0).await.unwrap();
        assert_eq!(listed.len(), 2);
    }

    #[tokio::test]
    async fn advisories_upsert_and_find() {
        let store = SqliteMetadataStore::open_in_memory().unwrap();
        let now = Utc::now();
        let advs = vec![
            AdvisoryRecord {
                id: "GHSA-1111".into(),
                source: "osv".into(),
                ecosystem: Ecosystem::Pypi,
                package_name: "requests".into(),
                affected_versions: vec!["<2.31.0".into()],
                summary: "Proxy header leak".into(),
                severity: Severity::Medium,
                is_malicious: false,
                cvss_score: Some(6.1),
                reference_url: Some("https://osv.dev/GHSA-1111".into()),
                published_at: Some(now),
                updated_at: now,
            },
            AdvisoryRecord {
                id: "MAL-2026-99".into(),
                source: "openssf".into(),
                ecosystem: Ecosystem::Npm,
                package_name: "evil-pkg".into(),
                affected_versions: vec!["*".into()],
                summary: "Credential stealer".into(),
                severity: Severity::Critical,
                is_malicious: true,
                cvss_score: Some(9.8),
                reference_url: None,
                published_at: None,
                updated_at: now,
            },
        ];

        assert_eq!(store.upsert_advisories(&advs).await.unwrap(), 2);
        assert_eq!(store.advisory_count().await.unwrap(), 2);

        // Idempotent upsert updates in place
        let mut updated = advs[0].clone();
        updated.severity = Severity::High;
        store.upsert_advisories(&[updated]).await.unwrap();
        assert_eq!(store.advisory_count().await.unwrap(), 2);

        let found = store
            .find_advisories(Ecosystem::Pypi, "requests")
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::High);
    }

    #[tokio::test]
    async fn waivers_glob_expiry_and_revocation() {
        let store = SqliteMetadataStore::open_in_memory().unwrap();
        let now = Utc::now();

        let active = WaiverRecord {
            id: "w-active".into(),
            ecosystem: Ecosystem::Npm,
            package_pattern: "@myorg/*".into(),
            version_pattern: "1.2.*".into(),
            rule_id: Some("quarantine.cooldown".into()),
            reason: "Internal release".into(),
            approved_by: "secops".into(),
            created_at: now,
            expires_at: now + Duration::days(7),
            revoked: false,
        };
        let expired = WaiverRecord {
            id: "w-expired".into(),
            ecosystem: Ecosystem::Npm,
            package_pattern: "expired-*".into(),
            version_pattern: "*".into(),
            rule_id: None,
            reason: "Old waiver".into(),
            approved_by: "secops".into(),
            created_at: now - Duration::days(10),
            expires_at: now - Duration::days(1),
            revoked: false,
        };
        let wildcard_rule = WaiverRecord {
            id: "w-wild".into(),
            ecosystem: Ecosystem::Npm,
            package_pattern: "legacy-lib".into(),
            version_pattern: "*".into(),
            rule_id: None,
            reason: "Legacy exception".into(),
            approved_by: "secops".into(),
            created_at: now,
            expires_at: now + Duration::days(3),
            revoked: false,
        };

        store.create_waiver(&active).await.unwrap();
        store.create_waiver(&expired).await.unwrap();
        store.create_waiver(&wildcard_rule).await.unwrap();

        // Matching glob + rule
        let m = store
            .find_matching_waiver(
                Ecosystem::Npm,
                "@myorg/core",
                "1.2.4",
                Some("quarantine.cooldown"),
            )
            .await
            .unwrap();
        assert_eq!(m.unwrap().id, "w-active");

        // Wrong rule_id does not match specific waiver
        let m_wrong_rule = store
            .find_matching_waiver(
                Ecosystem::Npm,
                "@myorg/core",
                "1.2.4",
                Some("license.denied"),
            )
            .await
            .unwrap();
        assert!(m_wrong_rule.is_none());

        // Wildcard rule_id matches any rule
        let m_wild = store
            .find_matching_waiver(
                Ecosystem::Npm,
                "legacy-lib",
                "0.9.1",
                Some("license.denied"),
            )
            .await
            .unwrap();
        assert_eq!(m_wild.unwrap().id, "w-wild");

        // Expired waiver is ignored
        let m_exp = store
            .find_matching_waiver(Ecosystem::Npm, "expired-pkg", "1.0.0", None)
            .await
            .unwrap();
        assert!(m_exp.is_none());

        // Revocation
        assert!(store.revoke_waiver("w-active").await.unwrap());
        assert!(!store.revoke_waiver("w-active").await.unwrap());
        let after_revoke = store
            .find_matching_waiver(
                Ecosystem::Npm,
                "@myorg/core",
                "1.2.4",
                Some("quarantine.cooldown"),
            )
            .await
            .unwrap();
        assert!(after_revoke.is_none());
        assert_eq!(store.list_waivers(false).await.unwrap().len(), 2);
        assert_eq!(store.list_waivers(true).await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn audit_log_chain_query_and_stats() {
        let store = SqliteMetadataStore::open_in_memory().unwrap();
        assert_eq!(
            store.last_audit_hash().await.unwrap(),
            AuditEvent::GENESIS_HASH
        );

        let now = Utc::now();
        let mut e1 = AuditEvent {
            seq: 0,
            id: "ev-1".into(),
            timestamp: now - Duration::seconds(10),
            ecosystem: Ecosystem::Cargo,
            package_name: "tokio".into(),
            version: Some("1.43.0".into()),
            action: "pull".into(),
            outcome: DecisionOutcome::Allow,
            rule_ids: vec![],
            reason: "clean".into(),
            actor: Some("ci".into()),
            client_ip: Some("127.0.0.1".into()),
            waiver_id: None,
            digest: None,
            prev_hash: AuditEvent::GENESIS_HASH.to_string(),
            event_hash: String::new(),
        };
        e1.event_hash = e1.compute_hash();
        let seq1 = store.append_audit_event(&e1).await.unwrap();
        assert_eq!(seq1, 1);

        let prev = store.last_audit_hash().await.unwrap();
        assert_eq!(prev, e1.event_hash);

        let mut e2 = AuditEvent {
            seq: 0,
            id: "ev-2".into(),
            timestamp: now,
            ecosystem: Ecosystem::Npm,
            package_name: "bad-pkg".into(),
            version: Some("0.0.1".into()),
            action: "pull".into(),
            outcome: DecisionOutcome::Block,
            rule_ids: vec!["malware.known_malicious".into()],
            reason: "malware".into(),
            actor: None,
            client_ip: None,
            waiver_id: None,
            digest: None,
            prev_hash: prev,
            event_hash: String::new(),
        };
        e2.event_hash = e2.compute_hash();
        let seq2 = store.append_audit_event(&e2).await.unwrap();
        assert_eq!(seq2, 2);

        let ordered = store.all_audit_events_ordered().await.unwrap();
        assert_eq!(ordered.len(), 2);
        assert_eq!(ordered[0].seq, 1);
        assert_eq!(ordered[1].seq, 2);
        assert_eq!(ordered[1].prev_hash, ordered[0].event_hash);
        assert_eq!(ordered[1].event_hash, ordered[1].compute_hash());

        let blocked = store
            .query_audit_events(&AuditQuery {
                outcome: Some(DecisionOutcome::Block),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(blocked.len(), 1);
        assert_eq!(blocked[0].id, "ev-2");

        let stats = store.stats().await.unwrap();
        assert_eq!(stats.total_audit_events, 2);
    }

    #[tokio::test]
    async fn build_metadata_store_sqlite_config() {
        let dir = tempdir().unwrap();
        let cfg = MetadataConfig::Sqlite {
            path: dir.path().join("built.db"),
        };
        let store = build_metadata_store(&cfg).await.unwrap();
        store.health_check().await.unwrap();
    }
}
