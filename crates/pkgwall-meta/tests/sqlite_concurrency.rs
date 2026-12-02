use chrono::Utc;
use pkgwall_core::{AuditEvent, CachedArtifact, DecisionOutcome, Ecosystem, MetadataStore};
use pkgwall_meta::SqliteMetadataStore;
use std::sync::Arc;
use tempfile::tempdir;

#[tokio::test]
async fn sqlite_concurrent_readers_batch_hits_and_atomic_audit_chain() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("meta.db");
    let store = Arc::new(SqliteMetadataStore::open(&db_path).unwrap());

    let digest = pkgwall_core::BlobDigest::from_bytes(b"hello-world");
    let now = Utc::now();
    store
        .upsert_artifact(&CachedArtifact {
            id: "a1".into(),
            ecosystem: Ecosystem::Npm,
            package_name: "lodash".into(),
            version: Some("4.17.21".into()),
            path: "lodash/-/lodash-4.17.21.tgz".into(),
            digest,
            size: 11,
            content_type: "application/gzip".into(),
            etag: None,
            upstream_url: None,
            published_at: None,
            license: None,
            fetched_at: now,
            expires_at: None,
            last_accessed_at: now,
            hit_count: 0,
            extra_json: None,
        })
        .await
        .unwrap();

    // Batch hit updates accumulate properly.
    store
        .record_hits_batch(&[(
            Ecosystem::Npm,
            "lodash/-/lodash-4.17.21.tgz".to_string(),
            7,
            now,
        )])
        .await
        .unwrap();
    let got = store
        .get_artifact(Ecosystem::Npm, "lodash/-/lodash-4.17.21.tgz")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.hit_count, 7);

    // Concurrent WAL readers + writers append 25 chained audit events without breaking the chain.
    let mut handles = Vec::new();
    for i in 0..25usize {
        let s = Arc::clone(&store);
        handles.push(tokio::spawn(async move {
            let ev = AuditEvent {
                seq: 0,
                id: format!("concurrent-{i}"),
                timestamp: Utc::now(),
                ecosystem: Ecosystem::Npm,
                package_name: format!("pkg-{i}"),
                version: Some("1.0.0".to_string()),
                action: "pull".to_string(),
                outcome: DecisionOutcome::Allow,
                rule_ids: Vec::new(),
                reason: "ok".to_string(),
                actor: Some("worker".to_string()),
                client_ip: Some("10.0.0.5".to_string()),
                waiver_id: None,
                digest: None,
                prev_hash: AuditEvent::GENESIS_HASH.to_string(),
                event_hash: String::new(),
            };
            s.append_chained_audit_event(ev).await.unwrap();
            let _ = s.stats().await.unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // Verify paginated retrieval & contiguous intact SHA-256 hash chain
    let p1 = store.list_audit_events_after_seq(0, 10).await.unwrap();
    let p2 = store
        .list_audit_events_after_seq(p1.last().unwrap().seq, 10)
        .await
        .unwrap();
    let p3 = store
        .list_audit_events_after_seq(p2.last().unwrap().seq, 10)
        .await
        .unwrap();
    assert_eq!(p1.len(), 10);
    assert_eq!(p2.len(), 10);
    assert_eq!(p3.len(), 5);

    let all = store.all_audit_events_ordered().await.unwrap();
    assert_eq!(all.len(), 25);
    let mut expected_prev = AuditEvent::GENESIS_HASH.to_string();
    for ev in &all {
        assert_eq!(ev.prev_hash, expected_prev);
        assert_eq!(ev.event_hash, ev.compute_hash());
        assert_eq!(ev.client_ip.as_deref(), Some("10.0.0.5"));
        expected_prev = ev.event_hash.clone();
    }
}
