use async_trait::async_trait;
use chrono::{DateTime, Utc};
use glob_match::glob_match;
use pkgwall_core::{
    AdvisoryRecord, AuditEvent, AuditQuery, BlobDigest, CacheStats, CachedArtifact,
    DecisionOutcome, Ecosystem, MetadataStore, PkgwallError, Result, Severity, WaiverRecord,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const SQLITE_READ_POOL_SIZE: usize = 4;

/// Embedded SQLite metadata store configured in WAL mode with concurrent WAL reader pool
/// and non-blocking `spawn_blocking` execution.
#[derive(Clone)]
pub struct SqliteMetadataStore {
    writer: Arc<Mutex<Connection>>,
    readers: Vec<Arc<Mutex<Connection>>>,
    next_reader: Arc<AtomicUsize>,
}

impl SqliteMetadataStore {
    /// Opens (or creates) an embedded SQLite database at `path` in WAL mode.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    PkgwallError::Metadata(format!(
                        "failed creating sqlite directory {}: {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        let conn = Connection::open(path).map_err(|e| {
            PkgwallError::Metadata(format!("failed opening sqlite {}: {e}", path.display()))
        })?;
        let mut store = Self::init_conn(conn)?;
        let mut readers = Vec::with_capacity(SQLITE_READ_POOL_SIZE);
        for _ in 0..SQLITE_READ_POOL_SIZE {
            if let Ok(rconn) = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ) {
                let _ = rconn.execute_batch("PRAGMA busy_timeout=5000;");
                readers.push(Arc::new(Mutex::new(rconn)));
            }
        }
        if !readers.is_empty() {
            store.readers = readers;
        }
        Ok(store)
    }

    /// Opens an isolated in-memory SQLite database (useful for tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| PkgwallError::Metadata(format!("failed opening in-memory sqlite: {e}")))?;
        Self::init_conn(conn)
    }

    fn init_conn(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            PRAGMA foreign_keys=ON;
            PRAGMA busy_timeout=5000;

            CREATE TABLE IF NOT EXISTS artifacts (
                id TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                package_name TEXT NOT NULL,
                version TEXT,
                path TEXT NOT NULL,
                digest TEXT NOT NULL,
                size INTEGER NOT NULL,
                content_type TEXT NOT NULL,
                etag TEXT,
                upstream_url TEXT,
                published_at TEXT,
                license TEXT,
                fetched_at TEXT NOT NULL,
                expires_at TEXT,
                last_accessed_at TEXT NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0,
                extra_json TEXT,
                PRIMARY KEY (ecosystem, path)
            );
            CREATE INDEX IF NOT EXISTS idx_artifacts_lru ON artifacts(last_accessed_at ASC);
            CREATE INDEX IF NOT EXISTS idx_artifacts_digest ON artifacts(digest);
            CREATE INDEX IF NOT EXISTS idx_artifacts_pkg ON artifacts(ecosystem, package_name);

            CREATE TABLE IF NOT EXISTS advisories (
                id TEXT NOT NULL,
                source TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                package_name TEXT NOT NULL,
                affected_versions TEXT NOT NULL,
                summary TEXT NOT NULL,
                severity TEXT NOT NULL,
                is_malicious INTEGER NOT NULL DEFAULT 0,
                cvss_score REAL,
                reference_url TEXT,
                published_at TEXT,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (id, ecosystem, package_name)
            );
            CREATE INDEX IF NOT EXISTS idx_advisories_pkg ON advisories(ecosystem, package_name);

            CREATE TABLE IF NOT EXISTS waivers (
                id TEXT PRIMARY KEY,
                ecosystem TEXT NOT NULL,
                package_pattern TEXT NOT NULL,
                version_pattern TEXT NOT NULL,
                rule_id TEXT,
                reason TEXT NOT NULL,
                approved_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_waivers_eco ON waivers(ecosystem, revoked, expires_at);

            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                timestamp TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                package_name TEXT NOT NULL,
                version TEXT,
                action TEXT NOT NULL,
                outcome TEXT NOT NULL,
                rule_ids TEXT NOT NULL,
                reason TEXT NOT NULL,
                actor TEXT,
                client_ip TEXT,
                waiver_id TEXT,
                digest TEXT,
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(timestamp DESC, seq DESC);
            CREATE INDEX IF NOT EXISTS idx_audit_eco_outcome ON audit_events(ecosystem, outcome);
            ",
        )
        .map_err(|e| PkgwallError::Metadata(format!("failed running sqlite migrations: {e}")))?;

        let writer = Arc::new(Mutex::new(conn));
        Ok(Self {
            readers: vec![Arc::clone(&writer)],
            writer,
            next_reader: Arc::new(AtomicUsize::new(0)),
        })
    }

    async fn run_write<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.writer);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| PkgwallError::Metadata("sqlite mutex poisoned".to_string()))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| PkgwallError::Metadata(format!("sqlite blocking task failed: {e}")))?
    }

    async fn run_read<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let idx = self.next_reader.fetch_add(1, Ordering::Relaxed) % self.readers.len();
        let conn = Arc::clone(&self.readers[idx]);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| PkgwallError::Metadata("sqlite reader mutex poisoned".to_string()))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| PkgwallError::Metadata(format!("sqlite blocking task failed: {e}")))?
    }
}

fn parse_dt(raw: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| PkgwallError::Metadata(format!("invalid RFC3339 timestamp '{raw}': {e}")))
}

fn parse_opt_dt(raw: Option<String>) -> Result<Option<DateTime<Utc>>> {
    raw.map(|s| parse_dt(&s)).transpose()
}

fn parse_severity(s: &str) -> Result<Severity> {
    match s.to_ascii_lowercase().as_str() {
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => Err(PkgwallError::Metadata(format!(
            "unknown severity '{other}'"
        ))),
    }
}

fn parse_outcome(s: &str) -> Result<DecisionOutcome> {
    match s.to_ascii_lowercase().as_str() {
        "allow" => Ok(DecisionOutcome::Allow),
        "warn" => Ok(DecisionOutcome::Warn),
        "quarantine" => Ok(DecisionOutcome::Quarantine),
        "block" => Ok(DecisionOutcome::Block),
        "waived" => Ok(DecisionOutcome::Waived),
        other => Err(PkgwallError::Metadata(format!(
            "unknown decision outcome '{other}'"
        ))),
    }
}

fn row_to_artifact(row: &rusqlite::Row<'_>) -> rusqlite::Result<CachedArtifact> {
    let eco_str: String = row.get(1)?;
    let digest_str: String = row.get(5)?;
    let size_i64: i64 = row.get(6)?;
    let published_raw: Option<String> = row.get(10)?;
    let fetched_raw: String = row.get(12)?;
    let expires_raw: Option<String> = row.get(13)?;
    let last_accessed_raw: String = row.get(14)?;
    let hit_count_i64: i64 = row.get(15)?;

    let ecosystem: Ecosystem = eco_str.parse().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let digest = BlobDigest::from_hex(&digest_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let published_at = parse_opt_dt(published_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(10, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let fetched_at = parse_dt(&fetched_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(12, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let expires_at = parse_opt_dt(expires_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(13, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let last_accessed_at = parse_dt(&last_accessed_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(14, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(CachedArtifact {
        id: row.get(0)?,
        ecosystem,
        package_name: row.get(2)?,
        version: row.get(3)?,
        path: row.get(4)?,
        digest,
        size: size_i64.max(0) as u64,
        content_type: row.get(7)?,
        etag: row.get(8)?,
        upstream_url: row.get(9)?,
        published_at,
        license: row.get(11)?,
        fetched_at,
        expires_at,
        last_accessed_at,
        hit_count: hit_count_i64.max(0) as u64,
        extra_json: row.get(16)?,
    })
}

fn row_to_advisory(row: &rusqlite::Row<'_>) -> rusqlite::Result<AdvisoryRecord> {
    let eco_str: String = row.get(2)?;
    let affected_json: String = row.get(4)?;
    let sev_str: String = row.get(6)?;
    let is_mal_i64: i64 = row.get(7)?;
    let cvss: Option<f64> = row.get(8)?;
    let published_raw: Option<String> = row.get(10)?;
    let updated_raw: String = row.get(11)?;

    let ecosystem: Ecosystem = eco_str.parse().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let affected_versions: Vec<String> = serde_json::from_str(&affected_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let severity = parse_severity(&sev_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let published_at = parse_opt_dt(published_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(10, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let updated_at = parse_dt(&updated_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(11, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(AdvisoryRecord {
        id: row.get(0)?,
        source: row.get(1)?,
        ecosystem,
        package_name: row.get(3)?,
        affected_versions,
        summary: row.get(5)?,
        severity,
        is_malicious: is_mal_i64 != 0,
        cvss_score: cvss.map(|v| v as f32),
        reference_url: row.get(9)?,
        published_at,
        updated_at,
    })
}

fn row_to_waiver(row: &rusqlite::Row<'_>) -> rusqlite::Result<WaiverRecord> {
    let eco_str: String = row.get(1)?;
    let created_raw: String = row.get(7)?;
    let expires_raw: String = row.get(8)?;
    let revoked_i64: i64 = row.get(9)?;

    let ecosystem: Ecosystem = eco_str.parse().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let created_at = parse_dt(&created_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let expires_at = parse_dt(&expires_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(WaiverRecord {
        id: row.get(0)?,
        ecosystem,
        package_pattern: row.get(2)?,
        version_pattern: row.get(3)?,
        rule_id: row.get(4)?,
        reason: row.get(5)?,
        approved_by: row.get(6)?,
        created_at,
        expires_at,
        revoked: revoked_i64 != 0,
    })
}

fn row_to_audit(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEvent> {
    let ts_raw: String = row.get(2)?;
    let eco_str: String = row.get(3)?;
    let outcome_str: String = row.get(7)?;
    let rule_ids_json: String = row.get(8)?;

    let timestamp = parse_dt(&ts_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let ecosystem: Ecosystem = eco_str.parse().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let outcome = parse_outcome(&outcome_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let rule_ids: Vec<String> = serde_json::from_str(&rule_ids_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(AuditEvent {
        seq: row.get(0)?,
        id: row.get(1)?,
        timestamp,
        ecosystem,
        package_name: row.get(4)?,
        version: row.get(5)?,
        action: row.get(6)?,
        outcome,
        rule_ids,
        reason: row.get(9)?,
        actor: row.get(10)?,
        client_ip: row.get(11)?,
        waiver_id: row.get(12)?,
        digest: row.get(13)?,
        prev_hash: row.get(14)?,
        event_hash: row.get(15)?,
    })
}

#[async_trait]
impl MetadataStore for SqliteMetadataStore {
    async fn get_artifact(
        &self,
        ecosystem: Ecosystem,
        path: &str,
    ) -> Result<Option<CachedArtifact>> {
        let eco = ecosystem.as_str().to_string();
        let path = path.to_string();
        self.run_read(move |conn| {
            conn.query_row(
                "SELECT id, ecosystem, package_name, version, path, digest, size, content_type,
                        etag, upstream_url, published_at, license, fetched_at, expires_at,
                        last_accessed_at, hit_count, extra_json
                 FROM artifacts WHERE ecosystem = ?1 AND path = ?2",
                params![eco, path],
                row_to_artifact,
            )
            .optional()
            .map_err(|e| PkgwallError::Metadata(format!("get_artifact failed: {e}")))
        })
        .await
    }

    async fn upsert_artifact(&self, artifact: &CachedArtifact) -> Result<()> {
        let art = artifact.clone();
        self.run_write(move |conn| {
            conn.execute(
                "INSERT INTO artifacts (
                    id, ecosystem, package_name, version, path, digest, size, content_type,
                    etag, upstream_url, published_at, license, fetched_at, expires_at,
                    last_accessed_at, hit_count, extra_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
                ON CONFLICT(ecosystem, path) DO UPDATE SET
                    id = excluded.id,
                    package_name = excluded.package_name,
                    version = excluded.version,
                    digest = excluded.digest,
                    size = excluded.size,
                    content_type = excluded.content_type,
                    etag = excluded.etag,
                    upstream_url = excluded.upstream_url,
                    published_at = excluded.published_at,
                    license = excluded.license,
                    fetched_at = excluded.fetched_at,
                    expires_at = excluded.expires_at,
                    last_accessed_at = excluded.last_accessed_at,
                    hit_count = excluded.hit_count,
                    extra_json = excluded.extra_json",
                params![
                    art.id,
                    art.ecosystem.as_str(),
                    art.package_name,
                    art.version,
                    art.path,
                    art.digest.prefixed(),
                    art.size as i64,
                    art.content_type,
                    art.etag,
                    art.upstream_url,
                    art.published_at.map(|t| t.to_rfc3339()),
                    art.license,
                    art.fetched_at.to_rfc3339(),
                    art.expires_at.map(|t| t.to_rfc3339()),
                    art.last_accessed_at.to_rfc3339(),
                    art.hit_count as i64,
                    art.extra_json,
                ],
            )
            .map_err(|e| PkgwallError::Metadata(format!("upsert_artifact failed: {e}")))?;
            Ok(())
        })
        .await
    }

    async fn record_hit(&self, ecosystem: Ecosystem, path: &str) -> Result<()> {
        let eco = ecosystem.as_str().to_string();
        let path = path.to_string();
        let now = Utc::now().to_rfc3339();
        self.run_write(move |conn| {
            conn.execute(
                "UPDATE artifacts
                 SET hit_count = hit_count + 1, last_accessed_at = ?1
                 WHERE ecosystem = ?2 AND path = ?3",
                params![now, eco, path],
            )
            .map_err(|e| PkgwallError::Metadata(format!("record_hit failed: {e}")))?;
            Ok(())
        })
        .await
    }

    async fn record_hits_batch(
        &self,
        hits: &[(Ecosystem, String, u64, DateTime<Utc>)],
    ) -> Result<()> {
        if hits.is_empty() {
            return Ok(());
        }
        let owned: Vec<(String, String, i64, String)> = hits
            .iter()
            .map(|(eco, path, count, ts)| {
                (
                    eco.as_str().to_string(),
                    path.clone(),
                    (*count).min(i64::MAX as u64) as i64,
                    ts.to_rfc3339(),
                )
            })
            .collect();
        self.run_write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| PkgwallError::Metadata(format!("record_hits_batch tx failed: {e}")))?;
            {
                let mut stmt = tx
                    .prepare(
                        "UPDATE artifacts
                         SET hit_count = hit_count + ?1, last_accessed_at = ?2
                         WHERE ecosystem = ?3 AND path = ?4",
                    )
                    .map_err(|e| {
                        PkgwallError::Metadata(format!("record_hits_batch prepare failed: {e}"))
                    })?;
                for (eco, path, count, ts) in &owned {
                    stmt.execute(params![count, ts, eco, path]).map_err(|e| {
                        PkgwallError::Metadata(format!("record_hits_batch execute failed: {e}"))
                    })?;
                }
            }
            tx.commit().map_err(|e| {
                PkgwallError::Metadata(format!("record_hits_batch commit failed: {e}"))
            })?;
            Ok(())
        })
        .await
    }

    async fn delete_artifact(&self, ecosystem: Ecosystem, path: &str) -> Result<bool> {
        let eco = ecosystem.as_str().to_string();
        let path = path.to_string();
        self.run_write(move |conn| {
            let changed = conn
                .execute(
                    "DELETE FROM artifacts WHERE ecosystem = ?1 AND path = ?2",
                    params![eco, path],
                )
                .map_err(|e| PkgwallError::Metadata(format!("delete_artifact failed: {e}")))?;
            Ok(changed > 0)
        })
        .await
    }

    async fn list_artifacts(
        &self,
        ecosystem: Option<Ecosystem>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<CachedArtifact>> {
        let eco = ecosystem.map(|e| e.as_str().to_string());
        let lim = if limit == usize::MAX {
            -1i64
        } else {
            limit.min(i64::MAX as usize) as i64
        };
        let off = offset.min(i64::MAX as usize) as i64;
        self.run_read(move |conn| {
            let mut items = Vec::new();
            if let Some(eco_str) = eco {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, ecosystem, package_name, version, path, digest, size, content_type,
                                etag, upstream_url, published_at, license, fetched_at, expires_at,
                                last_accessed_at, hit_count, extra_json
                         FROM artifacts WHERE ecosystem = ?1
                         ORDER BY fetched_at DESC, path ASC
                         LIMIT ?2 OFFSET ?3",
                    )
                    .map_err(|e| PkgwallError::Metadata(format!("list_artifacts prepare failed: {e}")))?;
                let rows = stmt
                    .query_map(params![eco_str, lim, off], row_to_artifact)
                    .map_err(|e| PkgwallError::Metadata(format!("list_artifacts query failed: {e}")))?;
                for r in rows {
                    items.push(r.map_err(|e| PkgwallError::Metadata(format!("row error: {e}")))?);
                }
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, ecosystem, package_name, version, path, digest, size, content_type,
                                etag, upstream_url, published_at, license, fetched_at, expires_at,
                                last_accessed_at, hit_count, extra_json
                         FROM artifacts
                         ORDER BY fetched_at DESC, ecosystem ASC, path ASC
                         LIMIT ?1 OFFSET ?2",
                    )
                    .map_err(|e| PkgwallError::Metadata(format!("list_artifacts prepare failed: {e}")))?;
                let rows = stmt
                    .query_map(params![lim, off], row_to_artifact)
                    .map_err(|e| PkgwallError::Metadata(format!("list_artifacts query failed: {e}")))?;
                for r in rows {
                    items.push(r.map_err(|e| PkgwallError::Metadata(format!("row error: {e}")))?);
                }
            }
            Ok(items)
        })
        .await
    }

    async fn list_lru_artifacts(&self, limit: usize) -> Result<Vec<CachedArtifact>> {
        let lim = limit.min(i64::MAX as usize) as i64;
        self.run_read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, ecosystem, package_name, version, path, digest, size, content_type,
                            etag, upstream_url, published_at, license, fetched_at, expires_at,
                            last_accessed_at, hit_count, extra_json
                     FROM artifacts
                     ORDER BY last_accessed_at ASC, hit_count ASC
                     LIMIT ?1",
                )
                .map_err(|e| {
                    PkgwallError::Metadata(format!("list_lru_artifacts prepare failed: {e}"))
                })?;
            let rows = stmt.query_map(params![lim], row_to_artifact).map_err(|e| {
                PkgwallError::Metadata(format!("list_lru_artifacts query failed: {e}"))
            })?;
            let mut items = Vec::new();
            for r in rows {
                items.push(r.map_err(|e| PkgwallError::Metadata(format!("row error: {e}")))?);
            }
            Ok(items)
        })
        .await
    }

    async fn upsert_advisories(&self, advisories: &[AdvisoryRecord]) -> Result<usize> {
        let advs = advisories.to_vec();
        self.run_write(move |conn| {
            let tx = conn
                .transaction()
                .map_err(|e| PkgwallError::Metadata(format!("advisory tx failed: {e}")))?;
            let mut count = 0usize;
            {
                let mut stmt = tx
                    .prepare(
                        "INSERT INTO advisories (
                            id, source, ecosystem, package_name, affected_versions, summary,
                            severity, is_malicious, cvss_score, reference_url, published_at, updated_at
                        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                        ON CONFLICT(id, ecosystem, package_name) DO UPDATE SET
                            source = excluded.source,
                            affected_versions = excluded.affected_versions,
                            summary = excluded.summary,
                            severity = excluded.severity,
                            is_malicious = excluded.is_malicious,
                            cvss_score = excluded.cvss_score,
                            reference_url = excluded.reference_url,
                            published_at = excluded.published_at,
                            updated_at = excluded.updated_at",
                    )
                    .map_err(|e| PkgwallError::Metadata(format!("advisory prepare failed: {e}")))?;

                for adv in &advs {
                    let versions_json = serde_json::to_string(&adv.affected_versions).map_err(|e| {
                        PkgwallError::Metadata(format!("failed serializing affected_versions: {e}"))
                    })?;
                    stmt.execute(params![
                        adv.id,
                        adv.source,
                        adv.ecosystem.as_str(),
                        adv.package_name,
                        versions_json,
                        adv.summary,
                        adv.severity.as_str(),
                        if adv.is_malicious { 1i64 } else { 0i64 },
                        adv.cvss_score.map(|v| v as f64),
                        adv.reference_url,
                        adv.published_at.map(|t| t.to_rfc3339()),
                        adv.updated_at.to_rfc3339(),
                    ])
                    .map_err(|e| PkgwallError::Metadata(format!("advisory upsert failed: {e}")))?;
                    count += 1;
                }
            }
            tx.commit()
                .map_err(|e| PkgwallError::Metadata(format!("advisory tx commit failed: {e}")))?;
            Ok(count)
        })
        .await
    }

    async fn find_advisories(
        &self,
        ecosystem: Ecosystem,
        package_name: &str,
    ) -> Result<Vec<AdvisoryRecord>> {
        let eco = ecosystem.as_str().to_string();
        let pkg = package_name.to_string();
        self.run_read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, source, ecosystem, package_name, affected_versions, summary,
                            severity, is_malicious, cvss_score, reference_url, published_at, updated_at
                     FROM advisories
                     WHERE ecosystem = ?1 AND package_name = ?2",
                )
                .map_err(|e| PkgwallError::Metadata(format!("find_advisories prepare failed: {e}")))?;
            let rows = stmt
                .query_map(params![eco, pkg], row_to_advisory)
                .map_err(|e| PkgwallError::Metadata(format!("find_advisories query failed: {e}")))?;
            let mut items = Vec::new();
            for r in rows {
                items.push(r.map_err(|e| PkgwallError::Metadata(format!("row error: {e}")))?);
            }
            Ok(items)
        })
        .await
    }

    async fn advisory_count(&self) -> Result<u64> {
        self.run_read(|conn| {
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM advisories", [], |row| row.get(0))
                .map_err(|e| PkgwallError::Metadata(format!("advisory_count failed: {e}")))?;
            Ok(count.max(0) as u64)
        })
        .await
    }

    async fn create_waiver(&self, waiver: &WaiverRecord) -> Result<()> {
        let w = waiver.clone();
        self.run_write(move |conn| {
            conn.execute(
                "INSERT INTO waivers (
                    id, ecosystem, package_pattern, version_pattern, rule_id,
                    reason, approved_by, created_at, expires_at, revoked
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    w.id,
                    w.ecosystem.as_str(),
                    w.package_pattern,
                    w.version_pattern,
                    w.rule_id,
                    w.reason,
                    w.approved_by,
                    w.created_at.to_rfc3339(),
                    w.expires_at.to_rfc3339(),
                    if w.revoked { 1i64 } else { 0i64 },
                ],
            )
            .map_err(|e| PkgwallError::Metadata(format!("create_waiver failed: {e}")))?;
            Ok(())
        })
        .await
    }

    async fn list_waivers(&self, include_revoked: bool) -> Result<Vec<WaiverRecord>> {
        self.run_read(move |conn| {
            let sql = if include_revoked {
                "SELECT id, ecosystem, package_pattern, version_pattern, rule_id,
                        reason, approved_by, created_at, expires_at, revoked
                 FROM waivers ORDER BY created_at DESC"
            } else {
                "SELECT id, ecosystem, package_pattern, version_pattern, rule_id,
                        reason, approved_by, created_at, expires_at, revoked
                 FROM waivers WHERE revoked = 0 ORDER BY created_at DESC"
            };
            let mut stmt = conn
                .prepare(sql)
                .map_err(|e| PkgwallError::Metadata(format!("list_waivers prepare failed: {e}")))?;
            let rows = stmt
                .query_map([], row_to_waiver)
                .map_err(|e| PkgwallError::Metadata(format!("list_waivers query failed: {e}")))?;
            let mut items = Vec::new();
            for r in rows {
                items.push(r.map_err(|e| PkgwallError::Metadata(format!("row error: {e}")))?);
            }
            Ok(items)
        })
        .await
    }

    async fn find_matching_waiver(
        &self,
        ecosystem: Ecosystem,
        package_name: &str,
        version: &str,
        rule_id: Option<&str>,
    ) -> Result<Option<WaiverRecord>> {
        let eco = ecosystem.as_str().to_string();
        let pkg = package_name.to_string();
        let ver = version.to_string();
        let rule = rule_id.map(|s| s.to_string());
        let now = Utc::now();

        self.run_read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, ecosystem, package_pattern, version_pattern, rule_id,
                            reason, approved_by, created_at, expires_at, revoked
                     FROM waivers
                     WHERE ecosystem = ?1 AND revoked = 0
                     ORDER BY created_at DESC",
                )
                .map_err(|e| {
                    PkgwallError::Metadata(format!("find_matching_waiver prepare failed: {e}"))
                })?;
            let rows = stmt.query_map(params![eco], row_to_waiver).map_err(|e| {
                PkgwallError::Metadata(format!("find_matching_waiver query failed: {e}"))
            })?;
            for r in rows {
                let w = r.map_err(|e| PkgwallError::Metadata(format!("row error: {e}")))?;
                if w.revoked || w.expires_at <= now {
                    continue;
                }
                let rule_matches = match (&w.rule_id, rule.as_deref()) {
                    (None, _) => true,
                    (Some(wr), Some(req_r)) => wr == req_r,
                    (Some(_), None) => false,
                };
                if rule_matches
                    && glob_match(&w.package_pattern, &pkg)
                    && glob_match(&w.version_pattern, &ver)
                {
                    return Ok(Some(w));
                }
            }
            Ok(None)
        })
        .await
    }

    async fn revoke_waiver(&self, id: &str) -> Result<bool> {
        let id = id.to_string();
        self.run_write(move |conn| {
            let changed = conn
                .execute(
                    "UPDATE waivers SET revoked = 1 WHERE id = ?1 AND revoked = 0",
                    params![id],
                )
                .map_err(|e| PkgwallError::Metadata(format!("revoke_waiver failed: {e}")))?;
            Ok(changed > 0)
        })
        .await
    }

    async fn append_audit_event(&self, event: &AuditEvent) -> Result<i64> {
        let ev = event.clone();
        self.run_write(move |conn| {
            let rule_ids_json = serde_json::to_string(&ev.rule_ids)
                .map_err(|e| PkgwallError::Metadata(format!("failed serializing rule_ids: {e}")))?;
            conn.execute(
                "INSERT INTO audit_events (
                    id, timestamp, ecosystem, package_name, version, action, outcome,
                    rule_ids, reason, actor, client_ip, waiver_id, digest, prev_hash, event_hash
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    ev.id,
                    ev.timestamp.to_rfc3339(),
                    ev.ecosystem.as_str(),
                    ev.package_name,
                    ev.version,
                    ev.action,
                    ev.outcome.as_str(),
                    rule_ids_json,
                    ev.reason,
                    ev.actor,
                    ev.client_ip,
                    ev.waiver_id,
                    ev.digest,
                    ev.prev_hash,
                    ev.event_hash,
                ],
            )
            .map_err(|e| PkgwallError::Metadata(format!("append_audit_event failed: {e}")))?;
            Ok(conn.last_insert_rowid())
        })
        .await
    }

    async fn append_chained_audit_event(&self, mut event: AuditEvent) -> Result<AuditEvent> {
        self.run_write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| PkgwallError::Metadata(format!("audit chain tx failed: {e}")))?;
            let prev: Option<String> = tx
                .query_row(
                    "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| PkgwallError::Metadata(format!("last_audit_hash failed: {e}")))?;
            event.prev_hash = prev
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| AuditEvent::GENESIS_HASH.to_string());
            event.event_hash = event.compute_hash();
            let rule_ids_json = serde_json::to_string(&event.rule_ids)
                .map_err(|e| PkgwallError::Metadata(format!("failed serializing rule_ids: {e}")))?;
            tx.execute(
                "INSERT INTO audit_events (
                    id, timestamp, ecosystem, package_name, version, action, outcome,
                    rule_ids, reason, actor, client_ip, waiver_id, digest, prev_hash, event_hash
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    event.id,
                    event.timestamp.to_rfc3339(),
                    event.ecosystem.as_str(),
                    event.package_name,
                    event.version,
                    event.action,
                    event.outcome.as_str(),
                    rule_ids_json,
                    event.reason,
                    event.actor,
                    event.client_ip,
                    event.waiver_id,
                    event.digest,
                    event.prev_hash,
                    event.event_hash,
                ],
            )
            .map_err(|e| {
                PkgwallError::Metadata(format!("append_chained_audit_event failed: {e}"))
            })?;
            event.seq = tx.last_insert_rowid();
            tx.commit().map_err(|e| {
                PkgwallError::Metadata(format!("append_chained_audit_event commit failed: {e}"))
            })?;
            Ok(event)
        })
        .await
    }

    async fn last_audit_hash(&self) -> Result<String> {
        self.run_read(|conn| {
            let hash: Option<String> = conn
                .query_row(
                    "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| PkgwallError::Metadata(format!("last_audit_hash failed: {e}")))?;
            Ok(hash.unwrap_or_else(|| AuditEvent::GENESIS_HASH.to_string()))
        })
        .await
    }

    async fn query_audit_events(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>> {
        let q = query.clone();
        self.run_read(move |conn| {
            let mut sql = String::from(
                "SELECT seq, id, timestamp, ecosystem, package_name, version, action, outcome,
                        rule_ids, reason, actor, client_ip, waiver_id, digest, prev_hash, event_hash
                 FROM audit_events WHERE 1=1",
            );
            let mut values: Vec<rusqlite::types::Value> = Vec::new();
            if let Some(eco) = q.ecosystem {
                values.push(rusqlite::types::Value::Text(eco.as_str().to_string()));
                sql.push_str(&format!(" AND ecosystem = ?{}", values.len()));
            }
            if let Some(outcome) = q.outcome {
                values.push(rusqlite::types::Value::Text(outcome.as_str().to_string()));
                sql.push_str(&format!(" AND outcome = ?{}", values.len()));
            }
            if let Some(pkg) = q.package_name {
                values.push(rusqlite::types::Value::Text(pkg));
                sql.push_str(&format!(" AND package_name = ?{}", values.len()));
            }
            if let Some(since) = q.since {
                values.push(rusqlite::types::Value::Text(since.to_rfc3339()));
                sql.push_str(&format!(" AND timestamp >= ?{}", values.len()));
            }

            let lim = if q.limit == 0 {
                -1i64
            } else {
                q.limit.min(i64::MAX as usize) as i64
            };
            let off = q.offset.min(i64::MAX as usize) as i64;
            values.push(rusqlite::types::Value::Integer(lim));
            let lim_idx = values.len();
            values.push(rusqlite::types::Value::Integer(off));
            let off_idx = values.len();

            sql.push_str(&format!(
                " ORDER BY seq DESC LIMIT ?{lim_idx} OFFSET ?{off_idx}"
            ));

            let mut stmt = conn.prepare(&sql).map_err(|e| {
                PkgwallError::Metadata(format!("query_audit_events prepare failed: {e}"))
            })?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(values), row_to_audit)
                .map_err(|e| {
                    PkgwallError::Metadata(format!("query_audit_events query failed: {e}"))
                })?;
            let mut items = Vec::new();
            for r in rows {
                items.push(r.map_err(|e| PkgwallError::Metadata(format!("row error: {e}")))?);
            }
            Ok(items)
        })
        .await
    }

    async fn all_audit_events_ordered(&self) -> Result<Vec<AuditEvent>> {
        self.run_read(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, id, timestamp, ecosystem, package_name, version, action, outcome,
                            rule_ids, reason, actor, client_ip, waiver_id, digest, prev_hash, event_hash
                     FROM audit_events ORDER BY seq ASC",
                )
                .map_err(|e| {
                    PkgwallError::Metadata(format!("all_audit_events_ordered prepare failed: {e}"))
                })?;
            let rows = stmt
                .query_map([], row_to_audit)
                .map_err(|e| {
                    PkgwallError::Metadata(format!("all_audit_events_ordered query failed: {e}"))
                })?;
            let mut items = Vec::new();
            for r in rows {
                items.push(r.map_err(|e| PkgwallError::Metadata(format!("row error: {e}")))?);
            }
            Ok(items)
        })
        .await
    }

    async fn list_audit_events_after_seq(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> Result<Vec<AuditEvent>> {
        let lim = limit.min(i64::MAX as usize) as i64;
        self.run_read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, id, timestamp, ecosystem, package_name, version, action, outcome,
                            rule_ids, reason, actor, client_ip, waiver_id, digest, prev_hash, event_hash
                     FROM audit_events
                     WHERE seq > ?1
                     ORDER BY seq ASC
                     LIMIT ?2",
                )
                .map_err(|e| {
                    PkgwallError::Metadata(format!(
                        "list_audit_events_after_seq prepare failed: {e}"
                    ))
                })?;
            let rows = stmt
                .query_map(params![after_seq, lim], row_to_audit)
                .map_err(|e| {
                    PkgwallError::Metadata(format!("list_audit_events_after_seq query failed: {e}"))
                })?;
            let mut items = Vec::new();
            for r in rows {
                items.push(r.map_err(|e| PkgwallError::Metadata(format!("row error: {e}")))?);
            }
            Ok(items)
        })
        .await
    }

    async fn stats(&self) -> Result<CacheStats> {
        self.run_read(|conn| {
            let (total_artifacts, total_bytes, total_blobs): (i64, i64, i64) = conn
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(size), 0), COUNT(DISTINCT digest) FROM artifacts",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .map_err(|e| PkgwallError::Metadata(format!("stats artifacts query failed: {e}")))?;
            let total_advisories: i64 = conn
                .query_row("SELECT COUNT(*) FROM advisories", [], |row| row.get(0))
                .map_err(|e| PkgwallError::Metadata(format!("stats advisories query failed: {e}")))?;
            let total_waivers: i64 = conn
                .query_row("SELECT COUNT(*) FROM waivers", [], |row| row.get(0))
                .map_err(|e| PkgwallError::Metadata(format!("stats waivers query failed: {e}")))?;
            let total_audit_events: i64 = conn
                .query_row("SELECT COUNT(*) FROM audit_events", [], |row| row.get(0))
                .map_err(|e| PkgwallError::Metadata(format!("stats audit query failed: {e}")))?;

            Ok(CacheStats {
                total_blobs: total_blobs.max(0) as u64,
                total_bytes: total_bytes.max(0) as u64,
                total_artifacts: total_artifacts.max(0) as u64,
                total_advisories: total_advisories.max(0) as u64,
                total_waivers: total_waivers.max(0) as u64,
                total_audit_events: total_audit_events.max(0) as u64,
            })
        })
        .await
    }

    async fn health_check(&self) -> Result<()> {
        self.run_read(|conn| {
            conn.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                .map_err(|e| PkgwallError::Metadata(format!("sqlite health check failed: {e}")))?;
            Ok(())
        })
        .await
    }
}
