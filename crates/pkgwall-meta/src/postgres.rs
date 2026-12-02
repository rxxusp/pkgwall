use async_trait::async_trait;
use chrono::{DateTime, Utc};
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
use glob_match::glob_match;
use pkgwall_core::{
    AdvisoryRecord, AuditEvent, AuditQuery, BlobDigest, CacheStats, CachedArtifact,
    DecisionOutcome, Ecosystem, MetadataStore, PkgwallError, Result, Severity, WaiverRecord,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream as PgTlsStream};
use tokio_postgres::{NoTls, Row};
use tokio_rustls::TlsConnector;

#[derive(Clone)]
struct RustlsMakeTlsConnect {
    config: Arc<ClientConfig>,
}

struct RustlsTlsConnect {
    connector: TlsConnector,
    domain: ServerName<'static>,
}

struct RustlsPgStream<S>(tokio_rustls::client::TlsStream<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RustlsPgStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RustlsPgStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> PgTlsStream for RustlsPgStream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> TlsConnect<S> for RustlsTlsConnect {
    type Stream = RustlsPgStream<S>;
    type Error = io::Error;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<Self::Stream, Self::Error>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move {
            let tls = self.connector.connect(self.domain, stream).await?;
            Ok(RustlsPgStream(tls))
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> MakeTlsConnect<S>
    for RustlsMakeTlsConnect
{
    type Stream = RustlsPgStream<S>;
    type TlsConnect = RustlsTlsConnect;
    type Error = io::Error;

    fn make_tls_connect(
        &mut self,
        hostname: &str,
    ) -> std::result::Result<Self::TlsConnect, Self::Error> {
        let domain = ServerName::try_from(hostname.to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e}")))?;
        Ok(RustlsTlsConnect {
            connector: TlsConnector::from(Arc::clone(&self.config)),
            domain,
        })
    }
}

fn build_pg_rustls_config(ca_cert_path: Option<&Path>) -> Result<Arc<ClientConfig>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut root_store = RootCertStore::empty();
    if let Some(ca_path) = ca_cert_path {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
            .map_err(|e| {
                PkgwallError::Config(format!(
                    "failed to open postgres CA cert {}: {e}",
                    ca_path.display()
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| {
                PkgwallError::Config(format!(
                    "failed to parse postgres CA cert {}: {e}",
                    ca_path.display()
                ))
            })?;
        for cert in certs {
            root_store.add(cert).map_err(|e| {
                PkgwallError::Config(format!("invalid postgres CA certificate: {e}"))
            })?;
        }
    } else {
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let cfg = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Fleet / HA PostgreSQL metadata store backed by `deadpool-postgres` and `tokio-postgres`.
#[derive(Clone)]
pub struct PostgresMetadataStore {
    pool: Pool,
}

impl PostgresMetadataStore {
    /// Connects to PostgreSQL, initializes connection pool, and runs idempotent schema migrations.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Self> {
        Self::connect_with_options(url, max_connections, false, None).await
    }

    /// Connects to PostgreSQL with optional rustls TLS and custom CA bundle.
    pub async fn connect_with_options(
        url: &str,
        max_connections: u32,
        tls: bool,
        ca_cert_path: Option<&Path>,
    ) -> Result<Self> {
        let pg_cfg: tokio_postgres::Config = url
            .parse()
            .map_err(|e| PkgwallError::Config(format!("invalid postgres URL: {e}")))?;
        let mgr_cfg = ManagerConfig {
            recycling_method: RecyclingMethod::Fast,
        };
        let lower_url = url.to_ascii_lowercase();
        let use_tls = tls
            || ca_cert_path.is_some()
            || lower_url.contains("sslmode=require")
            || lower_url.contains("sslmode=verify-ca")
            || lower_url.contains("sslmode=verify-full");

        let pool = if use_tls {
            let tls_cfg = build_pg_rustls_config(ca_cert_path)?;
            let make_tls = RustlsMakeTlsConnect { config: tls_cfg };
            let mgr = Manager::from_config(pg_cfg, make_tls, mgr_cfg);
            Pool::builder(mgr)
                .max_size(max_connections.max(1) as usize)
                .build()
                .map_err(|e| {
                    PkgwallError::Metadata(format!("failed building postgres pool: {e}"))
                })?
        } else {
            let mgr = Manager::from_config(pg_cfg, NoTls, mgr_cfg);
            Pool::builder(mgr)
                .max_size(max_connections.max(1) as usize)
                .build()
                .map_err(|e| {
                    PkgwallError::Metadata(format!("failed building postgres pool: {e}"))
                })?
        };

        let store = Self { pool };
        store.migrate().await?;
        Ok(store)
    }

    async fn migrate(&self) -> Result<()> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres connect failed: {e}")))?;
        client
            .batch_execute(
                "
                CREATE TABLE IF NOT EXISTS artifacts (
                    id TEXT NOT NULL,
                    ecosystem TEXT NOT NULL,
                    package_name TEXT NOT NULL,
                    version TEXT,
                    path TEXT NOT NULL,
                    digest TEXT NOT NULL,
                    size BIGINT NOT NULL,
                    content_type TEXT NOT NULL,
                    etag TEXT,
                    upstream_url TEXT,
                    published_at TIMESTAMPTZ,
                    license TEXT,
                    fetched_at TIMESTAMPTZ NOT NULL,
                    expires_at TIMESTAMPTZ,
                    last_accessed_at TIMESTAMPTZ NOT NULL,
                    hit_count BIGINT NOT NULL DEFAULT 0,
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
                    affected_versions JSONB NOT NULL,
                    summary TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    is_malicious BOOLEAN NOT NULL DEFAULT FALSE,
                    cvss_score DOUBLE PRECISION,
                    reference_url TEXT,
                    published_at TIMESTAMPTZ,
                    updated_at TIMESTAMPTZ NOT NULL,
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
                    created_at TIMESTAMPTZ NOT NULL,
                    expires_at TIMESTAMPTZ NOT NULL,
                    revoked BOOLEAN NOT NULL DEFAULT FALSE
                );
                CREATE INDEX IF NOT EXISTS idx_waivers_eco ON waivers(ecosystem, revoked, expires_at);

                CREATE TABLE IF NOT EXISTS audit_events (
                    seq BIGSERIAL PRIMARY KEY,
                    id TEXT NOT NULL UNIQUE,
                    timestamp TIMESTAMPTZ NOT NULL,
                    ecosystem TEXT NOT NULL,
                    package_name TEXT NOT NULL,
                    version TEXT,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    rule_ids JSONB NOT NULL,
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
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres migration failed: {e}")))?;
        Ok(())
    }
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
        other => Err(PkgwallError::Metadata(format!("unknown outcome '{other}'"))),
    }
}

fn row_to_artifact(row: &Row) -> Result<CachedArtifact> {
    let eco_str: String = row.get(1);
    let digest_str: String = row.get(5);
    let size_i64: i64 = row.get(6);
    let hit_i64: i64 = row.get(15);
    Ok(CachedArtifact {
        id: row.get(0),
        ecosystem: eco_str.parse()?,
        package_name: row.get(2),
        version: row.get(3),
        path: row.get(4),
        digest: BlobDigest::from_hex(&digest_str)?,
        size: size_i64.max(0) as u64,
        content_type: row.get(7),
        etag: row.get(8),
        upstream_url: row.get(9),
        published_at: row.get(10),
        license: row.get(11),
        fetched_at: row.get(12),
        expires_at: row.get(13),
        last_accessed_at: row.get(14),
        hit_count: hit_i64.max(0) as u64,
        extra_json: row.get(16),
    })
}

fn row_to_advisory(row: &Row) -> Result<AdvisoryRecord> {
    let eco_str: String = row.get(2);
    let versions_val: serde_json::Value = row.get(4);
    let affected_versions: Vec<String> = serde_json::from_value(versions_val)
        .map_err(|e| PkgwallError::Metadata(format!("invalid affected_versions jsonb: {e}")))?;
    let sev_str: String = row.get(6);
    let cvss: Option<f64> = row.get(8);
    Ok(AdvisoryRecord {
        id: row.get(0),
        source: row.get(1),
        ecosystem: eco_str.parse()?,
        package_name: row.get(3),
        affected_versions,
        summary: row.get(5),
        severity: parse_severity(&sev_str)?,
        is_malicious: row.get(7),
        cvss_score: cvss.map(|v| v as f32),
        reference_url: row.get(9),
        published_at: row.get(10),
        updated_at: row.get(11),
    })
}

fn row_to_waiver(row: &Row) -> Result<WaiverRecord> {
    let eco_str: String = row.get(1);
    Ok(WaiverRecord {
        id: row.get(0),
        ecosystem: eco_str.parse()?,
        package_pattern: row.get(2),
        version_pattern: row.get(3),
        rule_id: row.get(4),
        reason: row.get(5),
        approved_by: row.get(6),
        created_at: row.get(7),
        expires_at: row.get(8),
        revoked: row.get(9),
    })
}

fn row_to_audit(row: &Row) -> Result<AuditEvent> {
    let eco_str: String = row.get(3);
    let outcome_str: String = row.get(7);
    let rule_ids_val: serde_json::Value = row.get(8);
    let rule_ids: Vec<String> = serde_json::from_value(rule_ids_val)
        .map_err(|e| PkgwallError::Metadata(format!("invalid rule_ids jsonb: {e}")))?;
    Ok(AuditEvent {
        seq: row.get(0),
        id: row.get(1),
        timestamp: row.get(2),
        ecosystem: eco_str.parse()?,
        package_name: row.get(4),
        version: row.get(5),
        action: row.get(6),
        outcome: parse_outcome(&outcome_str)?,
        rule_ids,
        reason: row.get(9),
        actor: row.get(10),
        client_ip: row.get(11),
        waiver_id: row.get(12),
        digest: row.get(13),
        prev_hash: row.get(14),
        event_hash: row.get(15),
    })
}

#[async_trait]
impl MetadataStore for PostgresMetadataStore {
    async fn get_artifact(
        &self,
        ecosystem: Ecosystem,
        path: &str,
    ) -> Result<Option<CachedArtifact>> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let row = client
            .query_opt(
                "SELECT id, ecosystem, package_name, version, path, digest, size, content_type,
                        etag, upstream_url, published_at, license, fetched_at, expires_at,
                        last_accessed_at, hit_count, extra_json
                 FROM artifacts WHERE ecosystem = $1 AND path = $2",
                &[&ecosystem.as_str(), &path],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("get_artifact failed: {e}")))?;
        row.as_ref().map(row_to_artifact).transpose()
    }

    async fn upsert_artifact(&self, artifact: &CachedArtifact) -> Result<()> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let size_i64 = artifact.size as i64;
        let hit_i64 = artifact.hit_count as i64;
        let digest_str = artifact.digest.prefixed();
        client
            .execute(
                "INSERT INTO artifacts (
                    id, ecosystem, package_name, version, path, digest, size, content_type,
                    etag, upstream_url, published_at, license, fetched_at, expires_at,
                    last_accessed_at, hit_count, extra_json
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
                ON CONFLICT(ecosystem, path) DO UPDATE SET
                    id = EXCLUDED.id,
                    package_name = EXCLUDED.package_name,
                    version = EXCLUDED.version,
                    digest = EXCLUDED.digest,
                    size = EXCLUDED.size,
                    content_type = EXCLUDED.content_type,
                    etag = EXCLUDED.etag,
                    upstream_url = EXCLUDED.upstream_url,
                    published_at = EXCLUDED.published_at,
                    license = EXCLUDED.license,
                    fetched_at = EXCLUDED.fetched_at,
                    expires_at = EXCLUDED.expires_at,
                    last_accessed_at = EXCLUDED.last_accessed_at,
                    hit_count = EXCLUDED.hit_count,
                    extra_json = EXCLUDED.extra_json",
                &[
                    &artifact.id,
                    &artifact.ecosystem.as_str(),
                    &artifact.package_name,
                    &artifact.version,
                    &artifact.path,
                    &digest_str,
                    &size_i64,
                    &artifact.content_type,
                    &artifact.etag,
                    &artifact.upstream_url,
                    &artifact.published_at,
                    &artifact.license,
                    &artifact.fetched_at,
                    &artifact.expires_at,
                    &artifact.last_accessed_at,
                    &hit_i64,
                    &artifact.extra_json,
                ],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("upsert_artifact failed: {e}")))?;
        Ok(())
    }

    async fn record_hit(&self, ecosystem: Ecosystem, path: &str) -> Result<()> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let now = Utc::now();
        client
            .execute(
                "UPDATE artifacts
                 SET hit_count = hit_count + 1, last_accessed_at = $1
                 WHERE ecosystem = $2 AND path = $3",
                &[&now, &ecosystem.as_str(), &path],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("record_hit failed: {e}")))?;
        Ok(())
    }

    async fn record_hits_batch(
        &self,
        hits: &[(Ecosystem, String, u64, DateTime<Utc>)],
    ) -> Result<()> {
        if hits.is_empty() {
            return Ok(());
        }
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("record_hits_batch tx failed: {e}")))?;
        let stmt = tx
            .prepare(
                "UPDATE artifacts
                 SET hit_count = hit_count + $1, last_accessed_at = $2
                 WHERE ecosystem = $3 AND path = $4",
            )
            .await
            .map_err(|e| {
                PkgwallError::Metadata(format!("record_hits_batch prepare failed: {e}"))
            })?;
        for (eco, path, count, ts) in hits {
            let count_i64 = (*count).min(i64::MAX as u64) as i64;
            tx.execute(&stmt, &[&count_i64, ts, &eco.as_str(), path])
                .await
                .map_err(|e| {
                    PkgwallError::Metadata(format!("record_hits_batch execute failed: {e}"))
                })?;
        }
        tx.commit()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("record_hits_batch commit failed: {e}")))?;
        Ok(())
    }

    async fn delete_artifact(&self, ecosystem: Ecosystem, path: &str) -> Result<bool> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let changed = client
            .execute(
                "DELETE FROM artifacts WHERE ecosystem = $1 AND path = $2",
                &[&ecosystem.as_str(), &path],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("delete_artifact failed: {e}")))?;
        Ok(changed > 0)
    }

    async fn list_artifacts(
        &self,
        ecosystem: Option<Ecosystem>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<CachedArtifact>> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let lim: Option<i64> = if limit == usize::MAX {
            None
        } else {
            Some(limit.min(i64::MAX as usize) as i64)
        };
        let off = offset.min(i64::MAX as usize) as i64;
        let rows = if let Some(eco) = ecosystem {
            client
                .query(
                    "SELECT id, ecosystem, package_name, version, path, digest, size, content_type,
                            etag, upstream_url, published_at, license, fetched_at, expires_at,
                            last_accessed_at, hit_count, extra_json
                     FROM artifacts WHERE ecosystem = $1
                     ORDER BY fetched_at DESC, path ASC
                     LIMIT $2 OFFSET $3",
                    &[&eco.as_str(), &lim, &off],
                )
                .await
        } else {
            client
                .query(
                    "SELECT id, ecosystem, package_name, version, path, digest, size, content_type,
                            etag, upstream_url, published_at, license, fetched_at, expires_at,
                            last_accessed_at, hit_count, extra_json
                     FROM artifacts
                     ORDER BY fetched_at DESC, ecosystem ASC, path ASC
                     LIMIT $1 OFFSET $2",
                    &[&lim, &off],
                )
                .await
        }
        .map_err(|e| PkgwallError::Metadata(format!("list_artifacts failed: {e}")))?;
        rows.iter().map(row_to_artifact).collect()
    }

    async fn list_lru_artifacts(&self, limit: usize) -> Result<Vec<CachedArtifact>> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let lim = limit.min(i64::MAX as usize) as i64;
        let rows = client
            .query(
                "SELECT id, ecosystem, package_name, version, path, digest, size, content_type,
                        etag, upstream_url, published_at, license, fetched_at, expires_at,
                        last_accessed_at, hit_count, extra_json
                 FROM artifacts
                 ORDER BY last_accessed_at ASC, hit_count ASC
                 LIMIT $1",
                &[&lim],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("list_lru_artifacts failed: {e}")))?;
        rows.iter().map(row_to_artifact).collect()
    }

    async fn upsert_advisories(&self, advisories: &[AdvisoryRecord]) -> Result<usize> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres tx failed: {e}")))?;
        let stmt = tx
            .prepare(
                "INSERT INTO advisories (
                    id, source, ecosystem, package_name, affected_versions, summary,
                    severity, is_malicious, cvss_score, reference_url, published_at, updated_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                ON CONFLICT(id, ecosystem, package_name) DO UPDATE SET
                    source = EXCLUDED.source,
                    affected_versions = EXCLUDED.affected_versions,
                    summary = EXCLUDED.summary,
                    severity = EXCLUDED.severity,
                    is_malicious = EXCLUDED.is_malicious,
                    cvss_score = EXCLUDED.cvss_score,
                    reference_url = EXCLUDED.reference_url,
                    published_at = EXCLUDED.published_at,
                    updated_at = EXCLUDED.updated_at",
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("advisory prepare failed: {e}")))?;

        let mut count = 0usize;
        for adv in advisories {
            let versions_json = serde_json::to_value(&adv.affected_versions).map_err(|e| {
                PkgwallError::Metadata(format!("failed serializing affected_versions: {e}"))
            })?;
            let cvss = adv.cvss_score.map(|v| v as f64);
            tx.execute(
                &stmt,
                &[
                    &adv.id,
                    &adv.source,
                    &adv.ecosystem.as_str(),
                    &adv.package_name,
                    &versions_json,
                    &adv.summary,
                    &adv.severity.as_str(),
                    &adv.is_malicious,
                    &cvss,
                    &adv.reference_url,
                    &adv.published_at,
                    &adv.updated_at,
                ],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("advisory upsert failed: {e}")))?;
            count += 1;
        }
        tx.commit()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("advisory tx commit failed: {e}")))?;
        Ok(count)
    }

    async fn find_advisories(
        &self,
        ecosystem: Ecosystem,
        package_name: &str,
    ) -> Result<Vec<AdvisoryRecord>> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let rows = client
            .query(
                "SELECT id, source, ecosystem, package_name, affected_versions, summary,
                        severity, is_malicious, cvss_score, reference_url, published_at, updated_at
                 FROM advisories
                 WHERE ecosystem = $1 AND package_name = $2",
                &[&ecosystem.as_str(), &package_name],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("find_advisories failed: {e}")))?;
        rows.iter().map(row_to_advisory).collect()
    }

    async fn advisory_count(&self) -> Result<u64> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let row = client
            .query_one("SELECT COUNT(*) FROM advisories", &[])
            .await
            .map_err(|e| PkgwallError::Metadata(format!("advisory_count failed: {e}")))?;
        let count: i64 = row.get(0);
        Ok(count.max(0) as u64)
    }

    async fn create_waiver(&self, waiver: &WaiverRecord) -> Result<()> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        client
            .execute(
                "INSERT INTO waivers (
                    id, ecosystem, package_pattern, version_pattern, rule_id,
                    reason, approved_by, created_at, expires_at, revoked
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                &[
                    &waiver.id,
                    &waiver.ecosystem.as_str(),
                    &waiver.package_pattern,
                    &waiver.version_pattern,
                    &waiver.rule_id,
                    &waiver.reason,
                    &waiver.approved_by,
                    &waiver.created_at,
                    &waiver.expires_at,
                    &waiver.revoked,
                ],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("create_waiver failed: {e}")))?;
        Ok(())
    }

    async fn list_waivers(&self, include_revoked: bool) -> Result<Vec<WaiverRecord>> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let sql = if include_revoked {
            "SELECT id, ecosystem, package_pattern, version_pattern, rule_id,
                    reason, approved_by, created_at, expires_at, revoked
             FROM waivers ORDER BY created_at DESC"
        } else {
            "SELECT id, ecosystem, package_pattern, version_pattern, rule_id,
                    reason, approved_by, created_at, expires_at, revoked
             FROM waivers WHERE revoked = FALSE ORDER BY created_at DESC"
        };
        let rows = client
            .query(sql, &[])
            .await
            .map_err(|e| PkgwallError::Metadata(format!("list_waivers failed: {e}")))?;
        rows.iter().map(row_to_waiver).collect()
    }

    async fn find_matching_waiver(
        &self,
        ecosystem: Ecosystem,
        package_name: &str,
        version: &str,
        rule_id: Option<&str>,
    ) -> Result<Option<WaiverRecord>> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let now = Utc::now();
        let rows = client
            .query(
                "SELECT id, ecosystem, package_pattern, version_pattern, rule_id,
                        reason, approved_by, created_at, expires_at, revoked
                 FROM waivers
                 WHERE ecosystem = $1 AND revoked = FALSE AND expires_at > $2
                 ORDER BY created_at DESC",
                &[&ecosystem.as_str(), &now],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("find_matching_waiver failed: {e}")))?;
        for row in &rows {
            let w = row_to_waiver(row)?;
            let rule_matches = match (&w.rule_id, rule_id) {
                (None, _) => true,
                (Some(wr), Some(r)) => wr == r,
                (Some(_), None) => false,
            };
            if rule_matches
                && glob_match(&w.package_pattern, package_name)
                && glob_match(&w.version_pattern, version)
            {
                return Ok(Some(w));
            }
        }
        Ok(None)
    }

    async fn revoke_waiver(&self, id: &str) -> Result<bool> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let changed = client
            .execute(
                "UPDATE waivers SET revoked = TRUE WHERE id = $1 AND revoked = FALSE",
                &[&id],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("revoke_waiver failed: {e}")))?;
        Ok(changed > 0)
    }

    async fn append_audit_event(&self, event: &AuditEvent) -> Result<i64> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let rule_ids_val = serde_json::to_value(&event.rule_ids)
            .map_err(|e| PkgwallError::Metadata(format!("failed serializing rule_ids: {e}")))?;
        let row = client
            .query_one(
                "INSERT INTO audit_events (
                    id, timestamp, ecosystem, package_name, version, action, outcome,
                    rule_ids, reason, actor, client_ip, waiver_id, digest, prev_hash, event_hash
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
                RETURNING seq",
                &[
                    &event.id,
                    &event.timestamp,
                    &event.ecosystem.as_str(),
                    &event.package_name,
                    &event.version,
                    &event.action,
                    &event.outcome.as_str(),
                    &rule_ids_val,
                    &event.reason,
                    &event.actor,
                    &event.client_ip,
                    &event.waiver_id,
                    &event.digest,
                    &event.prev_hash,
                    &event.event_hash,
                ],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("append_audit_event failed: {e}")))?;
        Ok(row.get(0))
    }

    async fn append_chained_audit_event(&self, mut event: AuditEvent) -> Result<AuditEvent> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("audit chain tx failed: {e}")))?;
        tx.batch_execute("LOCK TABLE audit_events IN EXCLUSIVE MODE")
            .await
            .map_err(|e| PkgwallError::Metadata(format!("audit chain lock failed: {e}")))?;
        let prev_row = tx
            .query_opt(
                "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
                &[],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("last_audit_hash failed: {e}")))?;
        event.prev_hash = prev_row
            .map(|r| r.get::<_, String>(0))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| AuditEvent::GENESIS_HASH.to_string());
        event.event_hash = event.compute_hash();
        let rule_ids_val = serde_json::to_value(&event.rule_ids)
            .map_err(|e| PkgwallError::Metadata(format!("failed serializing rule_ids: {e}")))?;
        let row = tx
            .query_one(
                "INSERT INTO audit_events (
                    id, timestamp, ecosystem, package_name, version, action, outcome,
                    rule_ids, reason, actor, client_ip, waiver_id, digest, prev_hash, event_hash
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
                RETURNING seq",
                &[
                    &event.id,
                    &event.timestamp,
                    &event.ecosystem.as_str(),
                    &event.package_name,
                    &event.version,
                    &event.action,
                    &event.outcome.as_str(),
                    &rule_ids_val,
                    &event.reason,
                    &event.actor,
                    &event.client_ip,
                    &event.waiver_id,
                    &event.digest,
                    &event.prev_hash,
                    &event.event_hash,
                ],
            )
            .await
            .map_err(|e| {
                PkgwallError::Metadata(format!("append_chained_audit_event failed: {e}"))
            })?;
        event.seq = row.get(0);
        tx.commit().await.map_err(|e| {
            PkgwallError::Metadata(format!("append_chained_audit_event commit failed: {e}"))
        })?;
        Ok(event)
    }

    async fn last_audit_hash(&self) -> Result<String> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let row = client
            .query_opt(
                "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
                &[],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("last_audit_hash failed: {e}")))?;
        Ok(row
            .map(|r| r.get::<_, String>(0))
            .unwrap_or_else(|| AuditEvent::GENESIS_HASH.to_string()))
    }

    async fn query_audit_events(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;

        let mut sql = String::from(
            "SELECT seq, id, timestamp, ecosystem, package_name, version, action, outcome,
                    rule_ids, reason, actor, client_ip, waiver_id, digest, prev_hash, event_hash
             FROM audit_events WHERE TRUE",
        );

        enum PgParam {
            Text(String),
            Ts(DateTime<Utc>),
            OptI64(Option<i64>),
            I64(i64),
        }

        let mut owned_params: Vec<PgParam> = Vec::new();
        if let Some(eco) = query.ecosystem {
            owned_params.push(PgParam::Text(eco.as_str().to_string()));
            sql.push_str(&format!(" AND ecosystem = ${}", owned_params.len()));
        }
        if let Some(outcome) = query.outcome {
            owned_params.push(PgParam::Text(outcome.as_str().to_string()));
            sql.push_str(&format!(" AND outcome = ${}", owned_params.len()));
        }
        if let Some(ref pkg) = query.package_name {
            owned_params.push(PgParam::Text(pkg.clone()));
            sql.push_str(&format!(" AND package_name = ${}", owned_params.len()));
        }
        if let Some(since) = query.since {
            owned_params.push(PgParam::Ts(since));
            sql.push_str(&format!(" AND timestamp >= ${}", owned_params.len()));
        }

        let lim: Option<i64> = if query.limit == 0 {
            None
        } else {
            Some(query.limit.min(i64::MAX as usize) as i64)
        };
        let off = query.offset.min(i64::MAX as usize) as i64;
        owned_params.push(PgParam::OptI64(lim));
        let lim_idx = owned_params.len();
        owned_params.push(PgParam::I64(off));
        let off_idx = owned_params.len();

        sql.push_str(&format!(
            " ORDER BY seq DESC LIMIT ${lim_idx} OFFSET ${off_idx}"
        ));

        let params_refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = owned_params
            .iter()
            .map(|p| match p {
                PgParam::Text(s) => s as &(dyn tokio_postgres::types::ToSql + Sync),
                PgParam::Ts(t) => t as &(dyn tokio_postgres::types::ToSql + Sync),
                PgParam::OptI64(v) => v as &(dyn tokio_postgres::types::ToSql + Sync),
                PgParam::I64(v) => v as &(dyn tokio_postgres::types::ToSql + Sync),
            })
            .collect();

        let rows = client
            .query(&sql, &params_refs)
            .await
            .map_err(|e| PkgwallError::Metadata(format!("query_audit_events failed: {e}")))?;
        rows.iter().map(row_to_audit).collect()
    }

    async fn all_audit_events_ordered(&self) -> Result<Vec<AuditEvent>> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let rows = client
            .query(
                "SELECT seq, id, timestamp, ecosystem, package_name, version, action, outcome,
                        rule_ids, reason, actor, client_ip, waiver_id, digest, prev_hash, event_hash
                 FROM audit_events ORDER BY seq ASC",
                &[],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("all_audit_events_ordered failed: {e}")))?;
        rows.iter().map(row_to_audit).collect()
    }

    async fn list_audit_events_after_seq(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> Result<Vec<AuditEvent>> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let lim = limit.min(i64::MAX as usize) as i64;
        let rows = client
            .query(
                "SELECT seq, id, timestamp, ecosystem, package_name, version, action, outcome,
                        rule_ids, reason, actor, client_ip, waiver_id, digest, prev_hash, event_hash
                 FROM audit_events
                 WHERE seq > $1
                 ORDER BY seq ASC
                 LIMIT $2",
                &[&after_seq, &lim],
            )
            .await
            .map_err(|e| {
                PkgwallError::Metadata(format!("list_audit_events_after_seq failed: {e}"))
            })?;
        rows.iter().map(row_to_audit).collect()
    }

    async fn stats(&self) -> Result<CacheStats> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        let row_art = client
            .query_one(
                "SELECT COUNT(*), COALESCE(SUM(size), 0)::BIGINT, COUNT(DISTINCT digest) FROM artifacts",
                &[],
            )
            .await
            .map_err(|e| PkgwallError::Metadata(format!("stats artifacts failed: {e}")))?;
        let total_artifacts: i64 = row_art.get(0);
        let total_bytes: i64 = row_art.get(1);
        let total_blobs: i64 = row_art.get(2);

        let total_advisories: i64 = client
            .query_one("SELECT COUNT(*) FROM advisories", &[])
            .await
            .map_err(|e| PkgwallError::Metadata(format!("stats advisories failed: {e}")))?
            .get(0);
        let total_waivers: i64 = client
            .query_one("SELECT COUNT(*) FROM waivers", &[])
            .await
            .map_err(|e| PkgwallError::Metadata(format!("stats waivers failed: {e}")))?
            .get(0);
        let total_audit_events: i64 = client
            .query_one("SELECT COUNT(*) FROM audit_events", &[])
            .await
            .map_err(|e| PkgwallError::Metadata(format!("stats audit failed: {e}")))?
            .get(0);

        Ok(CacheStats {
            total_blobs: total_blobs.max(0) as u64,
            total_bytes: total_bytes.max(0) as u64,
            total_artifacts: total_artifacts.max(0) as u64,
            total_advisories: total_advisories.max(0) as u64,
            total_waivers: total_waivers.max(0) as u64,
            total_audit_events: total_audit_events.max(0) as u64,
        })
    }

    async fn health_check(&self) -> Result<()> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres pool error: {e}")))?;
        client
            .query_one("SELECT 1", &[])
            .await
            .map_err(|e| PkgwallError::Metadata(format!("postgres health check failed: {e}")))?;
        Ok(())
    }
}
