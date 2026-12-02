use crate::MirrorExportSummary;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use futures_util::StreamExt;
use pkgwall_core::{
    AdvisoryRecord, BlobDigest, BlobStore, CachedArtifact, Ecosystem, MetadataStore, PkgwallError,
    Result,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, warn};

const CHUNK_SIZE: usize = 64 * 1024;
const CHANNEL_CAPACITY: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MirrorManifest {
    version: u32,
    exported_at: DateTime<Utc>,
    artifacts: Vec<CachedArtifact>,
    advisories: Vec<AdvisoryRecord>,
}

enum ExportItem {
    Manifest(Vec<u8>),
    Blob {
        hex: String,
        size: u64,
        rx: mpsc::Receiver<Result<Bytes>>,
    },
}

struct ChannelReader {
    rx: mpsc::Receiver<Result<Bytes>>,
    current: Bytes,
    offset: usize,
    eof: bool,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Result<Bytes>>) -> Self {
        Self {
            rx,
            current: Bytes::new(),
            offset: 0,
            eof: false,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.eof {
            return Ok(0);
        }
        while self.offset >= self.current.len() {
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.current = chunk;
                    self.offset = 0;
                }
                Some(Err(e)) => {
                    return Err(std::io::Error::other(e.to_string()));
                }
                None => {
                    self.eof = true;
                    return Ok(0);
                }
            }
        }
        let avail = &self.current[self.offset..];
        let to_copy = avail.len().min(buf.len());
        buf[..to_copy].copy_from_slice(&avail[..to_copy]);
        self.offset += to_copy;
        Ok(to_copy)
    }
}

/// Exports cached artifacts, advisories, and CAS blobs into a `.tar.gz` air-gapped mirror bundle.
pub async fn export_mirror_bundle(
    storage: &dyn BlobStore,
    metadata: &dyn MetadataStore,
    output_path: &Path,
    ecosystem_filter: Option<Ecosystem>,
) -> Result<MirrorExportSummary> {
    let mut artifacts = Vec::new();
    let mut offset = 0usize;
    let page_size = 1000usize;
    loop {
        let batch = metadata
            .list_artifacts(ecosystem_filter, page_size, offset)
            .await?;
        let count = batch.len();
        artifacts.extend(batch);
        if count < page_size {
            break;
        }
        offset += count;
    }

    let mut seen_pkgs = HashSet::new();
    let mut seen_adv_ids = HashSet::new();
    let mut advisories = Vec::new();
    for art in &artifacts {
        if seen_pkgs.insert((art.ecosystem, art.package_name.clone())) {
            let found = metadata
                .find_advisories(art.ecosystem, &art.package_name)
                .await?;
            for adv in found {
                if seen_adv_ids.insert(adv.id.clone()) {
                    advisories.push(adv);
                }
            }
        }
    }

    let digests: BTreeSet<BlobDigest> = artifacts.iter().map(|a| a.digest.clone()).collect();

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await.map_err(|e| {
                PkgwallError::Storage(format!(
                    "failed creating bundle parent dir {}: {e}",
                    parent.display()
                ))
            })?;
        }
    }

    let manifest = MirrorManifest {
        version: 1,
        exported_at: Utc::now(),
        artifacts: artifacts.clone(),
        advisories: advisories.clone(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| PkgwallError::Storage(format!("failed serializing mirror manifest: {e}")))?;

    let (item_tx, mut item_rx) = mpsc::channel::<ExportItem>(2);
    let out_path = output_path.to_path_buf();

    let writer_handle = tokio::task::spawn_blocking(move || -> Result<()> {
        let file = std::fs::File::create(&out_path).map_err(|e| {
            PkgwallError::Storage(format!(
                "failed creating mirror bundle {}: {e}",
                out_path.display()
            ))
        })?;
        let gz = GzEncoder::new(file, Compression::default());
        let mut tar = tar::Builder::new(gz);

        while let Some(item) = item_rx.blocking_recv() {
            match item {
                ExportItem::Manifest(bytes) => {
                    let mut header = tar::Header::new_gnu();
                    header.set_size(bytes.len() as u64);
                    header.set_mode(0o644);
                    header.set_cksum();
                    tar.append_data(&mut header, "manifest.json", bytes.as_slice())
                        .map_err(|e| {
                            PkgwallError::Storage(format!("failed writing manifest to tar: {e}"))
                        })?;
                }
                ExportItem::Blob { hex, size, rx } => {
                    let mut header = tar::Header::new_gnu();
                    header.set_size(size);
                    header.set_mode(0o644);
                    header.set_cksum();
                    let reader = ChannelReader::new(rx);
                    tar.append_data(&mut header, format!("blobs/{hex}"), reader)
                        .map_err(|e| {
                            PkgwallError::Storage(format!("failed writing blob {hex} to tar: {e}"))
                        })?;
                }
            }
        }

        let gz = tar
            .into_inner()
            .map_err(|e| PkgwallError::Storage(format!("failed finalizing tar archive: {e}")))?;
        let mut file = gz
            .finish()
            .map_err(|e| PkgwallError::Storage(format!("failed finalizing gzip stream: {e}")))?;
        file.flush()
            .map_err(|e| PkgwallError::Storage(format!("failed flushing mirror bundle: {e}")))?;
        Ok(())
    });

    item_tx
        .send(ExportItem::Manifest(manifest_bytes))
        .await
        .map_err(|_| PkgwallError::Storage("mirror bundle writer terminated early".into()))?;

    let mut total_bytes: u64 = 0;
    let mut blob_count: usize = 0;

    for digest in digests {
        let (meta, mut stream) = storage.get_stream(&digest, None).await?;
        let (chunk_tx, chunk_rx) = mpsc::channel::<Result<Bytes>>(CHANNEL_CAPACITY);
        if item_tx
            .send(ExportItem::Blob {
                hex: digest.hex().to_string(),
                size: meta.size,
                rx: chunk_rx,
            })
            .await
            .is_err()
        {
            break;
        }

        while let Some(chunk_res) = stream.next().await {
            if chunk_tx.send(chunk_res).await.is_err() {
                break;
            }
        }
        drop(chunk_tx);
        total_bytes = total_bytes.saturating_add(meta.size);
        blob_count += 1;
    }

    drop(item_tx);
    writer_handle
        .await
        .map_err(|e| PkgwallError::Internal(format!("mirror writer task panicked: {e}")))??;

    Ok(MirrorExportSummary {
        artifacts: artifacts.len(),
        blobs: blob_count,
        total_bytes,
        advisories: advisories.len(),
    })
}

enum ImportCommand {
    Manifest(MirrorManifest),
    Blob {
        digest: BlobDigest,
        rx: mpsc::Receiver<Result<Bytes>>,
        ack: oneshot::Sender<Result<u64>>,
    },
}

/// Imports an air-gapped `.tar.gz` mirror bundle, streaming and SHA-256 verifying every blob.
pub async fn import_mirror_bundle(
    storage: &dyn BlobStore,
    metadata: &dyn MetadataStore,
    bundle_path: &Path,
) -> Result<MirrorExportSummary> {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<ImportCommand>(2);
    let path = bundle_path.to_path_buf();

    let reader_handle = tokio::task::spawn_blocking(move || -> Result<()> {
        let file = std::fs::File::open(&path).map_err(|e| {
            PkgwallError::Storage(format!(
                "failed opening mirror bundle {}: {e}",
                path.display()
            ))
        })?;
        let gz = GzDecoder::new(file);
        let mut archive = tar::Archive::new(gz);
        let entries = archive.entries().map_err(|e| {
            PkgwallError::Storage(format!("failed reading mirror tar entries: {e}"))
        })?;

        let mut buf = vec![0u8; CHUNK_SIZE];
        for entry_res in entries {
            let mut entry = entry_res
                .map_err(|e| PkgwallError::Storage(format!("corrupt mirror tar entry: {e}")))?;
            let entry_path = entry
                .path()
                .map_err(|e| PkgwallError::Storage(format!("invalid tar entry path: {e}")))?
                .to_string_lossy()
                .to_string();

            if entry_path == "manifest.json" {
                let mut raw = Vec::new();
                entry.read_to_end(&mut raw).map_err(|e| {
                    PkgwallError::Storage(format!("failed reading manifest.json: {e}"))
                })?;
                let manifest: MirrorManifest = serde_json::from_slice(&raw).map_err(|e| {
                    PkgwallError::Storage(format!("invalid mirror manifest JSON: {e}"))
                })?;
                cmd_tx
                    .blocking_send(ImportCommand::Manifest(manifest))
                    .map_err(|_| PkgwallError::Storage("import receiver closed".into()))?;
            } else if let Some(hex_part) = entry_path.strip_prefix("blobs/") {
                if hex_part.is_empty() || !entry.header().entry_type().is_file() {
                    continue;
                }
                let digest = BlobDigest::from_hex(hex_part)?;
                let (chunk_tx, chunk_rx) = mpsc::channel::<Result<Bytes>>(CHANNEL_CAPACITY);
                let (ack_tx, ack_rx) = oneshot::channel();
                cmd_tx
                    .blocking_send(ImportCommand::Blob {
                        digest,
                        rx: chunk_rx,
                        ack: ack_tx,
                    })
                    .map_err(|_| PkgwallError::Storage("import receiver closed".into()))?;

                loop {
                    let n = entry.read(&mut buf).map_err(|e| {
                        PkgwallError::Storage(format!(
                            "failed reading blob {hex_part} from bundle: {e}"
                        ))
                    })?;
                    if n == 0 {
                        break;
                    }
                    if chunk_tx
                        .blocking_send(Ok(Bytes::copy_from_slice(&buf[..n])))
                        .is_err()
                    {
                        break;
                    }
                }
                drop(chunk_tx);

                let put_res = ack_rx
                    .blocking_recv()
                    .map_err(|_| PkgwallError::Storage("blob import ack dropped".into()))?;
                put_res?;
            }
        }
        Ok(())
    });

    let mut manifest_opt: Option<MirrorManifest> = None;
    let mut blobs_imported: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut stream_err: Option<PkgwallError> = None;

    while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
            ImportCommand::Manifest(m) => {
                manifest_opt = Some(m);
            }
            ImportCommand::Blob { digest, rx, ack } => {
                let byte_stream = Box::pin(async_stream_from_rx(rx));
                match storage.put_stream(byte_stream, Some(&digest)).await {
                    Ok(meta) => {
                        blobs_imported += 1;
                        total_bytes = total_bytes.saturating_add(meta.size);
                        let _ = ack.send(Ok(meta.size));
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        let _ = ack.send(Err(e));
                        stream_err = Some(PkgwallError::Storage(msg));
                        break;
                    }
                }
            }
        }
    }
    drop(cmd_rx);

    let reader_res = reader_handle
        .await
        .map_err(|e| PkgwallError::Internal(format!("mirror reader task panicked: {e}")))?;

    if let Some(err) = stream_err {
        return Err(err);
    }
    reader_res?;

    let manifest = manifest_opt.ok_or_else(|| {
        PkgwallError::BadRequest("mirror bundle does not contain manifest.json".to_string())
    })?;

    let adv_count = if !manifest.advisories.is_empty() {
        metadata.upsert_advisories(&manifest.advisories).await?
    } else {
        0
    };
    for artifact in &manifest.artifacts {
        metadata.upsert_artifact(artifact).await?;
    }

    Ok(MirrorExportSummary {
        artifacts: manifest.artifacts.len(),
        blobs: blobs_imported,
        total_bytes,
        advisories: adv_count.max(manifest.advisories.len()),
    })
}

fn async_stream_from_rx(
    mut rx: mpsc::Receiver<Result<Bytes>>,
) -> impl futures_util::Stream<Item = Result<Bytes>> + Send + 'static {
    futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
}

/// Evicts least-recently-used artifacts and unreferenced blobs until total storage <= `max_bytes`.
pub async fn enforce_size_limit(
    storage: &dyn BlobStore,
    metadata: &dyn MetadataStore,
    max_bytes: u64,
) -> Result<u64> {
    let mut current = storage.total_bytes().await?;
    if current <= max_bytes {
        return Ok(0);
    }

    // Track blob reference counts so shared CAS blobs are only deleted once no artifact references them.
    let mut ref_counts: HashMap<BlobDigest, usize> = HashMap::new();
    let mut offset = 0usize;
    let page_size = 1000usize;
    loop {
        let batch = metadata.list_artifacts(None, page_size, offset).await?;
        let count = batch.len();
        for art in batch {
            *ref_counts.entry(art.digest).or_insert(0) += 1;
        }
        if count < page_size {
            break;
        }
        offset += count;
    }

    let mut freed: u64 = 0;
    while current > max_bytes {
        let lru_batch = metadata.list_lru_artifacts(64).await?;
        if lru_batch.is_empty() {
            break;
        }
        let mut progressed = false;
        for art in lru_batch {
            if current <= max_bytes {
                break;
            }
            if metadata.delete_artifact(art.ecosystem, &art.path).await? {
                progressed = true;
                let refs = ref_counts.entry(art.digest.clone()).or_insert(1);
                *refs = refs.saturating_sub(1);
                if *refs == 0 && storage.delete(&art.digest).await? {
                    freed = freed.saturating_add(art.size);
                    current = current.saturating_sub(art.size);
                }
            }
        }
        if !progressed {
            break;
        }
    }

    Ok(freed)
}

/// Spawns a periodic background LRU eviction task whenever `max_bytes` is configured.
pub fn spawn_background_eviction(
    storage: Arc<dyn BlobStore>,
    metadata: Arc<dyn MetadataStore>,
    max_bytes: u64,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    let low_watermark = if max_bytes >= 1024 {
        (max_bytes * 9) / 10
    } else {
        max_bytes
    };
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            match storage.total_bytes().await {
                Ok(current) if current > max_bytes => {
                    match enforce_size_limit(storage.as_ref(), metadata.as_ref(), low_watermark)
                        .await
                    {
                        Ok(freed) if freed > 0 => {
                            debug!(
                                freed_bytes = freed,
                                max_bytes, low_watermark, "LRU storage eviction completed"
                            );
                        }
                        Ok(_) => {}
                        Err(e) => {
                            warn!(error = %e, "LRU storage eviction failed");
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    warn!(error = %e, "failed checking storage usage for LRU eviction");
                }
            }
        }
    })
}
