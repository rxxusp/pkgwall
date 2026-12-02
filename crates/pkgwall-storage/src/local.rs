use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use futures_util::StreamExt;
use md5::Md5;
use pkgwall_core::{
    BlobDigest, BlobMeta, BlobStore, ByteRange, ByteStream, PkgwallError, Result, StagedHashes,
};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::RwLock;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

const CHUNK_SIZE: usize = 64 * 1024;

/// Content-addressable local filesystem blob store with strictly streaming 64 KiB I/O.
#[derive(Debug, Clone)]
pub struct LocalBlobStore {
    root: PathBuf,
    tmp_dir: PathBuf,
    max_size_bytes: Option<u64>,
    cached_bytes: Arc<RwLock<Option<u64>>>,
}

impl LocalBlobStore {
    /// Opens (or initializes) a local CAS directory at `root`.
    pub fn open(root: impl AsRef<Path>, max_size_bytes: Option<u64>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        let cas_dir = root.join("sha256");
        let tmp_dir = root.join("tmp");
        std::fs::create_dir_all(&cas_dir).map_err(|e| {
            PkgwallError::Storage(format!(
                "failed to create CAS directory {}: {e}",
                cas_dir.display()
            ))
        })?;
        std::fs::create_dir_all(&tmp_dir).map_err(|e| {
            PkgwallError::Storage(format!(
                "failed to create temp directory {}: {e}",
                tmp_dir.display()
            ))
        })?;
        Ok(Self {
            root,
            tmp_dir,
            max_size_bytes,
            cached_bytes: Arc::new(RwLock::new(None)),
        })
    }

    async fn adjust_cached_bytes_add(&self, delta: u64) {
        let mut guard = self.cached_bytes.write().await;
        if let Some(ref mut total) = *guard {
            *total = total.saturating_add(delta);
        }
    }

    async fn adjust_cached_bytes_sub(&self, delta: u64) {
        let mut guard = self.cached_bytes.write().await;
        if let Some(ref mut total) = *guard {
            *total = total.saturating_sub(delta);
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn max_size_bytes(&self) -> Option<u64> {
        self.max_size_bytes
    }

    fn blob_path(&self, digest: &BlobDigest) -> PathBuf {
        let (aa, bb) = digest.shard_prefix();
        self.root
            .join("sha256")
            .join(aa)
            .join(bb)
            .join(digest.hex())
    }

    fn meta_path(&self, digest: &BlobDigest) -> PathBuf {
        let (aa, bb) = digest.shard_prefix();
        self.root
            .join("sha256")
            .join(aa)
            .join(bb)
            .join(format!("{}.meta.json", digest.hex()))
    }

    async fn read_meta_or_stat(&self, digest: &BlobDigest) -> Result<Option<BlobMeta>> {
        let bpath = self.blob_path(digest);
        let bmeta = match tokio::fs::metadata(&bpath).await {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(PkgwallError::Storage(format!(
                    "failed to stat blob {}: {e}",
                    bpath.display()
                )));
            }
        };

        let mpath = self.meta_path(digest);
        match tokio::fs::read(&mpath).await {
            Ok(bytes) => {
                let parsed: BlobMeta = serde_json::from_slice(&bytes).map_err(|e| {
                    PkgwallError::Storage(format!("corrupt blob metadata {}: {e}", mpath.display()))
                })?;
                Ok(Some(parsed))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let created_at = bmeta
                    .created()
                    .or_else(|_| bmeta.modified())
                    .map(chrono::DateTime::<Utc>::from)
                    .unwrap_or_else(|_| Utc::now());
                Ok(Some(BlobMeta {
                    digest: digest.clone(),
                    size: bmeta.len(),
                    sha1: None,
                    md5: None,
                    sha512: None,
                    created_at,
                }))
            }
            Err(e) => Err(PkgwallError::Storage(format!(
                "failed to read blob metadata {}: {e}",
                mpath.display()
            ))),
        }
    }

    async fn write_meta_atomic(&self, meta: &BlobMeta) -> Result<()> {
        let mpath = self.meta_path(&meta.digest);
        if let Some(parent) = mpath.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|e| {
                PkgwallError::Storage(format!(
                    "failed to create CAS shard dir {}: {e}",
                    parent.display()
                ))
            })?;
        }
        let tmp_meta = self.tmp_dir.join(format!("meta-{}.json", Uuid::new_v4()));
        let json = serde_json::to_vec(meta)
            .map_err(|e| PkgwallError::Storage(format!("failed to serialize blob meta: {e}")))?;
        tokio::fs::write(&tmp_meta, &json).await.map_err(|e| {
            PkgwallError::Storage(format!(
                "failed to write temp metadata {}: {e}",
                tmp_meta.display()
            ))
        })?;
        if let Err(e) = tokio::fs::rename(&tmp_meta, &mpath).await {
            let _ = tokio::fs::remove_file(&tmp_meta).await;
            return Err(PkgwallError::Storage(format!(
                "failed to rename metadata to {}: {e}",
                mpath.display()
            )));
        }
        Ok(())
    }

    async fn move_into_cas(&self, src_path: &Path, dst_path: &Path) -> Result<()> {
        if let Some(parent) = dst_path.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|e| {
                PkgwallError::Storage(format!(
                    "failed to create CAS shard dir {}: {e}",
                    parent.display()
                ))
            })?;
        }

        match tokio::fs::rename(src_path, dst_path).await {
            Ok(()) => Ok(()),
            Err(e) if is_cross_device(&e) => {
                // Cross-filesystem fallback: stream-copy into tmp_dir on the target filesystem,
                // then atomically rename into CAS and unlink source.
                let staging = self.tmp_dir.join(format!("xdev-{}.part", Uuid::new_v4()));
                let copy_res = stream_copy_file(src_path, &staging).await;
                if let Err(err) = copy_res {
                    let _ = tokio::fs::remove_file(&staging).await;
                    return Err(err);
                }
                if let Err(rename_err) = tokio::fs::rename(&staging, dst_path).await {
                    let _ = tokio::fs::remove_file(&staging).await;
                    return Err(PkgwallError::Storage(format!(
                        "failed to rename staged blob into {}: {rename_err}",
                        dst_path.display()
                    )));
                }
                let _ = tokio::fs::remove_file(src_path).await;
                Ok(())
            }
            Err(e) => Err(PkgwallError::Storage(format!(
                "failed to move blob {} into {}: {e}",
                src_path.display(),
                dst_path.display()
            ))),
        }
    }
}

fn is_cross_device(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    if err.raw_os_error() == Some(18) {
        return true;
    }
    err.kind() == std::io::ErrorKind::CrossesDevices
}

async fn stream_copy_file(src: &Path, dst: &Path) -> Result<()> {
    let mut reader = tokio::fs::File::open(src).await.map_err(|e| {
        PkgwallError::Storage(format!("failed to open source {}: {e}", src.display()))
    })?;
    let mut writer = tokio::fs::File::create(dst).await.map_err(|e| {
        PkgwallError::Storage(format!("failed to create dest {}: {e}", dst.display()))
    })?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = reader
            .read(&mut buf)
            .await
            .map_err(|e| PkgwallError::Storage(format!("failed reading {}: {e}", src.display())))?;
        if n == 0 {
            break;
        }
        writer
            .write_all(&buf[..n])
            .await
            .map_err(|e| PkgwallError::Storage(format!("failed writing {}: {e}", dst.display())))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| PkgwallError::Storage(format!("failed flushing {}: {e}", dst.display())))?;
    Ok(())
}

#[async_trait]
impl BlobStore for LocalBlobStore {
    async fn exists(&self, digest: &BlobDigest) -> Result<bool> {
        tokio::fs::try_exists(self.blob_path(digest))
            .await
            .map_err(|e| PkgwallError::Storage(format!("failed checking blob existence: {e}")))
    }

    async fn head(&self, digest: &BlobDigest) -> Result<Option<BlobMeta>> {
        self.read_meta_or_stat(digest).await
    }

    async fn get_stream(
        &self,
        digest: &BlobDigest,
        range: Option<ByteRange>,
    ) -> Result<(BlobMeta, ByteStream)> {
        let meta = self
            .read_meta_or_stat(digest)
            .await?
            .ok_or_else(|| PkgwallError::NotFound(format!("blob {} not found", digest)))?;

        let bpath = self.blob_path(digest);
        let mut file = tokio::fs::File::open(&bpath).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                PkgwallError::NotFound(format!("blob {} not found", digest))
            } else {
                PkgwallError::Storage(format!("failed opening blob {}: {e}", bpath.display()))
            }
        })?;

        let stream: ByteStream = if let Some(r) = range {
            let (start, _end, len) = r.resolve(meta.size)?;
            file.seek(SeekFrom::Start(start)).await.map_err(|e| {
                PkgwallError::Storage(format!("failed seeking blob {}: {e}", bpath.display()))
            })?;
            let limited = file.take(len);
            let rs = ReaderStream::with_capacity(limited, CHUNK_SIZE);
            Box::pin(rs.map(|res| {
                res.map_err(|e| PkgwallError::Storage(format!("stream read error: {e}")))
            }))
        } else {
            let rs = ReaderStream::with_capacity(file, CHUNK_SIZE);
            Box::pin(rs.map(|res| {
                res.map_err(|e| PkgwallError::Storage(format!("stream read error: {e}")))
            }))
        };

        Ok((meta, stream))
    }

    async fn put_stream(
        &self,
        mut stream: ByteStream,
        expected_digest: Option<&BlobDigest>,
    ) -> Result<BlobMeta> {
        let tmp_path = self.tmp_dir.join(format!("put-{}.part", Uuid::new_v4()));
        let mut file = tokio::fs::File::create(&tmp_path).await.map_err(|e| {
            PkgwallError::Storage(format!(
                "failed creating temp file {}: {e}",
                tmp_path.display()
            ))
        })?;

        let mut h_sha256 = Sha256::new();
        let mut h_sha1 = Sha1::new();
        let mut h_md5 = Md5::new();
        let mut h_sha512 = Sha512::new();
        let mut size: u64 = 0;

        while let Some(item) = stream.next().await {
            let chunk: Bytes = match item {
                Ok(c) => c,
                Err(e) => {
                    drop(file);
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    return Err(e);
                }
            };
            if !chunk.is_empty() {
                h_sha256.update(&chunk);
                h_sha1.update(&chunk);
                h_md5.update(&chunk);
                h_sha512.update(&chunk);
                size += chunk.len() as u64;
                if let Err(e) = file.write_all(&chunk).await {
                    drop(file);
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    return Err(PkgwallError::Storage(format!(
                        "failed writing temp blob {}: {e}",
                        tmp_path.display()
                    )));
                }
            }
        }

        if let Err(e) = file.flush().await {
            drop(file);
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(PkgwallError::Storage(format!(
                "failed flushing temp blob {}: {e}",
                tmp_path.display()
            )));
        }
        drop(file);

        let sha256_hex = hex::encode(h_sha256.finalize());
        let sha1_hex = hex::encode(h_sha1.finalize());
        let md5_hex = hex::encode(h_md5.finalize());
        let sha512_hex = hex::encode(h_sha512.finalize());
        let actual_digest = BlobDigest::from_hex(&sha256_hex)?;

        if let Some(expected) = expected_digest {
            if &actual_digest != expected {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Err(PkgwallError::DigestMismatch {
                    expected: expected.prefixed(),
                    actual: actual_digest.prefixed(),
                });
            }
        }

        let meta = BlobMeta {
            digest: actual_digest.clone(),
            size,
            sha1: Some(sha1_hex),
            md5: Some(md5_hex),
            sha512: Some(sha512_hex),
            created_at: Utc::now(),
        };

        let dst_path = self.blob_path(&actual_digest);
        let existed = tokio::fs::try_exists(&dst_path).await.unwrap_or(false);
        if let Err(e) = self.move_into_cas(&tmp_path, &dst_path).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(e);
        }
        self.write_meta_atomic(&meta).await?;
        if !existed {
            self.adjust_cached_bytes_add(meta.size).await;
        }
        Ok(meta)
    }

    async fn commit_temp_file(
        &self,
        temp_path: &Path,
        expected_digest: Option<&BlobDigest>,
    ) -> Result<BlobMeta> {
        let mut file = tokio::fs::File::open(temp_path).await.map_err(|e| {
            PkgwallError::Storage(format!(
                "failed opening temp file {}: {e}",
                temp_path.display()
            ))
        })?;

        let mut h_sha256 = Sha256::new();
        let mut h_sha1 = Sha1::new();
        let mut h_md5 = Md5::new();
        let mut h_sha512 = Sha512::new();
        let mut size: u64 = 0;
        let mut buf = vec![0u8; CHUNK_SIZE];

        loop {
            let n = file.read(&mut buf).await.map_err(|e| {
                PkgwallError::Storage(format!(
                    "failed reading temp file {}: {e}",
                    temp_path.display()
                ))
            })?;
            if n == 0 {
                break;
            }
            let slice = &buf[..n];
            h_sha256.update(slice);
            h_sha1.update(slice);
            h_md5.update(slice);
            h_sha512.update(slice);
            size += n as u64;
        }
        drop(file);

        let actual_digest = BlobDigest::from_hex(&hex::encode(h_sha256.finalize()))?;
        let hashes = StagedHashes {
            digest: actual_digest,
            size,
            sha1: hex::encode(h_sha1.finalize()),
            md5: hex::encode(h_md5.finalize()),
            sha512: hex::encode(h_sha512.finalize()),
        };
        self.commit_staged_file(temp_path, hashes, expected_digest)
            .await
    }

    async fn commit_staged_file(
        &self,
        temp_path: &Path,
        hashes: StagedHashes,
        expected_digest: Option<&BlobDigest>,
    ) -> Result<BlobMeta> {
        if let Some(expected) = expected_digest {
            if &hashes.digest != expected {
                let _ = tokio::fs::remove_file(temp_path).await;
                return Err(PkgwallError::DigestMismatch {
                    expected: expected.prefixed(),
                    actual: hashes.digest.prefixed(),
                });
            }
        }

        let meta = BlobMeta {
            digest: hashes.digest.clone(),
            size: hashes.size,
            sha1: Some(hashes.sha1),
            md5: Some(hashes.md5),
            sha512: Some(hashes.sha512),
            created_at: Utc::now(),
        };

        let dst_path = self.blob_path(&hashes.digest);
        let existed = tokio::fs::try_exists(&dst_path).await.unwrap_or(false);
        self.move_into_cas(temp_path, &dst_path).await?;
        self.write_meta_atomic(&meta).await?;
        if !existed {
            self.adjust_cached_bytes_add(meta.size).await;
        }
        Ok(meta)
    }

    async fn delete(&self, digest: &BlobDigest) -> Result<bool> {
        let bpath = self.blob_path(digest);
        let mpath = self.meta_path(digest);
        let prev_size = tokio::fs::metadata(&bpath).await.ok().map(|m| m.len());
        let existed = match tokio::fs::remove_file(&bpath).await {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                return Err(PkgwallError::Storage(format!(
                    "failed deleting blob {}: {e}",
                    bpath.display()
                )));
            }
        };
        match tokio::fs::remove_file(&mpath).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(PkgwallError::Storage(format!(
                    "failed deleting blob metadata {}: {e}",
                    mpath.display()
                )));
            }
        }
        if existed {
            if let Some(sz) = prev_size {
                self.adjust_cached_bytes_sub(sz).await;
            }
        }
        Ok(existed)
    }

    async fn list_digests(&self) -> Result<Vec<BlobMeta>> {
        let cas_dir = self.root.join("sha256");
        let mut results = Vec::new();
        let mut aa_dirs = match tokio::fs::read_dir(&cas_dir).await {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(results),
            Err(e) => {
                return Err(PkgwallError::Storage(format!(
                    "failed reading CAS dir {}: {e}",
                    cas_dir.display()
                )));
            }
        };

        while let Some(aa_entry) = aa_dirs
            .next_entry()
            .await
            .map_err(|e| PkgwallError::Storage(format!("failed iterating CAS shard: {e}")))?
        {
            if !aa_entry
                .file_type()
                .await
                .map(|ft| ft.is_dir())
                .unwrap_or(false)
            {
                continue;
            }
            let mut bb_dirs = tokio::fs::read_dir(aa_entry.path())
                .await
                .map_err(|e| PkgwallError::Storage(format!("failed reading CAS sub-shard: {e}")))?;
            while let Some(bb_entry) = bb_dirs.next_entry().await.map_err(|e| {
                PkgwallError::Storage(format!("failed iterating CAS sub-shard: {e}"))
            })? {
                if !bb_entry
                    .file_type()
                    .await
                    .map(|ft| ft.is_dir())
                    .unwrap_or(false)
                {
                    continue;
                }
                let mut files = tokio::fs::read_dir(bb_entry.path()).await.map_err(|e| {
                    PkgwallError::Storage(format!("failed reading CAS leaf dir: {e}"))
                })?;
                while let Some(file_entry) = files.next_entry().await.map_err(|e| {
                    PkgwallError::Storage(format!("failed iterating CAS leaf dir: {e}"))
                })? {
                    let name = file_entry.file_name();
                    let Some(name_str) = name.to_str() else {
                        continue;
                    };
                    if name_str.ends_with(".meta.json") {
                        continue;
                    }
                    if let Ok(digest) = BlobDigest::from_hex(name_str) {
                        if let Some(meta) = self.read_meta_or_stat(&digest).await? {
                            results.push(meta);
                        }
                    }
                }
            }
        }

        results.sort_by(|a, b| a.digest.cmp(&b.digest));
        Ok(results)
    }

    async fn total_bytes(&self) -> Result<u64> {
        if let Some(cached) = *self.cached_bytes.read().await {
            return Ok(cached);
        }

        let cas_dir = self.root.join("sha256");
        let mut total: u64 = 0;
        let mut aa_dirs = match tokio::fs::read_dir(&cas_dir).await {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                *self.cached_bytes.write().await = Some(0);
                return Ok(0);
            }
            Err(e) => {
                return Err(PkgwallError::Storage(format!(
                    "failed reading CAS dir {}: {e}",
                    cas_dir.display()
                )));
            }
        };

        while let Some(aa_entry) = aa_dirs
            .next_entry()
            .await
            .map_err(|e| PkgwallError::Storage(format!("failed iterating CAS shard: {e}")))?
        {
            if !aa_entry
                .file_type()
                .await
                .map(|ft| ft.is_dir())
                .unwrap_or(false)
            {
                continue;
            }
            let mut bb_dirs = tokio::fs::read_dir(aa_entry.path())
                .await
                .map_err(|e| PkgwallError::Storage(format!("failed reading CAS sub-shard: {e}")))?;
            while let Some(bb_entry) = bb_dirs.next_entry().await.map_err(|e| {
                PkgwallError::Storage(format!("failed iterating CAS sub-shard: {e}"))
            })? {
                if !bb_entry
                    .file_type()
                    .await
                    .map(|ft| ft.is_dir())
                    .unwrap_or(false)
                {
                    continue;
                }
                let mut files = tokio::fs::read_dir(bb_entry.path()).await.map_err(|e| {
                    PkgwallError::Storage(format!("failed reading CAS leaf dir: {e}"))
                })?;
                while let Some(file_entry) = files.next_entry().await.map_err(|e| {
                    PkgwallError::Storage(format!("failed iterating CAS leaf dir: {e}"))
                })? {
                    let name = file_entry.file_name();
                    let Some(name_str) = name.to_str() else {
                        continue;
                    };
                    if name_str.ends_with(".meta.json") {
                        continue;
                    }
                    if BlobDigest::from_hex(name_str).is_ok() {
                        if let Ok(md) = file_entry.metadata().await {
                            total = total.saturating_add(md.len());
                        }
                    }
                }
            }
        }
        *self.cached_bytes.write().await = Some(total);
        Ok(total)
    }

    fn temp_dir(&self) -> PathBuf {
        self.tmp_dir.clone()
    }
}
