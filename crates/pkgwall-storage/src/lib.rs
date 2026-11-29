//! Content-addressable blob storage (local disk + S3/GCS-compatible) and air-gapped mirror bundles.

use pkgwall_core::{BlobStore, Ecosystem, MetadataStore, Result, StorageConfig};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MirrorExportSummary {
    pub artifacts: usize,
    pub blobs: usize,
    pub total_bytes: u64,
    pub advisories: usize,
}

pub async fn build_blob_store(_config: &StorageConfig) -> Result<Arc<dyn BlobStore>> {
    todo!("implemented by core-storage worker")
}

pub async fn export_mirror_bundle(
    _storage: &dyn BlobStore,
    _metadata: &dyn MetadataStore,
    _output_path: &Path,
    _ecosystem_filter: Option<Ecosystem>,
) -> Result<MirrorExportSummary> {
    todo!("implemented by core-storage worker")
}

pub async fn import_mirror_bundle(
    _storage: &dyn BlobStore,
    _metadata: &dyn MetadataStore,
    _bundle_path: &Path,
) -> Result<MirrorExportSummary> {
    todo!("implemented by core-storage worker")
}

pub async fn enforce_size_limit(
    _storage: &dyn BlobStore,
    _metadata: &dyn MetadataStore,
    _max_bytes: u64,
) -> Result<u64> {
    todo!("implemented by core-storage worker")
}
