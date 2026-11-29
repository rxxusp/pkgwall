//! Metadata, advisory, waiver, and tamper-evident audit store (SQLite WAL + PostgreSQL).

use pkgwall_core::{MetadataConfig, MetadataStore, Result};
use std::sync::Arc;

pub async fn build_metadata_store(_config: &MetadataConfig) -> Result<Arc<dyn MetadataStore>> {
    todo!("implemented by core-storage worker")
}
