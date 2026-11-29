//! Supply-chain firewall engine for `pkgwall`.

pub mod audit;
pub mod feeds;
pub mod license;
pub mod policy;
pub mod provenance;
pub mod sarif;

pub use audit::AuditChainReport;
pub use feeds::{
    export_offline_feed_bundle, import_offline_feed_bundle, spawn_background_feed_sync, sync_feeds,
    FeedSyncReport,
};
pub use policy::SupplyChainFirewall;
pub use sarif::{export_sarif, export_sarif_from_audit};

#[cfg(test)]
mod tests;
