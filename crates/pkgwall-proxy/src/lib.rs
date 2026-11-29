//! Bounded-memory streaming HTTP proxy engine for `pkgwall`.

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, Method};
use pkgwall_core::{
    BlobStore, FetchRequest, FetchResponse, FetchResponseMeta, MetadataStore, PkgwallConfig,
    ProxyEngine, RawUpstreamResponse, Result, Telemetry,
};
use std::sync::Arc;

pub struct StreamingProxy;

impl StreamingProxy {
    pub fn new(
        _config: Arc<PkgwallConfig>,
        _storage: Arc<dyn BlobStore>,
        _metadata: Arc<dyn MetadataStore>,
        _telemetry: Arc<Telemetry>,
    ) -> Result<Self> {
        todo!("implemented by core-storage worker")
    }
}

#[async_trait]
impl ProxyEngine for StreamingProxy {
    async fn fetch_stream(&self, _req: FetchRequest) -> Result<FetchResponse> {
        todo!("implemented by core-storage worker")
    }

    async fn fetch_bytes(
        &self,
        _req: FetchRequest,
        _max_bytes: usize,
    ) -> Result<(FetchResponseMeta, Bytes)> {
        todo!("implemented by core-storage worker")
    }

    async fn head(&self, _req: FetchRequest) -> Result<FetchResponseMeta> {
        todo!("implemented by core-storage worker")
    }

    async fn upstream_request_raw(
        &self,
        _method: Method,
        _url: &str,
        _headers: HeaderMap,
    ) -> Result<RawUpstreamResponse> {
        todo!("implemented by core-storage worker")
    }

    fn is_airgapped(&self) -> bool {
        todo!("implemented by core-storage worker")
    }
}
