use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::{StreamExt, TryStreamExt};
use hmac::{Hmac, Mac};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use md5::Md5;
use pkgwall_core::{
    BlobDigest, BlobMeta, BlobStore, ByteRange, ByteStream, PkgwallError, Result, StagedHashes,
};
use reqwest::Client;
use serde::Deserialize;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::RwLock;
use tokio_util::io::ReaderStream;
use url::Url;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const CHUNK_SIZE: usize = 64 * 1024;
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

#[derive(Debug, Clone)]
enum ObjectBackend {
    S3 {
        region: String,
        access_key_id: Option<String>,
        secret_access_key: Option<String>,
        session_token: Option<String>,
        path_style: bool,
    },
    Gcs {
        bearer_token: Option<String>,
        cached_token: Arc<RwLock<Option<(String, Instant)>>>,
    },
}

#[derive(Debug, Deserialize)]
struct GceMetadataToken {
    access_token: String,
    expires_in: Option<u64>,
}

/// Streaming S3-compatible (AWS SigV4) and GCS-compatible object storage backend.
#[derive(Debug, Clone)]
pub struct ObjectBlobStore {
    client: Client,
    bucket: String,
    endpoint: Url,
    prefix: Option<String>,
    temp_dir: PathBuf,
    backend: ObjectBackend,
}

impl ObjectBlobStore {
    /// Creates an S3-compatible `ObjectBlobStore` using AWS SigV4 signing.
    #[allow(clippy::too_many_arguments)]
    pub fn new_s3(
        bucket: impl Into<String>,
        endpoint: Option<String>,
        region: impl Into<String>,
        prefix: Option<String>,
        access_key_id: Option<String>,
        secret_access_key: Option<String>,
        path_style: bool,
        temp_dir: Option<PathBuf>,
    ) -> Result<Self> {
        Self::new_s3_with_session_token(
            bucket,
            endpoint,
            region,
            prefix,
            access_key_id,
            secret_access_key,
            None,
            path_style,
            temp_dir,
        )
    }

    /// Creates an S3-compatible `ObjectBlobStore` with optional STS `session_token` (`x-amz-security-token`).
    #[allow(clippy::too_many_arguments)]
    pub fn new_s3_with_session_token(
        bucket: impl Into<String>,
        endpoint: Option<String>,
        region: impl Into<String>,
        prefix: Option<String>,
        access_key_id: Option<String>,
        secret_access_key: Option<String>,
        session_token: Option<String>,
        path_style: bool,
        temp_dir: Option<PathBuf>,
    ) -> Result<Self> {
        let bucket = bucket.into();
        let region = region.into();
        let endpoint_str = endpoint.unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
        let endpoint = Url::parse(&endpoint_str).map_err(|e| {
            PkgwallError::Config(format!("invalid S3 endpoint URL {endpoint_str}: {e}"))
        })?;
        let access_key_id = access_key_id.or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok());
        let secret_access_key =
            secret_access_key.or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok());
        let session_token = session_token.or_else(|| std::env::var("AWS_SESSION_TOKEN").ok());

        let temp_dir = resolve_temp_dir(temp_dir, "s3")?;
        let client = Client::builder()
            .build()
            .map_err(|e| PkgwallError::Storage(format!("failed building HTTP client: {e}")))?;

        Ok(Self {
            client,
            bucket,
            endpoint,
            prefix: normalize_prefix(prefix),
            temp_dir,
            backend: ObjectBackend::S3 {
                region,
                access_key_id,
                secret_access_key,
                session_token,
                path_style,
            },
        })
    }

    /// Creates a GCS-compatible `ObjectBlobStore` using Bearer token authentication.
    pub fn new_gcs(
        bucket: impl Into<String>,
        endpoint: Option<String>,
        prefix: Option<String>,
        bearer_token: Option<String>,
        temp_dir: Option<PathBuf>,
    ) -> Result<Self> {
        let bucket = bucket.into();
        let endpoint_str = endpoint.unwrap_or_else(|| "https://storage.googleapis.com".to_string());
        let endpoint = Url::parse(&endpoint_str).map_err(|e| {
            PkgwallError::Config(format!("invalid GCS endpoint URL {endpoint_str}: {e}"))
        })?;
        let bearer_token = bearer_token
            .or_else(|| std::env::var("GCS_BEARER_TOKEN").ok())
            .or_else(|| std::env::var("GOOGLE_OAUTH_ACCESS_TOKEN").ok());

        let temp_dir = resolve_temp_dir(temp_dir, "gcs")?;
        let client = Client::builder()
            .build()
            .map_err(|e| PkgwallError::Storage(format!("failed building HTTP client: {e}")))?;

        Ok(Self {
            client,
            bucket,
            endpoint,
            prefix: normalize_prefix(prefix),
            temp_dir,
            backend: ObjectBackend::Gcs {
                bearer_token,
                cached_token: Arc::new(RwLock::new(None)),
            },
        })
    }

    fn key_prefix(&self) -> String {
        match &self.prefix {
            Some(p) => format!("{p}/sha256"),
            None => "sha256".to_string(),
        }
    }

    fn blob_key(&self, digest: &BlobDigest) -> String {
        let (aa, bb) = digest.shard_prefix();
        format!("{}/{}/{}/{}", self.key_prefix(), aa, bb, digest.hex())
    }

    fn meta_key(&self, digest: &BlobDigest) -> String {
        format!("{}.meta.json", self.blob_key(digest))
    }

    fn build_url(&self, object_key: Option<&str>, query: &[(&str, &str)]) -> Result<Url> {
        let mut url = self.endpoint.clone();
        let path_style = match &self.backend {
            ObjectBackend::S3 { path_style, .. } => *path_style,
            ObjectBackend::Gcs { .. } => true,
        };

        let base_path = url.path().trim_end_matches('/').to_string();
        let mut segments = Vec::new();
        if !base_path.is_empty() && base_path != "/" {
            for seg in base_path.trim_start_matches('/').split('/') {
                if !seg.is_empty() {
                    segments.push(seg.to_string());
                }
            }
        }

        if path_style {
            segments.push(self.bucket.clone());
        } else {
            let host = url
                .host_str()
                .ok_or_else(|| PkgwallError::Config("object store endpoint missing host".into()))?;
            let vhost = format!("{}.{}", self.bucket, host);
            url.set_host(Some(&vhost)).map_err(|e| {
                PkgwallError::Config(format!("failed setting virtual-host {vhost}: {e}"))
            })?;
        }

        if let Some(key) = object_key {
            for seg in key.trim_start_matches('/').split('/') {
                if !seg.is_empty() {
                    segments.push(seg.to_string());
                }
            }
        }

        let encoded_path = if segments.is_empty() {
            "/".to_string()
        } else {
            let joined = segments
                .iter()
                .map(|s| rfc3986_encode(s))
                .collect::<Vec<_>>()
                .join("/");
            format!("/{joined}")
        };
        url.set_path(&encoded_path);

        if query.is_empty() {
            url.set_query(None);
        } else {
            let mut sorted: Vec<(&str, &str)> = query.to_vec();
            sorted.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
            let qs = sorted
                .into_iter()
                .map(|(k, v)| format!("{}={}", rfc3986_encode(k), rfc3986_encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            url.set_query(Some(&qs));
        }

        Ok(url)
    }

    async fn sign_request(
        &self,
        method: &Method,
        url: &Url,
        extra_headers: &HeaderMap,
    ) -> Result<HeaderMap> {
        let mut headers = extra_headers.clone();
        match &self.backend {
            ObjectBackend::S3 {
                region,
                access_key_id,
                secret_access_key,
                session_token,
                ..
            } => {
                if let (Some(ak), Some(sk)) = (access_key_id, secret_access_key) {
                    sign_sigv4_with_session_token(
                        method,
                        url,
                        region,
                        ak,
                        sk,
                        session_token.as_deref(),
                        &mut headers,
                    )?;
                }
            }
            ObjectBackend::Gcs {
                bearer_token,
                cached_token,
            } => {
                let resolved = if let Some(token) = bearer_token {
                    Some(token.clone())
                } else {
                    self.resolve_gcs_metadata_token(cached_token).await
                };
                if let Some(token) = resolved {
                    let val = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|e| {
                        PkgwallError::Config(format!("invalid GCS bearer token header: {e}"))
                    })?;
                    headers.insert(http::header::AUTHORIZATION, val);
                }
            }
        }
        Ok(headers)
    }

    async fn resolve_gcs_metadata_token(
        &self,
        cached_token: &Arc<RwLock<Option<(String, Instant)>>>,
    ) -> Option<String> {
        {
            let guard = cached_token.read().await;
            if let Some((ref tok, exp)) = *guard {
                if exp > Instant::now() {
                    return Some(tok.clone());
                }
            }
        }
        let resp = self
            .client
            .get("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token")
            .header("Metadata-Flavor", "Google")
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let parsed: GceMetadataToken = resp.json().await.ok()?;
        if parsed.access_token.is_empty() {
            return None;
        }
        let ttl = parsed.expires_in.unwrap_or(300).saturating_sub(30).max(5);
        let exp = Instant::now() + Duration::from_secs(ttl);
        *cached_token.write().await = Some((parsed.access_token.clone(), exp));
        Some(parsed.access_token)
    }

    async fn send_empty(
        &self,
        method: Method,
        object_key: Option<&str>,
        query: &[(&str, &str)],
        extra_headers: HeaderMap,
    ) -> Result<reqwest::Response> {
        let url = self.build_url(object_key, query)?;
        let headers = self.sign_request(&method, &url, &extra_headers).await?;
        let req = self
            .client
            .request(method, url)
            .headers(headers)
            .build()
            .map_err(|e| PkgwallError::Storage(format!("failed building object request: {e}")))?;
        self.client
            .execute(req)
            .await
            .map_err(|e| PkgwallError::Storage(format!("object storage request failed: {e}")))
    }

    async fn put_meta(&self, meta: &BlobMeta) -> Result<()> {
        let key = self.meta_key(&meta.digest);
        let url = self.build_url(Some(&key), &[])?;
        let json = serde_json::to_vec(meta)
            .map_err(|e| PkgwallError::Storage(format!("failed serializing blob meta: {e}")))?;
        let mut extra = HeaderMap::new();
        extra.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        extra.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&json.len().to_string())
                .map_err(|e| PkgwallError::Storage(format!("invalid content-length: {e}")))?,
        );
        let headers = self.sign_request(&Method::PUT, &url, &extra).await?;
        let resp = self
            .client
            .put(url)
            .headers(headers)
            .body(json)
            .send()
            .await
            .map_err(|e| PkgwallError::Storage(format!("object metadata PUT failed: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            return Err(PkgwallError::Storage(format!(
                "object metadata PUT returned HTTP {status}: {text}"
            )));
        }
        Ok(())
    }

    async fn fetch_meta_json(&self, digest: &BlobDigest) -> Result<Option<BlobMeta>> {
        let key = self.meta_key(digest);
        let resp = self
            .send_empty(Method::GET, Some(&key), &[], HeaderMap::new())
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Ok(None);
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| PkgwallError::Storage(format!("failed reading meta JSON: {e}")))?;
        let meta: BlobMeta = serde_json::from_slice(&bytes)
            .map_err(|e| PkgwallError::Storage(format!("invalid meta JSON: {e}")))?;
        Ok(Some(meta))
    }

    async fn head_blob_object(&self, digest: &BlobDigest) -> Result<Option<u64>> {
        let key = self.blob_key(digest);
        let resp = self
            .send_empty(Method::HEAD, Some(&key), &[], HeaderMap::new())
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(PkgwallError::Storage(format!(
                "object HEAD returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        let size = resp
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        Ok(Some(size))
    }
}

fn normalize_prefix(prefix: Option<String>) -> Option<String> {
    prefix
        .map(|p| p.trim_matches('/').to_string())
        .filter(|p| !p.is_empty())
}

fn resolve_temp_dir(custom: Option<PathBuf>, tag: &str) -> Result<PathBuf> {
    let dir = custom.unwrap_or_else(|| std::env::temp_dir().join(format!("pkgwall-{tag}-tmp")));
    std::fs::create_dir_all(&dir).map_err(|e| {
        PkgwallError::Storage(format!("failed creating temp dir {}: {e}", dir.display()))
    })?;
    Ok(dir)
}

/// Signs an HTTP request using AWS Signature Version 4 with `UNSIGNED-PAYLOAD` for streaming.
pub fn sign_sigv4(
    method: &Method,
    url: &Url,
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    headers: &mut HeaderMap,
) -> Result<()> {
    sign_sigv4_with_session_token(
        method,
        url,
        region,
        access_key_id,
        secret_access_key,
        None,
        headers,
    )
}

/// Signs an HTTP request using AWS Signature Version 4 with optional STS session token.
pub fn sign_sigv4_with_session_token(
    method: &Method,
    url: &Url,
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    headers: &mut HeaderMap,
) -> Result<()> {
    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();

    let host_header = match (url.host_str(), url.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_string(),
        (None, _) => {
            return Err(PkgwallError::Config(
                "cannot SigV4 sign URL without host".to_string(),
            ))
        }
    };

    headers.insert(
        http::header::HOST,
        HeaderValue::from_str(&host_header)
            .map_err(|e| PkgwallError::Config(format!("invalid host header: {e}")))?,
    );
    headers.insert(
        "x-amz-date",
        HeaderValue::from_str(&amz_date)
            .map_err(|e| PkgwallError::Config(format!("invalid x-amz-date: {e}")))?,
    );
    headers.insert(
        "x-amz-content-sha256",
        HeaderValue::from_static(UNSIGNED_PAYLOAD),
    );
    if let Some(tok) = session_token.filter(|s| !s.is_empty()) {
        headers.insert(
            "x-amz-security-token",
            HeaderValue::from_str(tok)
                .map_err(|e| PkgwallError::Config(format!("invalid x-amz-security-token: {e}")))?,
        );
    }

    // Collect canonical headers (sorted lowercase name -> trimmed value).
    let mut canon_map: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        // Sign host, x-amz-*, content-type, content-length, range.
        if lower == "host"
            || lower.starts_with("x-amz-")
            || lower == "content-type"
            || lower == "content-length"
            || lower == "range"
        {
            if let Ok(v) = value.to_str() {
                canon_map.insert(lower, collapse_ws(v));
            }
        }
    }

    let signed_headers = canon_map.keys().cloned().collect::<Vec<_>>().join(";");
    let mut canonical_headers = String::new();
    for (k, v) in &canon_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
    }

    let canonical_uri = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };

    let canonical_query = match url.query() {
        None | Some("") => String::new(),
        Some(q) => {
            let mut pairs: Vec<(String, String)> = q
                .split('&')
                .filter(|s| !s.is_empty())
                .map(|pair| match pair.split_once('=') {
                    Some((k, v)) => (k.to_string(), v.to_string()),
                    None => (pair.to_string(), String::new()),
                })
                .collect();
            pairs.sort();
            pairs
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&")
        }
    };

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.as_str(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        UNSIGNED_PAYLOAD
    );

    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{secret_access_key}").as_bytes(),
        date_stamp.as_bytes(),
    )?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let auth_value = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(&auth_value)
            .map_err(|e| PkgwallError::Storage(format!("invalid authorization header: {e}")))?,
    );
    Ok(())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| PkgwallError::Internal(format!("HMAC key init failed: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn collapse_ws(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn rfc3986_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            _ => {
                out.push('%');
                out.push_str(&format!("{:02X}", byte));
            }
        }
    }
    out
}

#[derive(Debug)]
struct ListObjectsPage {
    entries: Vec<(String, u64, Option<DateTime<Utc>>)>,
    next_token: Option<String>,
}

fn parse_list_objects_v2_xml(xml: &str) -> ListObjectsPage {
    let mut entries = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel_start) = xml[search_from..].find("<Contents>") {
        let start = search_from + rel_start + "<Contents>".len();
        let Some(rel_end) = xml[start..].find("</Contents>") else {
            break;
        };
        let block = &xml[start..start + rel_end];
        search_from = start + rel_end + "</Contents>".len();

        let key = extract_xml_tag(block, "Key").map(unescape_xml);
        let size = extract_xml_tag(block, "Size")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let last_modified = extract_xml_tag(block, "LastModified")
            .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
            .map(|dt| dt.with_timezone(&Utc));

        if let Some(k) = key {
            entries.push((k, size, last_modified));
        }
    }

    let is_truncated = extract_xml_tag(xml, "IsTruncated")
        .map(|s| s.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let next_token = if is_truncated {
        extract_xml_tag(xml, "NextContinuationToken").map(unescape_xml)
    } else {
        None
    };

    ListObjectsPage {
        entries,
        next_token,
    }
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[async_trait]
impl BlobStore for ObjectBlobStore {
    async fn exists(&self, digest: &BlobDigest) -> Result<bool> {
        Ok(self.head_blob_object(digest).await?.is_some())
    }

    async fn head(&self, digest: &BlobDigest) -> Result<Option<BlobMeta>> {
        let Some(size) = self.head_blob_object(digest).await? else {
            return Ok(None);
        };
        if let Some(meta) = self.fetch_meta_json(digest).await? {
            return Ok(Some(meta));
        }
        Ok(Some(BlobMeta {
            digest: digest.clone(),
            size,
            sha1: None,
            md5: None,
            sha512: None,
            created_at: Utc::now(),
        }))
    }

    async fn get_stream(
        &self,
        digest: &BlobDigest,
        range: Option<ByteRange>,
    ) -> Result<(BlobMeta, ByteStream)> {
        let meta = self
            .head(digest)
            .await?
            .ok_or_else(|| PkgwallError::NotFound(format!("blob {digest} not found")))?;

        let mut extra = HeaderMap::new();
        if let Some(r) = range {
            let (start, end, _len) = r.resolve(meta.size)?;
            let range_val = format!("bytes={start}-{end}");
            extra.insert(
                http::header::RANGE,
                HeaderValue::from_str(&range_val)
                    .map_err(|e| PkgwallError::BadRequest(format!("invalid range header: {e}")))?,
            );
        }

        let key = self.blob_key(digest);
        let resp = self.send_empty(Method::GET, Some(&key), &[], extra).await?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Err(PkgwallError::NotFound(format!("blob {digest} not found")));
        }
        if resp.status() == StatusCode::RANGE_NOT_SATISFIABLE {
            return Err(PkgwallError::RangeNotSatisfiable { size: meta.size });
        }
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let msg = resp.text().await.unwrap_or_default();
            return Err(PkgwallError::Storage(format!(
                "object GET returned HTTP {status}: {msg}"
            )));
        }

        let byte_stream = resp
            .bytes_stream()
            .map_err(|e| PkgwallError::Storage(format!("object stream read error: {e}")));
        Ok((meta, Box::pin(byte_stream)))
    }

    async fn put_stream(
        &self,
        mut stream: ByteStream,
        expected_digest: Option<&BlobDigest>,
    ) -> Result<BlobMeta> {
        // Stage to temp file in 64 KiB chunks to compute all digests + Content-Length
        // without buffering the blob in RAM.
        let tmp_path = self
            .temp_dir
            .join(format!("obj-put-{}.part", Uuid::new_v4()));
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
                        "failed writing temp file {}: {e}",
                        tmp_path.display()
                    )));
                }
            }
        }
        file.flush().await.map_err(|e| {
            PkgwallError::Storage(format!(
                "failed flushing temp file {}: {e}",
                tmp_path.display()
            ))
        })?;
        drop(file);

        let actual_digest = BlobDigest::from_hex(&hex::encode(h_sha256.finalize()))?;
        let hashes = StagedHashes {
            digest: actual_digest,
            size,
            sha1: hex::encode(h_sha1.finalize()),
            md5: hex::encode(h_md5.finalize()),
            sha512: hex::encode(h_sha512.finalize()),
        };

        let res = self
            .commit_staged_file(&tmp_path, hashes, expected_digest)
            .await;
        let _ = tokio::fs::remove_file(&tmp_path).await;
        res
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

        // Stream temp file directly to S3/GCS via ReaderStream (bounded 64 KiB chunks).
        let upload_file = tokio::fs::File::open(temp_path).await.map_err(|e| {
            PkgwallError::Storage(format!(
                "failed reopening temp file {}: {e}",
                temp_path.display()
            ))
        })?;
        let reader_stream = ReaderStream::with_capacity(upload_file, CHUNK_SIZE);
        let body = reqwest::Body::wrap_stream(reader_stream);

        let key = self.blob_key(&hashes.digest);
        let url = self.build_url(Some(&key), &[])?;
        let mut extra = HeaderMap::new();
        extra.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        extra.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&hashes.size.to_string())
                .map_err(|e| PkgwallError::Storage(format!("invalid content-length: {e}")))?,
        );
        let headers = self.sign_request(&Method::PUT, &url, &extra).await?;

        let resp = self
            .client
            .put(url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|e| PkgwallError::Storage(format!("object PUT failed: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            return Err(PkgwallError::Storage(format!(
                "object PUT returned HTTP {status}: {text}"
            )));
        }

        let meta = BlobMeta {
            digest: hashes.digest,
            size: hashes.size,
            sha1: Some(hashes.sha1),
            md5: Some(hashes.md5),
            sha512: Some(hashes.sha512),
            created_at: Utc::now(),
        };
        self.put_meta(&meta).await?;
        let _ = tokio::fs::remove_file(temp_path).await;
        Ok(meta)
    }

    async fn delete(&self, digest: &BlobDigest) -> Result<bool> {
        let key = self.blob_key(digest);
        let resp = self
            .send_empty(Method::DELETE, Some(&key), &[], HeaderMap::new())
            .await?;
        let existed = match resp.status() {
            StatusCode::NOT_FOUND => false,
            s if s.is_success() => true,
            s => {
                let text = resp.text().await.unwrap_or_default();
                return Err(PkgwallError::Storage(format!(
                    "object DELETE returned HTTP {}: {text}",
                    s.as_u16()
                )));
            }
        };

        let mkey = self.meta_key(digest);
        let _ = self
            .send_empty(Method::DELETE, Some(&mkey), &[], HeaderMap::new())
            .await;

        Ok(existed)
    }

    async fn list_digests(&self) -> Result<Vec<BlobMeta>> {
        let prefix = format!("{}/", self.key_prefix());
        let mut results = Vec::new();
        let mut continuation: Option<String> = None;

        loop {
            let mut query: Vec<(&str, &str)> = vec![("list-type", "2"), ("prefix", &prefix)];
            if let Some(ref tok) = continuation {
                query.push(("continuation-token", tok.as_str()));
            }
            let resp = self
                .send_empty(Method::GET, None, &query, HeaderMap::new())
                .await?;
            if !resp.status().is_success() {
                let status = resp.status().as_u16();
                let text = resp.text().await.unwrap_or_default();
                return Err(PkgwallError::Storage(format!(
                    "object ListObjectsV2 returned HTTP {status}: {text}"
                )));
            }
            let xml = resp
                .text()
                .await
                .map_err(|e| PkgwallError::Storage(format!("failed reading XML list: {e}")))?;
            let page = parse_list_objects_v2_xml(&xml);

            for (key, size, last_modified) in page.entries {
                if key.ends_with(".meta.json") {
                    continue;
                }
                if let Some(leaf) = key.rsplit('/').next() {
                    if let Ok(digest) = BlobDigest::from_hex(leaf) {
                        results.push(BlobMeta {
                            digest,
                            size,
                            sha1: None,
                            md5: None,
                            sha512: None,
                            created_at: last_modified.unwrap_or_else(Utc::now),
                        });
                    }
                }
            }

            if page.next_token.is_some() {
                continuation = page.next_token;
            } else {
                break;
            }
        }

        results.sort_by(|a, b| a.digest.cmp(&b.digest));
        Ok(results)
    }

    async fn total_bytes(&self) -> Result<u64> {
        let metas = self.list_digests().await?;
        Ok(metas.iter().map(|m| m.size).sum())
    }

    fn temp_dir(&self) -> PathBuf {
        self.temp_dir.clone()
    }
}
