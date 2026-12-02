use crate::{
    apply_caller_context, bounded_insert, compute_etag, error_response, etag_matches,
    hosted::{handle_pypi_direct_upload, handle_pypi_multipart_upload, HostedPypiEntry},
    load_cached_artifact_bytes, stream_fetch_response, CachedRewrittenMeta, ProtocolState,
};
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Router;
use base64::Engine as _;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use pkgwall_core::{
    BlobDigest, ByteRange, CacheStatus, Ecosystem, FetchRequest, PackageEvaluationInput,
    PkgwallError, RequestContext,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use url::Url;

const MAX_SIMPLE_BYTES: usize = 64 * 1024 * 1024;
const MIME_SIMPLE_JSON: &str = "application/vnd.pypi.simple.v1+json";
const MIME_SIMPLE_HTML: &str = "application/vnd.pypi.simple.v1+html; charset=utf-8";
const MAX_DIGEST_CACHE_ENTRIES: usize = 10_000;

fn cache_package_digest(state: &ProtocolState, encoded_url: &str, hex: &str) {
    if let Ok(digest) = BlobDigest::from_hex(hex) {
        bounded_insert(
            &state.pypi_digest_cache,
            MAX_DIGEST_CACHE_ENTRIES,
            encoded_url.to_string(),
            digest,
        );
    }
}

pub fn router() -> Router<ProtocolState> {
    Router::new()
        .route("/", post(handle_pypi_upload_post))
        .route("/legacy/", post(handle_pypi_upload_post))
        .route("/upload/{package}/{filename}", put(handle_pypi_upload_put))
        .route("/simple", get(handle_simple_root).head(handle_simple_root))
        .route("/simple/", get(handle_simple_root).head(handle_simple_root))
        .route(
            "/simple/{package}",
            get(handle_simple_package).head(handle_simple_package),
        )
        .route(
            "/simple/{package}/",
            get(handle_simple_package).head(handle_simple_package),
        )
        .route(
            "/packages/{encoded_upstream}/{filename}",
            get(handle_package_download).head(handle_package_download),
        )
}

async fn handle_pypi_upload_post(
    State(state): State<ProtocolState>,
    headers: HeaderMap,
    ctx: Option<axum::Extension<RequestContext>>,
    body: Body,
) -> Response {
    let caller = ctx.as_ref().map(|axum::Extension(c)| c);
    handle_pypi_multipart_upload(&state, &headers, body, caller).await
}

async fn handle_pypi_upload_put(
    State(state): State<ProtocolState>,
    ctx: Option<axum::Extension<RequestContext>>,
    Path((package, filename)): Path<(String, String)>,
    body: Body,
) -> Response {
    let caller = ctx.as_ref().map(|axum::Extension(c)| c);
    handle_pypi_direct_upload(&state, &package, &filename, body, caller).await
}

/// Normalizes a PyPI package name per PEP 503 (`[-_.]+` -> `-`, ASCII lowercase).
pub fn normalize_pep503(name: &str) -> std::result::Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(format!("invalid PyPI package name: {name}"));
    }

    let mut out = String::with_capacity(trimmed.len());
    let mut prev_dash = false;
    for ch in trimmed.chars() {
        if ch == '-' || ch == '_' || ch == '.' {
            if !prev_dash && !out.is_empty() {
                out.push('-');
                prev_dash = true;
            }
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else {
            return Err(format!("invalid character in PyPI package name: {name}"));
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        return Err(format!("invalid PyPI package name: {name}"));
    }
    Ok(out)
}

fn wants_pep691_json(headers: &HeaderMap) -> bool {
    for val in headers.get_all(header::ACCEPT) {
        let Ok(s) = val.to_str() else {
            continue;
        };
        for part in s.split(',') {
            let mut segs = part.split(';');
            let media = segs.next().unwrap_or("").trim();
            if media.eq_ignore_ascii_case(MIME_SIMPLE_JSON) {
                let mut zero_q = false;
                for param in segs {
                    if let Some((k, v)) = param.trim().split_once('=') {
                        if k.trim().eq_ignore_ascii_case("q") {
                            if let Ok(q) = v.trim().parse::<f32>() {
                                if q <= 0.0 {
                                    zero_q = true;
                                }
                            }
                        }
                    }
                }
                if !zero_q {
                    return true;
                }
            }
        }
    }
    false
}

fn apply_pypi_auth(
    req_headers: &mut HeaderMap,
    client_headers: &HeaderMap,
    target_url: &str,
    state: &ProtocolState,
) {
    let cfg = &state.config.upstreams.pypi;
    let same_host = match (Url::parse(target_url), Url::parse(&cfg.url)) {
        (Ok(t), Ok(u)) => t.host_str() == u.host_str() && t.port() == u.port(),
        _ => false,
    };

    if same_host {
        if let (Some(user), Some(pass)) = (&cfg.username, &cfg.password) {
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
            if let Ok(val) = HeaderValue::from_str(&format!("Basic {encoded}")) {
                req_headers.insert(header::AUTHORIZATION, val);
                return;
            }
        } else if let Some(ref token) = cfg.auth_token {
            if let Ok(val) = HeaderValue::from_str(&format!("Bearer {token}")) {
                req_headers.insert(header::AUTHORIZATION, val);
                return;
            }
        }
    }

    if same_host {
        if let Some(auth) = client_headers.get(header::AUTHORIZATION) {
            req_headers.insert(header::AUTHORIZATION, auth.clone());
        }
    }
}

async fn handle_simple_root(
    State(state): State<ProtocolState>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let upstream_base = state.config.upstreams.pypi.url.trim_end_matches('/');
    let upstream_url = format!("{upstream_base}/simple/");
    let want_json = wants_pep691_json(&headers);

    let mut req = FetchRequest::new(
        Ecosystem::Pypi,
        if want_json {
            "pypi/simple/index.json"
        } else {
            "pypi/simple/index.html"
        },
        &upstream_url,
        "_simple_index",
    );
    req.metadata_ttl_secs = Some(state.config.upstreams.pypi.metadata_ttl_secs);
    req.stale_while_revalidate_secs = state.config.upstreams.pypi.stale_while_revalidate_secs;
    req.headers.insert(
        header::ACCEPT,
        HeaderValue::from_static(if want_json {
            MIME_SIMPLE_JSON
        } else {
            "application/vnd.pypi.simple.v1+html, text/html"
        }),
    );
    apply_pypi_auth(&mut req.headers, &headers, &upstream_url, &state);

    let (meta, body_bytes) = match state.proxy.fetch_bytes(req, MAX_SIMPLE_BYTES).await {
        Ok(res) => res,
        Err(e) => return error_response(e),
    };

    let content_type = if meta.content_type.is_empty() {
        if want_json {
            MIME_SIMPLE_JSON.to_string()
        } else {
            MIME_SIMPLE_HTML.to_string()
        }
    } else {
        meta.content_type
    };

    let len = body_bytes.len();
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(body_bytes)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(
            HeaderName::from_static("x-pkgwall-cache"),
            meta.cache_status.as_str(),
        )
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum YankedValue {
    Bool(bool),
    Reason(String),
}

impl YankedValue {
    fn is_yanked(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Reason(_) => true,
        }
    }
}

#[derive(Debug, Clone)]
struct PypiFileEntry {
    filename: String,
    upstream_url: String,
    hashes: BTreeMap<String, String>,
    requires_python: Option<String>,
    yanked: Option<YankedValue>,
    upload_time: Option<DateTime<Utc>>,
    upload_time_raw: Option<String>,
    core_metadata: Option<Value>,
}

fn strip_sdist_extension(filename: &str) -> Option<&str> {
    for ext in [
        ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.Z", ".tgz", ".tbz2", ".zip", ".egg",
    ] {
        if let Some(stem) = filename.strip_suffix(ext) {
            return Some(stem);
        }
    }
    None
}

/// Extracts `(normalized_package_name, version)` from a PyPI wheel or sdist filename.
pub fn extract_package_and_version_from_filename(
    filename: &str,
    known_normalized_pkg: Option<&str>,
) -> Option<(String, String)> {
    if filename.contains('/') || filename.contains("..") {
        return None;
    }

    if let Some(stem) = filename.strip_suffix(".whl") {
        let parts: Vec<&str> = stem.split('-').collect();
        if parts.len() >= 5 {
            let pkg = normalize_pep503(parts[0]).ok()?;
            let ver = parts[1];
            if !ver.is_empty() {
                return Some((pkg, ver.to_string()));
            }
        }
        return None;
    }

    let stem = strip_sdist_extension(filename)?;
    if let Some(known) = known_normalized_pkg {
        for (idx, _) in stem.match_indices('-') {
            let prefix = &stem[..idx];
            let ver = &stem[idx + 1..];
            if !ver.is_empty() {
                if let Ok(norm) = normalize_pep503(prefix) {
                    if norm == known {
                        return Some((norm, ver.to_string()));
                    }
                }
            }
        }
    }

    // Fallback when package name is not known ahead of time: split at first `-<digit>`.
    for (idx, _) in stem.match_indices('-') {
        let prefix = &stem[..idx];
        let ver = &stem[idx + 1..];
        if ver.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(norm) = normalize_pep503(prefix) {
                return Some((norm, ver.to_string()));
            }
        }
    }
    None
}

fn parse_pep691_json(bytes: &[u8], base_page_url: &str) -> Option<(String, Vec<PypiFileEntry>)> {
    let doc: Value = serde_json::from_slice(bytes).ok()?;
    let name = doc
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let files_arr = doc.get("files")?.as_array()?;
    let base_url = Url::parse(base_page_url).ok();

    let mut entries = Vec::with_capacity(files_arr.len());
    for item in files_arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(filename) = obj.get("filename").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(raw_url) = obj.get("url").and_then(|v| v.as_str()) else {
            continue;
        };

        let resolved_url = match &base_url {
            Some(base) => base
                .join(raw_url)
                .map(|u| u.to_string())
                .unwrap_or_else(|_| raw_url.to_string()),
            None => raw_url.to_string(),
        };

        let mut hashes = BTreeMap::new();
        if let Some(h_obj) = obj.get("hashes").and_then(|v| v.as_object()) {
            for (alg, val) in h_obj {
                if let Some(hex) = val.as_str() {
                    hashes.insert(alg.to_ascii_lowercase(), hex.to_ascii_lowercase());
                }
            }
        }
        if let Some((_, frag)) = resolved_url.split_once('#') {
            extract_hashes_from_fragment(frag, &mut hashes);
        }

        let requires_python = obj
            .get("requires-python")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let yanked = match obj.get("yanked") {
            Some(Value::Bool(true)) => Some(YankedValue::Bool(true)),
            Some(Value::Bool(false)) => Some(YankedValue::Bool(false)),
            Some(Value::String(reason)) => Some(YankedValue::Reason(reason.clone())),
            _ => None,
        };

        let upload_time_raw = obj
            .get("upload-time")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let upload_time = upload_time_raw
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc));

        let core_metadata = obj
            .get("core-metadata")
            .or_else(|| obj.get("data-dist-info-metadata"))
            .cloned();

        entries.push(PypiFileEntry {
            filename: filename.to_string(),
            upstream_url: strip_fragment(&resolved_url),
            hashes,
            requires_python,
            yanked,
            upload_time,
            upload_time_raw,
            core_metadata,
        });
    }

    Some((name, entries))
}

fn strip_fragment(url: &str) -> String {
    url.split('#').next().unwrap_or(url).to_string()
}

fn extract_hashes_from_fragment(fragment: &str, hashes: &mut BTreeMap<String, String>) {
    for pair in fragment.split('&') {
        if let Some((alg, hex)) = pair.split_once('=') {
            let alg_l = alg.trim().to_ascii_lowercase();
            let hex_l = hex.trim().to_ascii_lowercase();
            if !alg_l.is_empty() && !hex_l.is_empty() {
                hashes.entry(alg_l).or_insert(hex_l);
            }
        }
    }
}

fn unescape_html(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn parse_html_attributes(attrs_str: &str) -> HashMap<String, Option<String>> {
    let mut map = HashMap::new();
    let bytes = attrs_str.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let attr_name = attrs_str[name_start..i].to_ascii_lowercase();
        if attr_name.is_empty() {
            i += 1;
            continue;
        }

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let val = if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let v_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let raw = &attrs_str[v_start..i];
                if i < bytes.len() {
                    i += 1;
                }
                unescape_html(raw)
            } else {
                let v_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                unescape_html(&attrs_str[v_start..i])
            };
            map.insert(attr_name, Some(val));
        } else {
            map.insert(attr_name, None);
        }
    }

    map
}

fn parse_pep503_html(html: &str, base_page_url: &str) -> Vec<PypiFileEntry> {
    let mut entries = Vec::new();
    let base_url = Url::parse(base_page_url).ok();
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0;

    while let Some(rel_start) = lower[cursor..].find("<a") {
        let tag_start = cursor + rel_start;
        let after_a = tag_start + 2;
        if after_a < html.len() {
            let next_ch = html.as_bytes()[after_a];
            if !next_ch.is_ascii_whitespace() && next_ch != b'>' {
                cursor = after_a;
                continue;
            }
        }

        let Some(rel_tag_end) = html[after_a..].find('>') else {
            break;
        };
        let tag_end = after_a + rel_tag_end;
        let attrs_raw = &html[after_a..tag_end];

        let Some(rel_close) = lower[tag_end + 1..].find("</a>") else {
            break;
        };
        let close_start = tag_end + 1 + rel_close;
        let inner_text = unescape_html(html[tag_end + 1..close_start].trim());
        cursor = close_start + 4;

        let attrs = parse_html_attributes(attrs_raw);
        let Some(Some(href)) = attrs.get("href") else {
            continue;
        };

        let resolved_url = match &base_url {
            Some(base) => base
                .join(href)
                .map(|u| u.to_string())
                .unwrap_or_else(|_| href.clone()),
            None => href.clone(),
        };

        let mut hashes = BTreeMap::new();
        if let Some((_, frag)) = resolved_url.split_once('#') {
            extract_hashes_from_fragment(frag, &mut hashes);
        }
        let clean_url = strip_fragment(&resolved_url);

        let filename = if !inner_text.is_empty() {
            inner_text
        } else {
            clean_url.rsplit('/').next().unwrap_or("").to_string()
        };
        if filename.is_empty() {
            continue;
        }

        let requires_python = attrs
            .get("data-requires-python")
            .and_then(|v| v.clone())
            .filter(|s| !s.is_empty());

        let yanked = match attrs.get("data-yanked") {
            None => None,
            Some(None) => Some(YankedValue::Bool(true)),
            Some(Some(reason)) if reason.is_empty() => Some(YankedValue::Bool(true)),
            Some(Some(reason)) => Some(YankedValue::Reason(reason.clone())),
        };

        let upload_time_raw = attrs
            .get("data-upload-time")
            .and_then(|v| v.clone())
            .filter(|s| !s.is_empty());
        let upload_time = upload_time_raw
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc));

        let core_metadata = attrs
            .get("data-core-metadata")
            .or_else(|| attrs.get("data-dist-info-metadata"))
            .map(|opt| match opt {
                None => Value::Bool(true),
                Some(s) if s.eq_ignore_ascii_case("true") || s.is_empty() => Value::Bool(true),
                Some(s) if s.eq_ignore_ascii_case("false") => Value::Bool(false),
                Some(s) => {
                    if let Some((alg, hex)) = s.split_once('=') {
                        let mut m = Map::new();
                        m.insert(alg.to_ascii_lowercase(), Value::String(hex.to_string()));
                        Value::Object(m)
                    } else {
                        Value::Bool(true)
                    }
                }
            });

        entries.push(PypiFileEntry {
            filename,
            upstream_url: clean_url,
            hashes,
            requires_python,
            yanked,
            upload_time,
            upload_time_raw,
            core_metadata,
        });
    }

    entries
}

fn render_pep691_json(
    state: &ProtocolState,
    normalized_pkg: &str,
    files: &[PypiFileEntry],
    versions: &[String],
    base_url: &str,
) -> std::result::Result<Vec<u8>, PkgwallError> {
    let mut json_files = Vec::with_capacity(files.len());
    for f in files {
        let encoded =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(f.upstream_url.as_bytes());
        bounded_insert(
            &state.pypi_allowed_urls,
            MAX_DIGEST_CACHE_ENTRIES,
            f.upstream_url.clone(),
            (),
        );
        if let Some(sha256) = f.hashes.get("sha256") {
            cache_package_digest(state, &encoded, sha256);
        }
        let rewritten_url = format!("{base_url}/pypi/packages/{encoded}/{}", f.filename);

        let mut obj = Map::new();
        obj.insert("filename".to_string(), Value::String(f.filename.clone()));
        obj.insert("url".to_string(), Value::String(rewritten_url));
        let hashes_map: Map<String, Value> = f
            .hashes
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        obj.insert("hashes".to_string(), Value::Object(hashes_map));

        if let Some(ref rp) = f.requires_python {
            obj.insert("requires-python".to_string(), Value::String(rp.clone()));
        }
        if let Some(ref yanked) = f.yanked {
            if yanked.is_yanked() {
                match yanked {
                    YankedValue::Bool(b) => {
                        obj.insert("yanked".to_string(), Value::Bool(*b));
                    }
                    YankedValue::Reason(r) => {
                        obj.insert("yanked".to_string(), Value::String(r.clone()));
                    }
                }
            }
        }
        if let Some(ref ut) = f.upload_time_raw {
            obj.insert("upload-time".to_string(), Value::String(ut.clone()));
        }
        if let Some(ref cm) = f.core_metadata {
            obj.insert("core-metadata".to_string(), cm.clone());
        }

        json_files.push(Value::Object(obj));
    }

    let doc = serde_json::json!({
        "meta": { "api-version": "1.1" },
        "name": normalized_pkg,
        "versions": versions,
        "files": json_files,
    });

    serde_json::to_vec(&doc).map_err(|e| PkgwallError::Internal(e.to_string()))
}

fn render_pep503_html(
    state: &ProtocolState,
    normalized_pkg: &str,
    files: &[PypiFileEntry],
    base_url: &str,
) -> String {
    let escaped_name = escape_html(normalized_pkg);
    let mut html = format!(
        "<!DOCTYPE html>\n<html>\n<head>\n<meta name=\"pypi:repository-version\" content=\"1.1\">\n<title>Links for {escaped_name}</title>\n</head>\n<body>\n<h1>Links for {escaped_name}</h1>\n"
    );

    for f in files {
        let encoded =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(f.upstream_url.as_bytes());
        bounded_insert(
            &state.pypi_allowed_urls,
            MAX_DIGEST_CACHE_ENTRIES,
            f.upstream_url.clone(),
            (),
        );
        if let Some(sha256) = f.hashes.get("sha256") {
            cache_package_digest(state, &encoded, sha256);
        }

        let fragment = if let Some(sha256) = f.hashes.get("sha256") {
            format!("#sha256={sha256}")
        } else if let Some((alg, hex)) = f.hashes.iter().next() {
            format!("#{alg}={hex}")
        } else {
            String::new()
        };

        let href = format!(
            "{base_url}/pypi/packages/{encoded}/{}{fragment}",
            f.filename
        );
        html.push_str("<a href=\"");
        html.push_str(&escape_html(&href));
        html.push('"');

        if let Some(ref rp) = f.requires_python {
            html.push_str(" data-requires-python=\"");
            html.push_str(&escape_html(rp));
            html.push('"');
        }
        if let Some(ref yanked) = f.yanked {
            match yanked {
                YankedValue::Bool(true) => {
                    html.push_str(" data-yanked");
                }
                YankedValue::Reason(reason) => {
                    html.push_str(" data-yanked=\"");
                    html.push_str(&escape_html(reason));
                    html.push('"');
                }
                YankedValue::Bool(false) => {}
            }
        }
        if let Some(ref cm) = f.core_metadata {
            match cm {
                Value::Bool(true) => {
                    html.push_str(" data-core-metadata=\"true\"");
                }
                Value::Object(obj) => {
                    if let Some((alg, val)) = obj.iter().next() {
                        if let Some(hex) = val.as_str() {
                            html.push_str(" data-core-metadata=\"");
                            html.push_str(&escape_html(&format!("{alg}={hex}")));
                            html.push('"');
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(ref ut) = f.upload_time_raw {
            html.push_str(" data-upload-time=\"");
            html.push_str(&escape_html(ut));
            html.push('"');
        }

        html.push('>');
        html.push_str(&escape_html(&f.filename));
        html.push_str("</a><br/>\n");
    }

    html.push_str("</body>\n</html>\n");
    html
}

async fn handle_simple_package(
    State(state): State<ProtocolState>,
    method: Method,
    Path(package): Path<String>,
    headers: HeaderMap,
    ctx: Option<axum::Extension<RequestContext>>,
) -> Response {
    let normalized = match normalize_pep503(&package) {
        Ok(n) => n,
        Err(msg) => return error_response(PkgwallError::BadRequest(msg)),
    };
    let caller = ctx.as_ref().map(|axum::Extension(c)| c);

    let upstream_base = state.config.upstreams.pypi.url.trim_end_matches('/');
    let upstream_url = format!("{upstream_base}/simple/{normalized}/");

    let hosted_index_path = format!("pypi/hosted/{normalized}.json");
    let hosted_entries: Vec<HostedPypiEntry> = match load_cached_artifact_bytes(
        &state,
        Ecosystem::Pypi,
        &hosted_index_path,
        MAX_SIMPLE_BYTES,
    )
    .await
    {
        Some((_, b)) => serde_json::from_slice(&b).unwrap_or_default(),
        None => Vec::new(),
    };

    let mut req = FetchRequest::new(
        Ecosystem::Pypi,
        format!("pypi/simple/{normalized}"),
        &upstream_url,
        &normalized,
    );
    req.metadata_ttl_secs = Some(state.config.upstreams.pypi.metadata_ttl_secs);
    req.stale_while_revalidate_secs = state.config.upstreams.pypi.stale_while_revalidate_secs;
    req.is_immutable_blob = false;
    req.default_content_type = MIME_SIMPLE_JSON.to_string();
    req.headers.insert(
        header::ACCEPT,
        HeaderValue::from_static(
            "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.9, text/html;q=0.8",
        ),
    );
    apply_pypi_auth(&mut req.headers, &headers, &upstream_url, &state);

    let upstream_res = match state.proxy.fetch_bytes(req.clone(), MAX_SIMPLE_BYTES).await {
        Ok(res) => Ok(res),
        Err(PkgwallError::Upstream {
            status: 406 | 415, ..
        }) => {
            req.cache_path = format!("pypi/simple/{normalized}.html");
            req.default_content_type = MIME_SIMPLE_HTML.to_string();
            req.headers.insert(
                header::ACCEPT,
                HeaderValue::from_static("application/vnd.pypi.simple.v1+html, text/html"),
            );
            state.proxy.fetch_bytes(req, MAX_SIMPLE_BYTES).await
        }
        Err(e) => Err(e),
    };

    let (cache_status, mut files, raw_hash) = match upstream_res {
        Ok((meta, body_bytes)) => {
            let is_json = meta.content_type.to_ascii_lowercase().contains("json")
                || body_bytes
                    .iter()
                    .find(|b| !b.is_ascii_whitespace())
                    .is_some_and(|b| *b == b'{');

            let parsed_files = if is_json {
                match parse_pep691_json(&body_bytes, &upstream_url) {
                    Some((_, f)) => f,
                    None => {
                        return error_response(PkgwallError::Upstream {
                            status: 502,
                            message: "invalid PEP 691 JSON from upstream".to_string(),
                        });
                    }
                }
            } else {
                let html_str = String::from_utf8_lossy(&body_bytes);
                parse_pep503_html(&html_str, &upstream_url)
            };
            let raw_h = meta
                .digest
                .map(|d| d.hex().to_string())
                .unwrap_or_else(|| BlobDigest::from_bytes(&body_bytes).hex().to_string());
            (meta.cache_status, parsed_files, raw_h)
        }
        Err(_err) if !hosted_entries.is_empty() => (
            CacheStatus::Hit,
            Vec::new(),
            format!("hosted-{}", hosted_entries.len()),
        ),
        Err(e) => return error_response(e),
    };

    for h in hosted_entries {
        let mut hashes = BTreeMap::new();
        hashes.insert("sha256".to_string(), h.sha256);
        let upload_time = DateTime::parse_from_rfc3339(&h.upload_time)
            .ok()
            .map(|dt| dt.with_timezone(&Utc));
        if !files.iter().any(|f| f.filename == h.filename) {
            files.push(PypiFileEntry {
                filename: h.filename.clone(),
                upstream_url: format!("{upstream_base}/packages/{normalized}/{}", h.filename),
                hashes,
                requires_python: h.requires_python,
                yanked: None,
                upload_time,
                upload_time_raw: Some(h.upload_time),
                core_metadata: None,
            });
        }
    }

    let base_url = state.base_url(&headers);
    let want_json = wants_pep691_json(&headers);
    let policy_gen = state.firewall.policy_generation();
    let policy = state.firewall.policy();
    let can_use_rewritten_cache = !policy.quarantine.enabled
        && state.metadata.advisory_count().await.unwrap_or(0) == 0
        && state
            .metadata
            .list_waivers(false)
            .await
            .map(|w| w.is_empty())
            .unwrap_or(false);
    let rewritten_key =
        format!("pypi/simple/{normalized}|{raw_hash}|{policy_gen}|{base_url}|{want_json}");

    if can_use_rewritten_cache {
        if let Some(cached) = state.rewritten_meta_cache.get(&rewritten_key) {
            if let Some(inm) = headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
            {
                if etag_matches(inm, &cached.etag) {
                    return Response::builder()
                        .status(StatusCode::NOT_MODIFIED)
                        .header(header::ETAG, &cached.etag)
                        .header(
                            HeaderName::from_static("x-pkgwall-cache"),
                            cache_status.as_str(),
                        )
                        .body(Body::empty())
                        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
                }
            }
            let len = cached.payload.len();
            let body = if method == Method::HEAD {
                Body::empty()
            } else {
                Body::from(cached.payload.clone())
            };
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, &cached.content_type)
                .header(header::CONTENT_LENGTH, len.to_string())
                .header(header::ETAG, &cached.etag)
                .header(
                    HeaderName::from_static("x-pkgwall-cache"),
                    cache_status.as_str(),
                )
                .body(body)
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
    }

    let mut unique_inputs: Vec<PackageEvaluationInput> = Vec::new();
    let mut file_eval_keys: Vec<(String, Option<String>, Option<i64>)> =
        Vec::with_capacity(files.len());
    let mut key_to_idx: HashMap<(String, Option<String>, Option<i64>), usize> = HashMap::new();
    let mut parsed_versions: Vec<String> = Vec::with_capacity(files.len());

    for f in &files {
        let version = extract_package_and_version_from_filename(&f.filename, Some(&normalized))
            .map(|(_, v)| v)
            .unwrap_or_else(|| "0.0.0".to_string());
        let sha256_hex = f.hashes.get("sha256").cloned();
        let cache_key = (
            version.clone(),
            sha256_hex.clone(),
            f.upload_time.map(|dt| dt.timestamp()),
        );
        if !key_to_idx.contains_key(&cache_key) {
            let idx = unique_inputs.len();
            key_to_idx.insert(cache_key.clone(), idx);
            let mut input = PackageEvaluationInput::new(Ecosystem::Pypi, &normalized, &version);
            input.digest = sha256_hex.as_ref().map(|h| format!("sha256:{h}"));
            input.published_at = f.upload_time;
            apply_caller_context(&mut input, caller);
            unique_inputs.push(input);
        }
        parsed_versions.push(version);
        file_eval_keys.push(cache_key);
    }

    let decisions = match state.firewall.evaluate_batch(&unique_inputs).await {
        Ok(d) => d,
        Err(e) => return error_response(e),
    };

    let mut allowed_files = Vec::with_capacity(files.len());
    let mut allowed_versions = Vec::new();
    let mut seen_versions = HashSet::new();

    for ((f, version), key) in files.into_iter().zip(parsed_versions).zip(file_eval_keys) {
        let idx = key_to_idx[&key];
        if !decisions[idx].outcome.is_blocked() {
            if seen_versions.insert(version.clone()) {
                allowed_versions.push(version);
            }
            allowed_files.push(f);
        }
    }

    let (content_type, payload) = if want_json {
        match render_pep691_json(
            &state,
            &normalized,
            &allowed_files,
            &allowed_versions,
            &base_url,
        ) {
            Ok(bytes) => (MIME_SIMPLE_JSON, Bytes::from(bytes)),
            Err(e) => return error_response(e),
        }
    } else {
        let html = render_pep503_html(&state, &normalized, &allowed_files, &base_url);
        (MIME_SIMPLE_HTML, Bytes::from(html.into_bytes()))
    };

    let etag = compute_etag(&payload);
    if can_use_rewritten_cache {
        state.cache_rewritten_meta(
            rewritten_key,
            CachedRewrittenMeta {
                payload: payload.clone(),
                content_type: content_type.to_string(),
                etag: etag.clone(),
            },
        );
    }

    if let Some(inm) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        if etag_matches(inm, &etag) {
            return Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(header::ETAG, &etag)
                .header(
                    HeaderName::from_static("x-pkgwall-cache"),
                    cache_status.as_str(),
                )
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
    }

    let len = payload.len();
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(payload)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::ETAG, &etag)
        .header(
            HeaderName::from_static("x-pkgwall-cache"),
            cache_status.as_str(),
        )
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[derive(Debug, Deserialize)]
struct DownloadQuery {
    sha256: Option<String>,
}

fn decode_upstream_url(encoded: &str) -> std::result::Result<String, String> {
    let raw_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(encoded))
        .map_err(|_| "invalid base64url upstream URL".to_string())?;
    let url_str = String::from_utf8(raw_bytes).map_err(|_| "non-UTF8 upstream URL".to_string())?;
    let parsed = Url::parse(&url_str).map_err(|_| "malformed upstream URL".to_string())?;
    match parsed.scheme() {
        "http" | "https" => Ok(parsed.to_string()),
        other => Err(format!("unsupported upstream URL scheme: {other}")),
    }
}

fn is_allowed_pypi_upstream_url(state: &ProtocolState, target_url: &str) -> bool {
    if state.pypi_allowed_urls.contains_key(target_url) {
        return true;
    }
    let Ok(parsed) = Url::parse(target_url) else {
        return false;
    };
    let host = parsed.host_str().unwrap_or("");
    if host.eq_ignore_ascii_case("files.pythonhosted.org") && parsed.scheme() == "https" {
        return true;
    }
    if let Ok(cfg_url) = Url::parse(&state.config.upstreams.pypi.url) {
        if parsed.scheme() == cfg_url.scheme()
            && parsed.host_str() == cfg_url.host_str()
            && parsed.port_or_known_default() == cfg_url.port_or_known_default()
        {
            return true;
        }
    }
    false
}

async fn handle_package_download(
    State(state): State<ProtocolState>,
    method: Method,
    Path((encoded_upstream, filename)): Path<(String, String)>,
    Query(query): Query<DownloadQuery>,
    headers: HeaderMap,
    ctx: Option<axum::Extension<RequestContext>>,
) -> Response {
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
        || filename.contains('\0')
    {
        return error_response(PkgwallError::BadRequest(format!(
            "invalid package filename: {filename}"
        )));
    }

    let upstream_url = match decode_upstream_url(&encoded_upstream) {
        Ok(u) => u,
        Err(msg) => return error_response(PkgwallError::BadRequest(msg)),
    };

    if !is_allowed_pypi_upstream_url(&state, &upstream_url) {
        return error_response(PkgwallError::BadRequest(format!(
            "disallowed PyPI upstream host in download URL: {upstream_url}"
        )));
    }

    let caller = ctx.as_ref().map(|axum::Extension(c)| c);
    let (pkg_name, version) = extract_package_and_version_from_filename(&filename, None)
        .unwrap_or_else(|| ("unknown".to_string(), "0.0.0".to_string()));
    let cache_path = format!("pypi/packages/{pkg_name}/{filename}");

    let mut expected_digest: Option<BlobDigest> = None;
    if let Some(ref q_sha) = query.sha256 {
        match BlobDigest::from_hex(q_sha) {
            Ok(d) => expected_digest = Some(d),
            Err(e) => return error_response(e),
        }
    } else if let Some(entry) = state.pypi_digest_cache.get(&encoded_upstream) {
        expected_digest = Some(entry.clone());
    } else if let Ok(Some(artifact)) = state
        .metadata
        .get_artifact(Ecosystem::Pypi, &cache_path)
        .await
    {
        expected_digest = Some(artifact.digest);
    }

    let mut eval_input = PackageEvaluationInput::new(Ecosystem::Pypi, &pkg_name, &version);
    eval_input.digest = expected_digest.as_ref().map(BlobDigest::prefixed);
    apply_caller_context(&mut eval_input, caller);

    let decision = match state.firewall.evaluate(&eval_input).await {
        Ok(d) => d,
        Err(e) => return error_response(e),
    };
    if let Err(e) = state.firewall.record_decision(&eval_input, &decision).await {
        return error_response(e);
    }
    if decision.outcome.is_blocked() {
        return error_response(PkgwallError::FirewallBlocked {
            decision: Box::new(decision),
        });
    }

    let range = match headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        Some(raw) => match ByteRange::parse_header(raw, None) {
            Ok(r) => Some(r),
            Err(e) => return error_response(e),
        },
        None => None,
    };

    let mut req = FetchRequest::new(Ecosystem::Pypi, cache_path, &upstream_url, &pkg_name);
    req.version = Some(version);
    req.expected_digest = expected_digest;
    req.is_immutable_blob = true;
    req.metadata_ttl_secs = None;
    req.range = range;
    req.default_content_type = "application/octet-stream".to_string();
    apply_pypi_auth(&mut req.headers, &headers, &upstream_url, &state);

    if method == Method::HEAD {
        match state.proxy.head(req).await {
            Ok(meta) => {
                let mut builder = Response::builder()
                    .status(StatusCode::from_u16(meta.status).unwrap_or(StatusCode::OK))
                    .header(header::CONTENT_TYPE, &meta.content_type)
                    .header(header::ACCEPT_RANGES, "bytes")
                    .header(
                        HeaderName::from_static("x-pkgwall-cache"),
                        meta.cache_status.as_str(),
                    );
                if let Some(len) = meta.content_length {
                    builder = builder.header(header::CONTENT_LENGTH, len.to_string());
                }
                if let Some(ref etag) = meta.etag {
                    builder = builder.header(header::ETAG, etag);
                }
                if let Some(ref digest) = meta.digest {
                    builder = builder.header(
                        HeaderName::from_static("x-pkgwall-digest"),
                        digest.prefixed(),
                    );
                }
                return builder
                    .body(Body::empty())
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }
            Err(e) => return error_response(e),
        }
    }

    match state.proxy.fetch_stream(req).await {
        Ok(resp) => stream_fetch_response(resp),
        Err(e) => error_response(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::Request;
    use bytes::Bytes;
    use futures_util::stream;
    use pkgwall_core::{
        AdvisoryRecord, AuditEvent, AuditQuery, BlobMeta, BlobStore, ByteStream, CacheStats,
        CacheStatus, CachedArtifact, DecisionOutcome, FetchResponse, FetchResponseMeta,
        FirewallDecision, FirewallEvaluator, MetadataStore, PkgwallConfig, PolicyConfig,
        PolicyViolation, ProxyEngine, RawUpstreamResponse, Result as CoreResult, Severity,
        Telemetry, ViolationCategory, WaiverRecord,
    };
    use std::future::Future;
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt;

    struct MockBlobStore;

    impl BlobStore for MockBlobStore {
        fn exists<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _digest: &'life1 BlobDigest,
        ) -> Pin<Box<dyn Future<Output = CoreResult<bool>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(false) })
        }
        fn head<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _digest: &'life1 BlobDigest,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Option<BlobMeta>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(None) })
        }
        fn get_stream<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _digest: &'life1 BlobDigest,
            _range: Option<ByteRange>,
        ) -> Pin<Box<dyn Future<Output = CoreResult<(BlobMeta, ByteStream)>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(PkgwallError::NotFound("unused".into())) })
        }
        fn put_stream<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _stream: ByteStream,
            _expected_digest: Option<&'life1 BlobDigest>,
        ) -> Pin<Box<dyn Future<Output = CoreResult<BlobMeta>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(PkgwallError::Internal("unused".into())) })
        }
        fn commit_temp_file<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _temp_path: &'life1 Path,
            _expected_digest: Option<&'life2 BlobDigest>,
        ) -> Pin<Box<dyn Future<Output = CoreResult<BlobMeta>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(PkgwallError::Internal("unused".into())) })
        }
        fn delete<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _digest: &'life1 BlobDigest,
        ) -> Pin<Box<dyn Future<Output = CoreResult<bool>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(false) })
        }
        fn list_digests<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Vec<BlobMeta>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn total_bytes<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = CoreResult<u64>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(0) })
        }
        fn temp_dir(&self) -> PathBuf {
            std::env::temp_dir()
        }
    }

    struct MockMetadataStore;

    impl MetadataStore for MockMetadataStore {
        fn get_artifact<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _ecosystem: Ecosystem,
            _path: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Option<CachedArtifact>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(None) })
        }
        fn upsert_artifact<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _artifact: &'life1 CachedArtifact,
        ) -> Pin<Box<dyn Future<Output = CoreResult<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(()) })
        }
        fn record_hit<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _ecosystem: Ecosystem,
            _path: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = CoreResult<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(()) })
        }
        fn delete_artifact<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _ecosystem: Ecosystem,
            _path: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = CoreResult<bool>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(false) })
        }
        fn list_artifacts<'life0, 'async_trait>(
            &'life0 self,
            _ecosystem: Option<Ecosystem>,
            _limit: usize,
            _offset: usize,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Vec<CachedArtifact>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn list_lru_artifacts<'life0, 'async_trait>(
            &'life0 self,
            _limit: usize,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Vec<CachedArtifact>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn upsert_advisories<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _advisories: &'life1 [AdvisoryRecord],
        ) -> Pin<Box<dyn Future<Output = CoreResult<usize>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(0) })
        }
        fn find_advisories<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _ecosystem: Ecosystem,
            _package_name: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Vec<AdvisoryRecord>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn advisory_count<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = CoreResult<u64>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(0) })
        }
        fn create_waiver<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _waiver: &'life1 WaiverRecord,
        ) -> Pin<Box<dyn Future<Output = CoreResult<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(()) })
        }
        fn list_waivers<'life0, 'async_trait>(
            &'life0 self,
            _include_revoked: bool,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Vec<WaiverRecord>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn find_matching_waiver<'life0, 'life1, 'life2, 'life3, 'async_trait>(
            &'life0 self,
            _ecosystem: Ecosystem,
            _package_name: &'life1 str,
            _version: &'life2 str,
            _rule_id: Option<&'life3 str>,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Option<WaiverRecord>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(None) })
        }
        fn revoke_waiver<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _id: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = CoreResult<bool>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(false) })
        }
        fn append_audit_event<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _event: &'life1 AuditEvent,
        ) -> Pin<Box<dyn Future<Output = CoreResult<i64>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(1) })
        }
        fn last_audit_hash<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = CoreResult<String>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(AuditEvent::GENESIS_HASH.to_string()) })
        }
        fn query_audit_events<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _query: &'life1 AuditQuery,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Vec<AuditEvent>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn all_audit_events_ordered<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = CoreResult<Vec<AuditEvent>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn stats<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = CoreResult<CacheStats>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(CacheStats::default()) })
        }
        fn health_check<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = CoreResult<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(()) })
        }
    }

    struct MockFirewall {
        policy: PolicyConfig,
        blocked: HashSet<(String, String)>,
        seen_inputs: Mutex<Vec<PackageEvaluationInput>>,
    }

    impl MockFirewall {
        fn new(blocked: Vec<(&str, &str)>) -> Self {
            Self {
                policy: PolicyConfig::default(),
                blocked: blocked
                    .into_iter()
                    .map(|(p, v)| (p.to_string(), v.to_string()))
                    .collect(),
                seen_inputs: Mutex::new(Vec::new()),
            }
        }
    }

    impl FirewallEvaluator for MockFirewall {
        fn evaluate<'life0, 'life1, 'async_trait>(
            &'life0 self,
            input: &'life1 PackageEvaluationInput,
        ) -> Pin<Box<dyn Future<Output = CoreResult<FirewallDecision>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.seen_inputs.lock().unwrap().push(input.clone());
                if self
                    .blocked
                    .contains(&(input.package_name.clone(), input.version.clone()))
                {
                    Ok(FirewallDecision {
                        outcome: DecisionOutcome::Block,
                        ecosystem: input.ecosystem,
                        package_name: input.package_name.clone(),
                        version: input.version.clone(),
                        violations: vec![PolicyViolation {
                            rule_id: "malware.known_malicious".to_string(),
                            category: ViolationCategory::Malware,
                            severity: Severity::Critical,
                            message: "blocked malicious wheel".to_string(),
                            reference_url: None,
                            advisory_id: None,
                        }],
                        waiver_id: None,
                        evaluated_at: Utc::now(),
                    })
                } else {
                    Ok(FirewallDecision::allow(
                        input.ecosystem,
                        input.package_name.clone(),
                        input.version.clone(),
                    ))
                }
            })
        }

        fn record_decision<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            input: &'life1 PackageEvaluationInput,
            decision: &'life2 FirewallDecision,
        ) -> Pin<Box<dyn Future<Output = CoreResult<AuditEvent>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                Ok(AuditEvent {
                    seq: 1,
                    id: "evt-1".to_string(),
                    timestamp: Utc::now(),
                    ecosystem: decision.ecosystem,
                    package_name: decision.package_name.clone(),
                    version: Some(decision.version.clone()),
                    action: "pull".to_string(),
                    outcome: decision.outcome,
                    rule_ids: vec![],
                    reason: decision.summary(),
                    actor: None,
                    client_ip: None,
                    waiver_id: None,
                    digest: input.digest.clone(),
                    prev_hash: AuditEvent::GENESIS_HASH.to_string(),
                    event_hash: "abc".to_string(),
                })
            })
        }

        fn policy(&self) -> Arc<PolicyConfig> {
            Arc::new(self.policy.clone())
        }
    }

    struct MockProxy {
        responses: Mutex<HashMap<String, (String, Bytes)>>,
        requests: Mutex<Vec<FetchRequest>>,
        reject_json_accept: bool,
    }

    impl MockProxy {
        fn new() -> Self {
            Self {
                responses: Mutex::new(HashMap::new()),
                requests: Mutex::new(Vec::new()),
                reject_json_accept: false,
            }
        }
    }

    impl ProxyEngine for MockProxy {
        fn fetch_stream<'life0, 'async_trait>(
            &'life0 self,
            req: FetchRequest,
        ) -> Pin<Box<dyn Future<Output = CoreResult<FetchResponse>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.requests.lock().unwrap().push(req.clone());
                let (ct, bytes) = self
                    .responses
                    .lock()
                    .unwrap()
                    .get(&req.upstream_url)
                    .cloned()
                    .ok_or_else(|| PkgwallError::NotFound(req.upstream_url.clone()))?;
                let len = bytes.len() as u64;
                let digest = BlobDigest::from_bytes(&bytes);
                let s: ByteStream = Box::pin(stream::iter(vec![Ok(bytes)]));
                Ok(FetchResponse {
                    meta: FetchResponseMeta {
                        status: 200,
                        content_type: ct,
                        content_length: Some(len),
                        total_size: Some(len),
                        range_resolved: None,
                        etag: None,
                        digest: Some(digest),
                        cache_status: CacheStatus::Miss,
                        extra_headers: HeaderMap::new(),
                    },
                    body: s,
                })
            })
        }

        fn fetch_bytes<'life0, 'async_trait>(
            &'life0 self,
            req: FetchRequest,
            _max_bytes: usize,
        ) -> Pin<
            Box<dyn Future<Output = CoreResult<(FetchResponseMeta, Bytes)>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.requests.lock().unwrap().push(req.clone());
                if self.reject_json_accept {
                    if let Some(acc) = req
                        .headers
                        .get(header::ACCEPT)
                        .and_then(|v| v.to_str().ok())
                    {
                        if acc.contains("json") {
                            return Err(PkgwallError::Upstream {
                                status: 406,
                                message: "Not Acceptable".to_string(),
                            });
                        }
                    }
                }
                let (ct, bytes) = self
                    .responses
                    .lock()
                    .unwrap()
                    .get(&req.upstream_url)
                    .cloned()
                    .ok_or_else(|| PkgwallError::NotFound(req.upstream_url.clone()))?;
                Ok((
                    FetchResponseMeta {
                        status: 200,
                        content_type: ct,
                        content_length: Some(bytes.len() as u64),
                        total_size: Some(bytes.len() as u64),
                        range_resolved: None,
                        etag: Some("\"simple-etag\"".to_string()),
                        digest: None,
                        cache_status: CacheStatus::Hit,
                        extra_headers: HeaderMap::new(),
                    },
                    bytes,
                ))
            })
        }

        fn head<'life0, 'async_trait>(
            &'life0 self,
            req: FetchRequest,
        ) -> Pin<Box<dyn Future<Output = CoreResult<FetchResponseMeta>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.requests.lock().unwrap().push(req.clone());
                let (ct, bytes) = self
                    .responses
                    .lock()
                    .unwrap()
                    .get(&req.upstream_url)
                    .cloned()
                    .ok_or_else(|| PkgwallError::NotFound(req.upstream_url.clone()))?;
                Ok(FetchResponseMeta {
                    status: 200,
                    content_type: ct,
                    content_length: Some(bytes.len() as u64),
                    total_size: Some(bytes.len() as u64),
                    range_resolved: None,
                    etag: None,
                    digest: None,
                    cache_status: CacheStatus::Hit,
                    extra_headers: HeaderMap::new(),
                })
            })
        }

        fn upstream_request_raw<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _method: Method,
            _url: &'life1 str,
            _headers: HeaderMap,
        ) -> Pin<Box<dyn Future<Output = CoreResult<RawUpstreamResponse>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(PkgwallError::Internal("unused".into())) })
        }

        fn is_airgapped(&self) -> bool {
            false
        }
    }

    fn test_state(
        cfg: PkgwallConfig,
        proxy: Arc<MockProxy>,
        fw: Arc<MockFirewall>,
    ) -> ProtocolState {
        ProtocolState::new(
            Arc::new(cfg),
            Arc::new(MockBlobStore),
            Arc::new(MockMetadataStore),
            proxy,
            fw,
            Arc::new(Telemetry::new()),
        )
    }

    #[test]
    fn test_pep503_normalization_and_filename_parsing() {
        assert_eq!(
            normalize_pep503("Flask_SQLAlchemy.v2").unwrap(),
            "flask-sqlalchemy-v2"
        );
        assert_eq!(
            normalize_pep503("zope..__interface").unwrap(),
            "zope-interface"
        );
        assert!(normalize_pep503("../bad").is_err());

        assert_eq!(
            extract_package_and_version_from_filename(
                "requests-2.31.0-py3-none-any.whl",
                Some("requests")
            )
            .unwrap(),
            ("requests".into(), "2.31.0".into())
        );
        assert_eq!(
            extract_package_and_version_from_filename(
                "scikit_learn-1.4.2.tar.gz",
                Some("scikit-learn")
            )
            .unwrap(),
            ("scikit-learn".into(), "1.4.2".into())
        );
        assert_eq!(
            extract_package_and_version_from_filename("scikit_learn-1.4.2.tar.gz", None).unwrap(),
            ("scikit-learn".into(), "1.4.2".into())
        );
    }

    #[tokio::test]
    async fn test_simple_pep691_upstream_negotiates_json_and_html() {
        let mut cfg = PkgwallConfig::default();
        cfg.server.public_url = Some("https://pkgwall.local".to_string());

        let sha_good = "a".repeat(64);
        let sha_bad = "b".repeat(64);
        let pep691 = serde_json::json!({
            "meta": { "api-version": "1.1" },
            "name": "my-pkg",
            "versions": ["1.0.0", "2.0.0"],
            "files": [
                {
                    "filename": "my_pkg-1.0.0-py3-none-any.whl",
                    "url": "https://files.pythonhosted.org/packages/aa/my_pkg-1.0.0-py3-none-any.whl",
                    "hashes": { "sha256": sha_good },
                    "requires-python": ">=3.9",
                    "yanked": "deprecated build",
                    "upload-time": "2024-05-01T10:00:00Z",
                    "core-metadata": { "sha256": "deadbeef" }
                },
                {
                    "filename": "my_pkg-2.0.0-py3-none-any.whl",
                    "url": "https://files.pythonhosted.org/packages/bb/my_pkg-2.0.0-py3-none-any.whl",
                    "hashes": { "sha256": sha_bad },
                    "upload-time": "2026-11-28T10:00:00Z"
                }
            ]
        });

        let proxy = Arc::new(MockProxy::new());
        proxy.responses.lock().unwrap().insert(
            "https://pypi.org/simple/my-pkg/".to_string(),
            (
                MIME_SIMPLE_JSON.to_string(),
                Bytes::from(pep691.to_string()),
            ),
        );
        let fw = Arc::new(MockFirewall::new(vec![("my-pkg", "2.0.0")]));
        let app = router().with_state(test_state(cfg, proxy, fw.clone()));

        // JSON request -> PEP 691 JSON
        let json_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/simple/My_Pkg/")
                    .header(header::ACCEPT, MIME_SIMPLE_JSON)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(json_resp.status(), StatusCode::OK);
        assert_eq!(
            json_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            MIME_SIMPLE_JSON
        );
        let doc: Value =
            serde_json::from_slice(&to_bytes(json_resp.into_body(), 65536).await.unwrap()).unwrap();
        assert_eq!(doc["name"], "my-pkg");
        assert_eq!(doc["files"].as_array().unwrap().len(), 1);
        let rewritten_url = doc["files"][0]["url"].as_str().unwrap();
        assert!(rewritten_url.starts_with("https://pkgwall.local/pypi/packages/"));
        assert!(rewritten_url.ends_with("/my_pkg-1.0.0-py3-none-any.whl"));
        assert_eq!(doc["files"][0]["hashes"]["sha256"], sha_good);
        assert_eq!(doc["files"][0]["requires-python"], ">=3.9");
        assert_eq!(doc["files"][0]["yanked"], "deprecated build");

        // HTML request -> PEP 503 HTML
        let html_resp = app
            .oneshot(
                Request::builder()
                    .uri("/simple/My.Pkg")
                    .header(header::ACCEPT, "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(html_resp.status(), StatusCode::OK);
        assert_eq!(
            html_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            MIME_SIMPLE_HTML
        );
        let html_body = String::from_utf8(
            to_bytes(html_resp.into_body(), 65536)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html_body.contains(&format!("#sha256={sha_good}")));
        assert!(html_body.contains("data-requires-python=\"&gt;=3.9\""));
        assert!(html_body.contains("data-yanked=\"deprecated build\""));
        assert!(!html_body.contains("2.0.0"));

        // Verify upload-time passed as published_at
        let inputs = fw.seen_inputs.lock().unwrap();
        assert!(inputs
            .iter()
            .any(|i| i.version == "1.0.0" && i.published_at.is_some()));
    }

    #[tokio::test]
    async fn test_simple_html_fallback_when_upstream_rejects_json() {
        let mut cfg = PkgwallConfig::default();
        cfg.server.public_url = Some("http://localhost:8080".to_string());

        let sha = "c".repeat(64);
        let html_upstream = format!(
            "<!DOCTYPE html><html><body>\
            <a href=\"../../packages/ab/demo-1.0.tar.gz#sha256={sha}\" data-requires-python=\"&gt;=3.8\" data-yanked>demo-1.0.tar.gz</a>\
            </body></html>"
        );
        let mut proxy = MockProxy::new();
        proxy.reject_json_accept = true;
        proxy.responses.lock().unwrap().insert(
            "https://pypi.org/simple/demo/".to_string(),
            ("text/html".to_string(), Bytes::from(html_upstream)),
        );
        let proxy = Arc::new(proxy);
        let fw = Arc::new(MockFirewall::new(vec![]));
        let app = router().with_state(test_state(cfg, proxy, fw));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/simple/demo/")
                    .header(header::ACCEPT, MIME_SIMPLE_JSON)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let doc: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 65536).await.unwrap()).unwrap();
        assert_eq!(doc["files"][0]["filename"], "demo-1.0.tar.gz");
        assert_eq!(doc["files"][0]["hashes"]["sha256"], sha);
        assert_eq!(doc["files"][0]["requires-python"], ">=3.8");
        assert_eq!(doc["files"][0]["yanked"], true);
    }

    #[tokio::test]
    async fn test_package_download_ssrf_firewall_and_streaming() {
        let proxy = Arc::new(MockProxy::new());
        let file_bytes = Bytes::from_static(b"wheel-archive-content");
        let digest = BlobDigest::from_bytes(&file_bytes);
        let upstream = "https://files.pythonhosted.org/packages/demo-1.0.0-py3-none-any.whl";
        proxy.responses.lock().unwrap().insert(
            upstream.to_string(),
            ("application/zip".to_string(), file_bytes.clone()),
        );

        let fw = Arc::new(MockFirewall::new(vec![("badpkg", "0.1.0")]));
        let app = router().with_state(test_state(PkgwallConfig::default(), proxy.clone(), fw));

        // Reject file:// scheme
        let bad_scheme =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"file:///etc/passwd");
        let ssrf_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/packages/{bad_scheme}/demo-1.0.0.tar.gz"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ssrf_resp.status(), StatusCode::BAD_REQUEST);

        // Blocked package -> 403
        let blocked_url = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(b"https://files.pythonhosted.org/packages/badpkg-0.1.0.tar.gz");
        let blocked_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/packages/{blocked_url}/badpkg-0.1.0.tar.gz"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked_resp.status(), StatusCode::FORBIDDEN);

        // Allowed package with sha256 query -> streams with expected_digest
        let encoded_good =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(upstream.as_bytes());
        let ok_resp = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/packages/{encoded_good}/demo-1.0.0-py3-none-any.whl?sha256={}",
                        digest.hex()
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert_eq!(
            to_bytes(ok_resp.into_body(), 4096).await.unwrap(),
            file_bytes
        );

        let reqs = proxy.requests.lock().unwrap();
        let last = reqs.last().unwrap();
        assert!(last.is_immutable_blob);
        assert_eq!(last.metadata_ttl_secs, None);
        assert_eq!(last.expected_digest, Some(digest));
    }

    #[tokio::test]
    async fn test_simple_populates_digest_cache_for_subsequent_download() {
        let mut cfg = PkgwallConfig::default();
        cfg.server.public_url = Some("https://pkgwall.test".to_string());

        let file_bytes = Bytes::from_static(b"cached-wheel-bytes");
        let digest = BlobDigest::from_bytes(&file_bytes);
        let upstream_file =
            "https://files.pythonhosted.org/packages/cc/cachepkg-1.0.0-py3-none-any.whl";
        let pep691 = serde_json::json!({
            "meta": { "api-version": "1.1" },
            "name": "cachepkg",
            "versions": ["1.0.0"],
            "files": [{
                "filename": "cachepkg-1.0.0-py3-none-any.whl",
                "url": upstream_file,
                "hashes": { "sha256": digest.hex() }
            }]
        });

        let proxy = Arc::new(MockProxy::new());
        {
            let mut res = proxy.responses.lock().unwrap();
            res.insert(
                "https://pypi.org/simple/cachepkg/".to_string(),
                (
                    MIME_SIMPLE_JSON.to_string(),
                    Bytes::from(pep691.to_string()),
                ),
            );
            res.insert(
                upstream_file.to_string(),
                ("application/zip".to_string(), file_bytes.clone()),
            );
        }

        let fw = Arc::new(MockFirewall::new(vec![]));
        let app = router().with_state(test_state(cfg, proxy.clone(), fw));

        let simple_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/simple/cachepkg/")
                    .header(header::ACCEPT, MIME_SIMPLE_JSON)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(simple_resp.status(), StatusCode::OK);
        let doc: Value =
            serde_json::from_slice(&to_bytes(simple_resp.into_body(), 65536).await.unwrap())
                .unwrap();
        let dl_url = doc["files"][0]["url"].as_str().unwrap();
        let rel_path = dl_url.strip_prefix("https://pkgwall.test/pypi").unwrap();

        let dl_resp = app
            .oneshot(
                Request::builder()
                    .uri(rel_path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_resp.status(), StatusCode::OK);
        assert_eq!(
            to_bytes(dl_resp.into_body(), 4096).await.unwrap(),
            file_bytes
        );

        let reqs = proxy.requests.lock().unwrap();
        assert_eq!(reqs.last().unwrap().expected_digest, Some(digest));
    }
}
