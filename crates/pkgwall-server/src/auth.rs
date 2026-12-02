use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use pkgwall_core::{OidcConfig, PkgwallConfig, RequestContext};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

use crate::ServerState;

const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthMethod {
    ApiToken,
    OidcJwt,
}

#[derive(Debug, Clone)]
pub struct AuthIdentity {
    pub subject: String,
    pub scopes: Vec<String>,
    pub method: AuthMethod,
}

#[derive(Debug)]
pub enum AuthError {
    Unauthorized(String),
    Forbidden(String),
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthorized(msg) => {
                let body = serde_json::json!({
                    "error": "unauthorized",
                    "message": msg,
                });
                (
                    StatusCode::UNAUTHORIZED,
                    [
                        (header::CONTENT_TYPE, "application/json"),
                        (header::WWW_AUTHENTICATE, "Bearer realm=\"pkgwall\""),
                    ],
                    body.to_string(),
                )
                    .into_response()
            }
            Self::Forbidden(msg) => {
                let body = serde_json::json!({
                    "error": "forbidden",
                    "message": msg,
                });
                (
                    StatusCode::FORBIDDEN,
                    [(header::CONTENT_TYPE, "application/json")],
                    body.to_string(),
                )
                    .into_response()
            }
        }
    }
}

/// Computes lowercase hex-encoded SHA-256 hash of a raw API token.
pub fn hash_token_hex(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Constant-time byte slice comparison.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Checks if any granted scope satisfies the required scope.
pub fn has_scope(granted: &[String], required: &str) -> bool {
    granted.iter().any(|s| scope_matches(s, required))
}

fn scope_matches(granted: &str, required: &str) -> bool {
    if granted == "*" || granted == required {
        return true;
    }
    if granted == "admin:*" && (required.starts_with("admin:") || required == "metrics:read") {
        return true;
    }
    if let Some(prefix) = granted.strip_suffix('*') {
        return required.starts_with(prefix);
    }
    false
}

struct CachedJwks {
    fetched_at: Instant,
    jwks: JwkSet,
}

pub struct AuthVerifier {
    config: Arc<PkgwallConfig>,
    jwks_cache: RwLock<Option<CachedJwks>>,
    http: reqwest::Client,
}

impl AuthVerifier {
    pub fn new(config: Arc<PkgwallConfig>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            config,
            jwks_cache: RwLock::new(None),
            http,
        }
    }

    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
    ) -> Result<Option<AuthIdentity>, AuthError> {
        let Some(raw_header) = headers.get(header::AUTHORIZATION) else {
            return Ok(None);
        };
        let header_str = raw_header
            .to_str()
            .map_err(|_| AuthError::Unauthorized("invalid Authorization header encoding".into()))?
            .trim();

        if let Some(token) = strip_scheme_ci(header_str, "bearer") {
            let token = token.trim();
            if token.is_empty() {
                return Err(AuthError::Unauthorized("empty bearer token".into()));
            }
            if let Some(identity) = self.verify_api_token(token, None) {
                return Ok(Some(identity));
            }
            if let Some(ref oidc) = self.config.auth.oidc {
                let identity = self.verify_jwt(token, oidc).await?;
                return Ok(Some(identity));
            }
            return Err(AuthError::Unauthorized("invalid bearer token".into()));
        }

        if let Some(encoded) = strip_scheme_ci(header_str, "basic") {
            let decoded_bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded.trim())
                .map_err(|_| AuthError::Unauthorized("invalid basic auth base64".into()))?;
            let decoded = String::from_utf8(decoded_bytes)
                .map_err(|_| AuthError::Unauthorized("invalid basic auth utf8".into()))?;
            let (user, pass) = decoded.split_once(':').ok_or_else(|| {
                AuthError::Unauthorized("malformed basic auth credentials".into())
            })?;

            let raw_token = if !pass.is_empty() { pass } else { user };
            let user_hint = (!user.is_empty() && !pass.is_empty()).then_some(user);
            if let Some(identity) = self.verify_api_token(raw_token, user_hint) {
                return Ok(Some(identity));
            }
            return Err(AuthError::Unauthorized("invalid basic credentials".into()));
        }

        Err(AuthError::Unauthorized(
            "unsupported Authorization scheme".into(),
        ))
    }

    fn verify_api_token(&self, raw_token: &str, user_hint: Option<&str>) -> Option<AuthIdentity> {
        let mut hasher = Sha256::new();
        hasher.update(raw_token.as_bytes());
        let actual_bytes: [u8; 32] = hasher.finalize().into();

        let mut matched: Option<AuthIdentity> = None;
        for token_cfg in &self.config.auth.tokens {
            let cleaned = token_cfg
                .sha256_hash
                .trim()
                .strip_prefix("sha256:")
                .unwrap_or(token_cfg.sha256_hash.trim());
            let Ok(expected_bytes) = hex::decode(cleaned) else {
                continue;
            };
            if constant_time_eq(&actual_bytes, &expected_bytes) && matched.is_none() {
                let subject = match user_hint {
                    Some(u) => format!("{}:{}", token_cfg.name, u),
                    None => token_cfg.name.clone(),
                };
                matched = Some(AuthIdentity {
                    subject,
                    scopes: token_cfg.scopes.clone(),
                    method: AuthMethod::ApiToken,
                });
            }
        }
        matched
    }

    async fn verify_jwt(&self, token: &str, oidc: &OidcConfig) -> Result<AuthIdentity, AuthError> {
        let header = decode_header(token)
            .map_err(|e| AuthError::Unauthorized(format!("invalid JWT header: {e}")))?;

        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&oidc.issuer]);
        validation.set_audience(&[&oidc.audience]);
        validation.validate_exp = true;

        let decoding_key = self.resolve_decoding_key(oidc, &header).await?;
        let token_data = decode::<Value>(token, &decoding_key, &validation)
            .map_err(|e| AuthError::Unauthorized(format!("JWT validation failed: {e}")))?;

        let claims = &token_data.claims;
        let subject = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .unwrap_or("oidc-subject")
            .to_string();
        let scopes = extract_jwt_scopes(claims);

        Ok(AuthIdentity {
            subject,
            scopes,
            method: AuthMethod::OidcJwt,
        })
    }

    async fn resolve_decoding_key(
        &self,
        oidc: &OidcConfig,
        header: &jsonwebtoken::Header,
    ) -> Result<DecodingKey, AuthError> {
        match header.alg {
            Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512 => {
                let secret = oidc
                    .hs256_secret
                    .as_deref()
                    .ok_or_else(|| AuthError::Unauthorized("HS256 secret not configured".into()))?;
                Ok(DecodingKey::from_secret(secret.as_bytes()))
            }
            Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA => {
                if let Some(ref pem) = oidc.public_key_pem {
                    return decoding_key_from_pem(pem, header.alg);
                }
                if let Some(ref jwks_url) = oidc.jwks_url {
                    return self
                        .decoding_key_from_jwks(jwks_url, header.kid.as_deref())
                        .await;
                }
                Err(AuthError::Unauthorized(
                    "no OIDC public key or JWKS URL configured".into(),
                ))
            }
        }
    }

    async fn decoding_key_from_jwks(
        &self,
        jwks_url: &str,
        kid: Option<&str>,
    ) -> Result<DecodingKey, AuthError> {
        if self.config.server.airgapped {
            return Err(AuthError::Unauthorized(
                "JWKS fetch blocked in air-gapped mode".into(),
            ));
        }

        // Check fresh cache first.
        {
            let guard = self.jwks_cache.read().await;
            if let Some(ref cached) = *guard {
                if cached.fetched_at.elapsed() < JWKS_CACHE_TTL {
                    if let Some(key) = find_jwk(&cached.jwks, kid)? {
                        return Ok(key);
                    }
                }
            }
        }

        // Fetch and refresh JWKS cache.
        let resp = self
            .http
            .get(jwks_url)
            .send()
            .await
            .map_err(|e| AuthError::Unauthorized(format!("JWKS fetch failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(AuthError::Unauthorized(format!(
                "JWKS endpoint returned HTTP {}",
                resp.status()
            )));
        }
        let jwks: JwkSet = resp
            .json()
            .await
            .map_err(|e| AuthError::Unauthorized(format!("invalid JWKS JSON: {e}")))?;

        let key = find_jwk(&jwks, kid)?
            .ok_or_else(|| AuthError::Unauthorized("matching JWK kid not found".into()))?;

        let mut guard = self.jwks_cache.write().await;
        *guard = Some(CachedJwks {
            fetched_at: Instant::now(),
            jwks,
        });
        Ok(key)
    }
}

fn find_jwk(jwks: &JwkSet, kid: Option<&str>) -> Result<Option<DecodingKey>, AuthError> {
    let jwk = match kid {
        Some(k) => jwks.find(k),
        None => jwks.keys.first(),
    };
    match jwk {
        Some(j) => DecodingKey::from_jwk(j)
            .map(Some)
            .map_err(|e| AuthError::Unauthorized(format!("invalid JWK key: {e}"))),
        None => Ok(None),
    }
}

fn decoding_key_from_pem(pem: &str, alg: Algorithm) -> Result<DecodingKey, AuthError> {
    match alg {
        Algorithm::ES256 | Algorithm::ES384 => DecodingKey::from_ec_pem(pem.as_bytes()),
        Algorithm::EdDSA => DecodingKey::from_ed_pem(pem.as_bytes()),
        _ => DecodingKey::from_rsa_pem(pem.as_bytes()),
    }
    .map_err(|e| AuthError::Unauthorized(format!("invalid OIDC public key PEM: {e}")))
}

fn extract_jwt_scopes(claims: &Value) -> Vec<String> {
    let mut scopes = Vec::new();
    for field in ["scope", "scp", "roles"] {
        match claims.get(field) {
            Some(Value::String(s)) => {
                for item in s.split_whitespace() {
                    if !item.is_empty() {
                        scopes.push(item.to_string());
                    }
                }
            }
            Some(Value::Array(arr)) => {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        if !s.is_empty() {
                            scopes.push(s.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    scopes
}

fn strip_scheme_ci<'a>(header: &'a str, scheme: &str) -> Option<&'a str> {
    let prefix_len = scheme.len();
    if header.len() > prefix_len
        && header.is_char_boundary(prefix_len)
        && header[..prefix_len].eq_ignore_ascii_case(scheme)
        && header.as_bytes()[prefix_len].is_ascii_whitespace()
    {
        Some(&header[prefix_len + 1..])
    } else {
        None
    }
}

enum RoutePolicy {
    Public,
    AnonymousPullable { required_scope: &'static str },
    RequireAny(&'static [&'static str]),
}

fn classify_route(method: &Method, path: &str) -> RoutePolicy {
    if path == "/healthz" || path == "/readyz" {
        return RoutePolicy::Public;
    }
    if path == "/metrics" {
        return RoutePolicy::RequireAny(&["metrics:read", "admin:*"]);
    }
    if path == "/api/v1/stats" {
        return RoutePolicy::RequireAny(&[
            "metrics:read",
            "admin:audit",
            "admin:waiver",
            "admin:policy",
            "admin:*",
        ]);
    }
    if path == "/api/v1/audit" || path == "/api/v1/audit/verify" {
        return RoutePolicy::RequireAny(&["admin:audit", "admin:*"]);
    }
    if path == "/api/v1/waivers" || path.starts_with("/api/v1/waivers/") {
        return RoutePolicy::RequireAny(&["admin:waiver", "admin:*"]);
    }
    if path == "/api/v1/policy/check" || path == "/api/v1/policy/check-batch" {
        return RoutePolicy::RequireAny(&["admin:policy", "admin:audit", "admin:*"]);
    }
    if path == "/api/v1/policy/reload" {
        return RoutePolicy::RequireAny(&["admin:policy", "admin:*"]);
    }

    let is_write = matches!(
        *method,
        Method::PUT | Method::POST | Method::PATCH | Method::DELETE
    );
    let protocol_scopes: Option<(&'static str, &'static [&'static str])> =
        if path == "/v2" || path.starts_with("/v2/") {
            Some(("pull:oci", &["push:oci", "push:*", "admin:*"]))
        } else if path == "/npm" || path.starts_with("/npm/") {
            Some(("pull:npm", &["push:npm", "push:*", "admin:*"]))
        } else if path == "/pypi" || path.starts_with("/pypi/") {
            Some(("pull:pypi", &["push:pypi", "push:*", "admin:*"]))
        } else if path == "/cargo" || path.starts_with("/cargo/") {
            Some(("pull:cargo", &["push:cargo", "push:*", "admin:*"]))
        } else if path == "/maven" || path.starts_with("/maven/") {
            Some(("pull:maven", &["push:maven", "push:*", "admin:*"]))
        } else if path == "/go" || path.starts_with("/go/") {
            Some(("pull:go", &["push:go", "push:*", "admin:*"]))
        } else if path == "/nuget" || path.starts_with("/nuget/") {
            Some(("pull:nuget", &["push:nuget", "push:*", "admin:*"]))
        } else {
            None
        };

    if let Some((pull_scope, push_scopes)) = protocol_scopes {
        return if is_write {
            RoutePolicy::RequireAny(push_scopes)
        } else {
            RoutePolicy::AnonymousPullable {
                required_scope: pull_scope,
            }
        };
    }

    RoutePolicy::RequireAny(&["admin:*"])
}

fn extract_client_ip<B>(req: &Request<B>) -> Option<String> {
    if let Some(xff) = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    {
        if let Some(first) = xff
            .split(',')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(first.to_string());
        }
    }
    if let Some(xri) = req.headers().get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let trimmed = xri.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip().to_string())
}

pub async fn auth_middleware(
    State(state): State<ServerState>,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response, AuthError> {
    let client_ip = extract_client_ip(&req);

    if !state.config.auth.enabled {
        req.extensions_mut().insert(RequestContext {
            actor: None,
            client_ip,
            scopes: Vec::new(),
        });
        return Ok(next.run(req).await);
    }

    let policy = classify_route(req.method(), req.uri().path());
    if matches!(policy, RoutePolicy::Public) {
        req.extensions_mut().insert(RequestContext {
            actor: None,
            client_ip,
            scopes: Vec::new(),
        });
        return Ok(next.run(req).await);
    }

    let identity = state.auth.authenticate(req.headers()).await?;

    match policy {
        RoutePolicy::Public => {}
        RoutePolicy::AnonymousPullable { required_scope } => {
            if let Some(ref id) = identity {
                if !has_scope(&id.scopes, required_scope) {
                    return Err(AuthError::Forbidden(format!(
                        "missing required scope '{required_scope}'"
                    )));
                }
            } else if !state.config.auth.allow_anonymous_pulls {
                return Err(AuthError::Unauthorized(format!(
                    "authentication required for '{required_scope}'"
                )));
            }
        }
        RoutePolicy::RequireAny(required_scopes) => {
            let id = identity
                .as_ref()
                .ok_or_else(|| AuthError::Unauthorized("authentication required".to_string()))?;
            if !required_scopes
                .iter()
                .any(|req_s| has_scope(&id.scopes, req_s))
            {
                return Err(AuthError::Forbidden(format!(
                    "missing required scope (one of: {})",
                    required_scopes.join(", ")
                )));
            }
        }
    }

    let ctx = if let Some(ref id) = identity {
        RequestContext {
            actor: Some(id.subject.clone()),
            client_ip,
            scopes: id.scopes.clone(),
        }
    } else {
        RequestContext {
            actor: None,
            client_ip,
            scopes: Vec::new(),
        }
    };
    req.extensions_mut().insert(ctx);

    if let Some(id) = identity {
        req.extensions_mut().insert(id);
    }

    Ok(next.run(req).await)
}
