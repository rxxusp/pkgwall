# Configuration & Policy Reference

`pkgwall` reads `pkgwall.toml` (server, storage, metadata, upstreams, auth, observability) and an optional `policy.toml` referenced via `policy_path` (or inline `[policy]`). If no config file is provided or present, `pkgwall serve` starts with zero-config defaults (`127.0.0.1:8080`, local CAS at `./pkgwall-data/blobs`, SQLite at `./pkgwall-data/pkgwall.db`).

Generate starter files with:

```bash
pkgwall init --output pkgwall.toml --policy-output policy.toml
```

---

## `pkgwall.toml`

### `[server]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `bind` | string | `"127.0.0.1:8080"` | TCP listen address (`host:port`) |
| `public_url` | string? | unset | Public base URL for rewritten package/tarball links (falls back to `X-Forwarded-*` / `Host`) |
| `airgapped` | bool | `false` | Enables strict air-gapped mode (zero outbound network calls) |
| `stream_chunk_size` | usize | `65536` | Streaming buffer size in bytes (64 KiB) |
| `max_concurrent_streams` | usize | `256` | Maximum concurrent upstream transfers |
| `upstream_timeout_secs` | u64 | `30` | Upstream connect and response-header timeout |
| `enable_hosted_push` | bool | `true` | Enables Phase-2 private registry push endpoints (`PUT`/`POST`) across all 7 ecosystems |

### `[server.tls]` (Optional HTTPS / mTLS)

```toml
[server.tls]
cert_path = "/etc/pkgwall/certs/server.crt"
key_path = "/etc/pkgwall/certs/server.key"
# Optional: when set, enables mutual TLS (mTLS) client certificate verification
client_ca_path = "/etc/pkgwall/certs/client-ca.crt"
```

### `[storage]`

Tagged by `backend = "local" | "s3" | "gcs"`.

```toml
# Local content-addressable storage
[storage]
backend = "local"
root = "./pkgwall-data/blobs"
max_size_bytes = 10737418240  # optional LRU cap (10 GiB)
```

```toml
# S3-compatible object storage (AWS S3, MinIO, R2)
[storage]
backend = "s3"
bucket = "pkgwall-blobs"
endpoint = "http://minio:9000"
region = "us-east-1"
prefix = "cas/"
access_key_id = "..."
secret_access_key = "..."
path_style = true
```

```toml
# GCS-compatible object storage
[storage]
backend = "gcs"
bucket = "pkgwall-blobs"
prefix = "cas/"
bearer_token = "..."
```

### `[metadata]`

Tagged by `backend = "sqlite" | "postgres"`.

```toml
[metadata]
backend = "sqlite"
path = "./pkgwall-data/pkgwall.db"
```

```toml
[metadata]
backend = "postgres"
url = "postgres://pkgwall:secret@postgres:5432/pkgwall"
max_connections = 16
```

### `[upstreams]`

Configure upstream registries, metadata cache TTLs, and optional upstream auth:

- `[upstreams.oci]`: `default_registry` (default `https://registry-1.docker.io`), `manifest_ttl_secs`, `stale_while_revalidate_secs`, and `[upstreams.oci.registries.<name>]` overrides.
- `[upstreams.npm]`: `url` (default `https://registry.npmjs.org`)
- `[upstreams.pypi]`: `url` (default `https://pypi.org`)
- `[upstreams.cargo]`: `index_url` (`https://index.crates.io`), `dl_url` (`https://static.crates.io/crates`)
- `[upstreams.maven]`: `url` (default `https://repo1.maven.org/maven2`)
- `[upstreams.go]`: `url` (default `https://proxy.golang.org`), `sumdb_url` (`https://sum.golang.org`)
- `[upstreams.nuget]`: `url` (`https://api.nuget.org/v3/index.json`), `flatcontainer_url`, `registration_url`

### `[auth]`

```toml
[auth]
enabled = true
allow_anonymous_pulls = false

[auth.oidc]
issuer = "https://idp.example.com/"
audience = "pkgwall"
# Provide ONE of: jwks_url (disabled in airgapped mode), public_key_pem, or hs256_secret
jwks_url = "https://idp.example.com/.well-known/jwks.json"

[[auth.tokens]]
id = "ci-npm"
name = "CI npm puller"
# Compute via: pkgwall token hash <raw-token>
sha256_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
scopes = ["pull:npm"]
```

Supported scopes: `pull:*`, `pull:oci`, `pull:npm`, `pull:pypi`, `pull:cargo`, `pull:maven`, `pull:go`, `pull:nuget`, `push:*`, `push:oci`, `push:npm`, `push:pypi`, `push:cargo`, `push:maven`, `push:go`, `push:nuget`, `admin:*`, `admin:waiver`, `admin:audit`, `admin:policy`, `metrics:read`, `*`.

### `[observability]`

```toml
[observability]
metrics_enabled = true
log_level = "info"
json_logs = false
```

---

## `policy.toml`

```toml
mode = "enforce"  # "enforce" | "audit" | "disabled"

[quarantine]
enabled = true
min_age_hours = 72
action = "quarantine"
allowlist = ["npm:@internal/*", "cargo:my-crate"]
ecosystems = []  # empty = all ecosystems

[malware]
enabled = true
block_malicious = true
block_critical_advisories = true
min_cvss_block = 9.0
sync_interval_secs = 3600

[[malware.feeds]]
name = "openssf-malicious-packages"
kind = "osv_zip"
url = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"
enabled = true

[provenance]
enabled = false
mode = "warn"  # "warn" | "block"
require_ecosystems = ["npm", "pypi"]
allow_unsigned = []
# Keyless Sigstore (Fulcio + OIDC + Rekor) verification:
# trusted_root_certs_pem = ["/etc/pkgwall/fulcio-root.pem"]
# allowed_oidc_issuers = ["https://token.actions.githubusercontent.com"]
# allowed_identities = ["https://github.com/my-org/*"]
# require_rekor_entry = false

[license]
enabled = false
allow = []
deny = ["AGPL-3.0-only", "GPL-3.0-only"]
require_known = false
action = "block"

[webhooks]
enabled = false
urls = ["https://siem.example.com/pkgwall-hook"]
# secret = "hmac-sha256-signing-secret"
outcomes = ["block", "quarantine"]
```
