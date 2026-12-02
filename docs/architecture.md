# Architecture & Design Trade-Offs

## Workspace Overview

`pkgwall` is organized as a modular Cargo workspace of 10 crates with strict dependency boundaries:

```
                    +-------------------+
                    |    pkgwall-cli    |
                    +---------+---------+
                              |
        +---------------------+---------------------+
        |                     |                     |
        v                     v                     v
+---------------+     +---------------+     +---------------+
| pkgwall-tui   |     |pkgwall-server |     |pkgwall-bench  |
+-------+-------+     +-------+-------+     +---------------+
        |                     |
        |             +-------+-------+
        |             |pkgwall-       |
        |             |protocols      |
        |             +-------+-------+
        |                     |
        |       +-------------+-------------+
        |       |             |             |
        |       v             v             v
        |  +---------+  +-----------+  +----------+
        |  |pkgwall- |  |pkgwall-   |  |pkgwall-  |
        |  |proxy    |  |firewall   |  |storage   |
        |  +----+----+  +-----+-----+  +----+-----+
        |       |             |             |
        |       +-------------+-------------+
        |                     |
        |                     v
        |             +---------------+
        |             | pkgwall-meta  |
        |             +-------+-------+
        |                     |
        +---------------------+
                              |
                              v
                    +-------------------+
                    |   pkgwall-core    |
                    +-------------------+
```

- **`pkgwall-core`**: Domain types (`Ecosystem`, `BlobDigest`, `CachedArtifact`, `AdvisoryRecord`, `WaiverRecord`, `AuditEvent`), core traits (`BlobStore`, `MetadataStore`, `ProxyEngine`, `FirewallEvaluator`), TOML configuration (`PkgwallConfig`, `PolicyConfig`), and atomic lock-free `Telemetry`.
- **`pkgwall-storage`**: Content-addressable `LocalBlobStore` (two-level `sha256/<aa>/<bb>/<digest>` layout + `.meta.json`) and streaming S3/GCS `ObjectBlobStore`, plus `.tar.gz` air-gapped mirror bundle import/export and LRU eviction.
- **`pkgwall-meta`**: `SqliteMetadataStore` (embedded SQLite in WAL mode with concurrent reader pool + serialized writer via `spawn_blocking`) and `PostgresMetadataStore` (connection-pooled via `deadpool-postgres` with `rustls` TLS) implementing `MetadataStore`.
- **`pkgwall-firewall`**: `SupplyChainFirewall` evaluating release quarantine age, OSV/OpenSSF advisories, cryptographic provenance attestations (including Keyless Sigstore Fulcio X.509 + OIDC + Rekor), SPDX licenses, and glob-matched waivers with batch evaluation, hot-reload (`SIGHUP` / HTTP), HMAC webhooks, tamper-evident audit recording, and SARIF 2.1.0 export.
- **`pkgwall-proxy`**: Bounded-memory `StreamingProxy` that tees upstream HTTP responses into CAS staging files in 64 KiB chunks with single-pass 4-hash computation, `If-None-Match` (`304`) revalidation, concurrent-follower SWR coalescing, and `airgapped` enforcement at the network boundary.
- **`pkgwall-protocols`**: Axum sub-routers for `/v2` (OCI + 1.1 Referrers), `/npm`, `/pypi`, `/cargo`, `/maven`, `/go`, and `/nuget`, including optional Phase-2 hosted private registry push endpoints.
- **`pkgwall-server`**: Axum HTTP/HTTPS/mTLS server mounting `pkgwall-protocols`, operational endpoints (`/healthz`, `/readyz`, `/metrics`), `/api/v1/...` admin endpoints, and scoped API token + OIDC/JWT auth middleware. Built purely against `pkgwall-core` traits.
- **`pkgwall-tui`**: Interactive `ratatui` + `crossterm` dashboard polling `/api/v1/stats` and `/api/v1/audit`.
- **`pkgwall-cli`**: `clap`-based `pkgwall` binary wiring all subsystems together.

---

## Key Architectural Decisions & Trade-Offs

### 1. Streaming Tee-to-Staging vs. In-Memory Buffering

- **Decision**: `StreamingProxy` and `LocalBlobStore` process payloads in bounded 64 KiB chunks (`server.stream_chunk_size`), streaming to the client while simultaneously hashing (SHA-256, SHA-1, MD5, SHA-512) and writing to a temporary staging file before atomic rename into CAS.
- **Trade-Off**: Slightly higher disk I/O during cold cache misses compared to pure pass-through, in exchange for constant, predictable resident memory (RSS) regardless of whether a client pulls a 10 KiB npm tarball or a 4 GiB OCI container layer.
- **Alternative Considered**: Buffering blobs in memory up to a threshold before spilling to disk. Rejected because concurrent large container pulls would cause memory spikes and OOM kills under container limits.

### 2. Trait-Based Decoupling in `pkgwall-core`

- **Decision**: `pkgwall-protocols` and `pkgwall-server` depend exclusively on `Arc<dyn BlobStore>`, `Arc<dyn MetadataStore>`, `Arc<dyn ProxyEngine>`, and `Arc<dyn FirewallEvaluator>` defined in `pkgwall-core`, rather than concrete storage/database/proxy structs.
- **Trade-Off**: Small virtual-dispatch overhead (`async_trait` boxing) per request, in exchange for clean testability with lightweight in-memory mocks and zero-friction backend swapping (e.g., Local + SQLite on a laptop vs. S3 + PostgreSQL in Kubernetes).

### 3. Embedded SQLite WAL vs. PostgreSQL

- **Decision**: Default to embedded SQLite in WAL mode (`PRAGMA journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000`) executed via `tokio::task::spawn_blocking`, with `PostgresMetadataStore` as the multi-replica option.
- **Trade-Off**: Zero external operational dependencies for single-node or air-gapped edge deployments, while recognizing that horizontal scaling across multiple `pkgwall` replicas requires switching `[metadata]` to `backend = "postgres"` and `[storage]` to `s3`/`gcs`.

### 4. Tamper-Evident Audit Hash Chain

- **Decision**: Every `AuditEvent` links to the previous event via `prev_hash` (starting from 64-zero `GENESIS_HASH`) and hashes all canonical immutable fields into `event_hash` (SHA-256).
- **Trade-Off**: Appending audit events must serialize chain-head lookups to preserve strict linear ordering, which limits theoretical audit write concurrency compared to unchained logs, but guarantees any retrospective deletion or modification of an audit record is immediately detectable via `pkgwall audit --verify` or `GET /api/v1/audit/verify`.

### 5. Dual-Scheme Auth (Bearer + Basic) & Air-Gapped JWKS Isolation

- **Decision**: `AuthVerifier` accepts both `Authorization: Bearer <token>` and `Authorization: Basic <base64(user:token)>` for SHA-256 hashed API tokens, plus OIDC/JWT validation (HS256, static PEM, or JWKS). Dynamic JWKS network fetches are strictly blocked when `server.airgapped = true`.
- **Trade-Off**: Supporting `Basic` auth alongside `Bearer` adds a second credential extraction path, but is essential because Maven, Docker, and legacy npm/pip tooling frequently emit `Basic` credentials when configured with registry tokens. Blocking JWKS in air-gapped mode ensures static PEM keys or API tokens are used without ever risking an outbound DNS/HTTP call.

### 6. Pure-Safe Rust Process RSS Metric

- **Decision**: `current_rss_bytes()` reads `/proc/self/statm` on Linux and falls back to `ps -o rss= -p <pid>` on macOS without unsafe FFI (`libc::getrusage` / Mach `task_info`).
- **Trade-Off**: Spawning `ps` on macOS scrapes `/metrics` slightly slower than an in-process FFI call, while Linux production deployments (distroless containers) incur only a fast `/proc/self/statm` file read and the entire server remains 100% safe Rust.

---

## Commercial-Friendly Licensing & FIPS-Ready Crypto Boundary

- **Strict Apache-2.0 + `NOTICE`:** All workspace crates are licensed exclusively under Apache-2.0 (`Copyright 2026 Graham Richards`), enforced continuously in CI via `deny.toml` (`cargo-deny check advisories licenses bans sources`). There are no dual-licensing schemes, AGPL/BSL clauses, or feature-flagged enterprise paywalls.
- **Pluggable FIPS 140-3 TLS Path:** All inbound TLS/mTLS (`pkgwall-server/src/tls.rs`) and outbound HTTPS (`reqwest` + `rustls`) transport runs on `rustls 0.23` with explicit `CryptoProvider` initialization, keeping the codebase clean for future FIPS-validated `aws-lc-rs` (`fips` feature) builds without refactoring protocol, proxy, or storage logic.
