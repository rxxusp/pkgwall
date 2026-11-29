# Changelog

All notable changes to `pkgwall` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-28

### Added

- **Universal Artifact Cache (`pkgwall`)**: single static Rust binary with strictly bounded-memory streaming I/O (verified `11.75 MiB` idle RSS, `15.92 MiB` peak RSS streaming a 512 MiB OCI layer at `302.61 MiB/s`).
- **Content-Addressable Blob Storage & Metadata**:
  - Local disk CAS (`LocalBlobStore`) with streaming SHA-256/SHA-1/MD5/SHA-512 verification, atomic commit, byte-range reads (`206 Partial Content` / `416`), and LRU eviction.
  - S3-compatible (AWS SigV4 `UNSIGNED-PAYLOAD` streaming) and GCS-compatible (`ObjectBlobStore`) object storage backends.
  - Zero-config embedded SQLite WAL (`SqliteMetadataStore`) and HA/fleet PostgreSQL (`PostgresMetadataStore`) metadata backends.
  - Air-gapped `.tar.gz` mirror bundle export & SHA-256-verified import (`pkgwall mirror export/import`).
- **All 5 Package Protocol Adapters**:
  - **OCI / Docker Registry v2** (`/v2/`): multi-arch image indexes, manifests, streaming/Range blobs, and `WWW-Authenticate: Bearer` challenge handling.
  - **npm** (`/npm/`): unscoped and scoped (`@scope/pkg`, `@scope%2fpkg`) packuments, tarball URL rewriting, dist-tag recalculation, Basic/Bearer auth.
  - **PyPI** (`/pypi/`): PEP 503 HTML & PEP 691 JSON Simple APIs with content negotiation, hash preservation, and wheel/sdist caching.
  - **Cargo** (`/cargo/`): RFC 2789 sparse index (`config.json` + prefix index files), `ETag`/`If-None-Match` `304`, and `.crate` checksum streaming.
  - **Maven 2** (`/maven/`): POM/JAR/AAR/WAR streaming, CAS-backed `.md5`/`.sha1`/`.sha256`/`.sha512` checksums, `maven-metadata.xml` filtering, Basic/Bearer auth.
- **Built-In Supply-Chain Firewall (Policy-as-Code TOML)**:
  - Configurable release quarantine/cooldown window (e.g., `72h`) with glob allowlists and audited expiring waivers.
  - OSV & OpenSSF Malicious Packages (`MAL-*`) background feed sync and offline bundle import/export.
  - Cryptographic provenance verification (ECDSA P-256, Ed25519, X.509 cert extraction, DSSE PAE, Sigstore/Cosign/npm/PEP 740 bundles) in `warn` or `block` modes.
  - Compound SPDX license expression enforcement.
  - Tamper-evident SHA-256 hash-chained audit log (`pkgwall audit --verify`) and SARIF 2.1.0 report export.
- **Enterprise Readiness, CLI, TUI & Deployment**:
  - OIDC/JWT (HS256, PEM, JWKS) + scoped API tokens (Bearer & Basic), optional TLS & mTLS (`rustls`), Prometheus `/metrics`, `/healthz`, `/readyz`, and true air-gapped zero-outbound mode.
  - Live `ratatui` TUI dashboard (`pkgwall tui`).
  - Cross-platform release binaries and installers for macOS (`arm64`, `x86_64`), Linux (`x86_64`, `aarch64`, GNU & musl), and Windows (`x86_64`, `arm64`), distroless multi-arch Dockerfile, Docker Compose with Prometheus + Grafana dashboard, and Helm v3 chart with `values-airgapped.yaml`.
