# Changelog

All notable changes to `pkgwall` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2026-11-28

### Added

- **15-Minute Drop-In Wedge Experience**:
  - `pkgwall init --preset <supply-chain-shield|ci-cache|airgapped>` with Day-1 `--upstream-artifactory <URL>` and `--upstream-nexus <URL>` fronting flags.
  - Copy-paste 3-line client setup guide ([`docs/quickstart.md`](docs/quickstart.md) and top of `README.md`) for `.npmrc`, `pip.conf` / `uv.toml`, `.cargo/config.toml`, Maven `settings.xml`, Docker `daemon.json`, GitHub Actions, GitLab CI, and AI coding agent sandboxes.
- **InfoSec & Release-Trust Pipeline**:
  - Keyless **Cosign / Sigstore** signing of all macOS, Linux, and Windows release archives, SBOMs, `SHA256SUMS.txt`, and multi-arch GHCR container digests.
  - Automated **CycloneDX** (`*.cdx.json`) and **SPDX** (`*.spdx.json`) SBOM generation plus **SLSA Level 3** build provenance attestations.
  - **Auditor-Ready Waiver Trail**: CLI (`pkgwall waiver add/revoke`) and HTTP API (`POST/DELETE /api/v1/waivers`) record approver/revoker identity, timestamp, expiration, rule ID, and reason into the SHA-256 hash-chained audit log.
  - **SIEM & Compliance Exports**: `--csv` (RFC 4180), `--ndjson` (Splunk/Datadog), `--json`, and `--sarif` exports on both `pkgwall audit` and `GET /api/v1/audit?format=csv|ndjson|sarif`.
- **Migration On-Ramp (`pkgwall migrate`)**:
  - `pkgwall migrate --from-artifactory <URL>` and `pkgwall migrate --from-nexus <URL>` for REST API repository discovery, Day-1 fronting `pkgwall.toml` generation, and bounded-memory streaming artifact warming (`--warm`), documented in [`docs/migration.md`](docs/migration.md).
- **Multi-Workload Benchmark & Cost Comparison**:
  - Enhanced `pkgwall-bench` with high-volume concurrent npm + PyPI request bursts (`--pkg-requests`) and `--markdown` output proving `< 50 MiB` RSS across idle, 1 GiB+ OCI streaming, and concurrent package workloads.
  - Added Resource & Cost Comparison table in `README.md` comparing Artifactory Pro/Enterprise + Xray, Nexus Pro + Firewall, and `pkgwall` (Apache-2.0).

## [0.1.0] - 2026-11-28

### Added

- **Universal Artifact Cache (`pkgwall`)**: single static Rust binary with strictly bounded-memory streaming I/O.
- **Content-Addressable Blob Storage & Metadata**: Local disk CAS (`LocalBlobStore`), S3 SigV4 & GCS-compatible `ObjectBlobStore`, SQLite WAL (`SqliteMetadataStore`), HA PostgreSQL (`PostgresMetadataStore`), and air-gapped `.tar.gz` mirror bundles (`pkgwall mirror export/import`).
- **All 5 Package Protocol Adapters**: OCI / Docker Registry v2, npm, PyPI (PEP 503 & PEP 691), Cargo sparse index (RFC 2789), and Maven 2.
- **Built-In Supply-Chain Firewall**: 72h release cooldown/quarantine, OSV & OpenSSF Malicious Packages (`MAL-*`) feeds + offline bundles, cryptographic Sigstore/Cosign/npm/PEP 740 provenance verification, compound SPDX license enforcement, hash-chained audit log, and SARIF 2.1.0 export.
- **Enterprise Server, TUI, CLI & Deployment**: OIDC/JWT + scoped API tokens, optional TLS/mTLS, Prometheus `/metrics`, `/healthz`, `/readyz`, live `ratatui` TUI, cross-platform macOS/Linux/Windows installers, distroless Dockerfile, Docker Compose + Grafana, and Helm v3 chart (`values-airgapped.yaml`).
