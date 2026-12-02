# pkgwall

**A fast, lightweight, single-binary Universal Artifact Cache & Supply-Chain Firewall in Rust — an Apache-2.0 self-hosted replacement for JFrog Artifactory and Sonatype Nexus Pro + Firewall.**

[![CI](https://github.com/rxxusp/pkgwall/actions/workflows/ci.yml/badge.svg)](https://github.com/rxxusp/pkgwall/actions/workflows/ci.yml)
[![Security](https://github.com/rxxusp/pkgwall/actions/workflows/security.yml/badge.svg)](https://github.com/rxxusp/pkgwall/actions/workflows/security.yml)
[![Release](https://github.com/rxxusp/pkgwall/actions/workflows/release.yml/badge.svg)](https://github.com/rxxusp/pkgwall/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/release-v1.1.0-brightgreen.svg)](CHANGELOG.md)

`pkgwall` drops in front of public registries—or your existing Artifactory/Nexus instance—in 15 minutes with **zero migration required on Day 1**. It proxies, caches, and optionally hosts private artifacts across **OCI / Docker Registry v2, npm, PyPI, Cargo sparse index, Maven 2, Go Module Proxy (`GOPROXY`), and NuGet v3** at `~12 MiB` idle RSS with a built-in Policy-as-Code supply-chain firewall (72h release cooldown + OSV/OpenSSF malware blocking + Keyless Sigstore Fulcio/OIDC/PEP 740 provenance + SPDX licenses + `pkgwall policy scan` lockfile/SBOM preflight), live policy hot-reload, HMAC webhooks, tamper-evident hash-chained auditing, SARIF/CSV/NDJSON exports, live `ratatui` TUI, and true zero-outbound air-gapped mirror mode.

---

## 15-Minute Drop-In Wedge (Zero Migration on Day 1)

Run `pkgwall` as a stateless pull-through cache and AI-agent supply-chain shield on developer laptops, CI runners, or in front of an existing Artifactory/Nexus cluster:

```bash
# 1. Install (macOS & Linux — SHA-256 verified)
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/rxxusp/pkgwall/releases/latest/download/install.sh | sh

# 2. Initialize the 72h release cooldown + OSV malware shield preset
pkgwall init --preset supply-chain-shield

# 3. Start proxy (zero-config SQLite WAL + local SHA-256 CAS)
pkgwall serve --config pkgwall.toml
```

### Copy-Paste 3-Line Client Setup

| Tool / CI | 3-Line Drop-In Config (Full guide: [`docs/quickstart.md`](docs/quickstart.md)) |
| :--- | :--- |
| **npm (`.npmrc`)** | `registry=http://127.0.0.1:8080/npm/`<br>`strict-ssl=false` |
| **pip (`pip.conf`)** | `[global]`<br>`index-url = http://127.0.0.1:8080/pypi/simple/`<br>`trusted-host = 127.0.0.1` |
| **uv (`uv.toml`)** | `[[index]]`<br>`url = "http://127.0.0.1:8080/pypi/simple/"`<br>`default = true` |
| **Cargo (`.cargo/config.toml`)** | `[source.crates-io]` `replace-with = "pkgwall"`<br>`[source.pkgwall]` `registry = "sparse+http://127.0.0.1:8080/cargo/index/"` |
| **Maven (`settings.xml`)** | `<mirrors><mirror><id>pkgwall</id><mirrorOf>*</mirrorOf>`<br>`<url>http://127.0.0.1:8080/maven</url></mirror></mirrors>` |
| **Docker (`daemon.json`)** | `{"registry-mirrors":["http://127.0.0.1:8080"],`<br>`"insecure-registries":["http://127.0.0.1:8080"]}` |
| **GitHub Actions / GitLab CI** | Service `ghcr.io/rxxusp/pkgwall:1.1.0` + `NPM_CONFIG_REGISTRY` / `PIP_INDEX_URL` → [`docs/quickstart.md`](docs/quickstart.md) |

---

## 15-Second Supply-Chain Firewall Demo

> Rendered with [VHS](https://github.com/charmbracelet/vhs) from [`docs/vhs/firewall-demo.tape`](docs/vhs/firewall-demo.tape) against the real release `pkgwall` binary.

![pkgwall supply-chain firewall demo](docs/assets/demo.gif)

### Live Interactive TUI Dashboard

> Rendered from [`docs/vhs/tui-demo.tape`](docs/vhs/tui-demo.tape) against a live `pkgwall serve` instance handling traffic across all 5 package protocols.

![pkgwall live ratatui dashboard demo](docs/assets/tui-demo.gif)

---

## Quick Install (macOS, Linux & Windows)

Signed prebuilt binaries with **Cosign/Sigstore** bundles (`*.sigstore.json`), **CycloneDX & SPDX SBOMs**, `SHA256SUMS.txt`, and **SLSA Level 3** provenance attestations are published on [GitHub Releases](https://github.com/rxxusp/pkgwall/releases/latest) for **macOS (`arm64`, `x86_64`)**, **Linux (`x86_64`, `aarch64`, GNU & static musl)**, and **Windows (`x86_64`, `arm64`)**:

```bash
# macOS & Linux (Shell installer with automatic SHA-256 verification)
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/rxxusp/pkgwall/releases/latest/download/install.sh | sh
```

```powershell
# Windows (PowerShell 5.1+ / PowerShell 7+ installer with SHA-256 verification & PATH setup)
irm https://github.com/rxxusp/pkgwall/releases/latest/download/install.ps1 | iex
```

```bash
# From source via Cargo (macOS / Linux / Windows, Rust 1.82+)
cargo install --git https://github.com/rxxusp/pkgwall pkgwall-cli

# Multi-arch distroless container image (linux/amd64 & linux/arm64, Cosign-signed)
docker pull ghcr.io/rxxusp/pkgwall:1.1.0
```

---

## Resource & Cost Comparison (Renewal Review Ready)

| Dimension | JFrog Artifactory Pro/Enterprise + Xray | Sonatype Nexus Pro + Lifecycle/Firewall | **`pkgwall` (Apache-2.0)** |
| :--- | :--- | :--- | :--- |
| **Runtime & Architecture** | JVM + multi-service microservices stack (Postgres, RabbitMQ, Router, Xray) | JVM (Java heap + OrientDB/Postgres + IQ Server) | **Single static Rust binary** (embedded SQLite WAL or Postgres HA) |
| **Idle RAM Footprint** | `4–16+ GB` RAM baseline | `4–8+ GB` RAM baseline | **`11.97 MiB` RSS** (`< 50 MiB` CI budget) |
| **Peak RAM (1 GiB+ OCI Layer)** | Multi-GB JVM heap + GC pauses | Multi-GB JVM heap + GC pauses | **`16.28 MiB` RSS** (strict `64 KiB` streaming pipeline) |
| **Cold Startup Time** | `30–120+ seconds` | `30–90+ seconds` | **`< 100 ms`** |
| **Supply-Chain Firewall** | Requires paid **Xray / Curation** add-on | Requires paid **Nexus Firewall / IQ** add-on | **Built-in**: 72h cooldown, OSV/OpenSSF malware, Sigstore/PEP 740 provenance, SPDX licenses, SARIF/CSV/NDJSON audit |
| **Air-Gapped Mirror Mode** | Enterprise tier + manual federation | Enterprise tier | **Built-in** (`server.airgapped = true` + `pkgwall mirror export/import` + offline OSV bundles) |
| **License & Annual Cost** | Proprietary; ~$15k–$150k+/yr with Xray/Curation | Proprietary; ~$12k–$100k+/yr with Firewall/IQ | **100% Apache-2.0 + NOTICE** (`$0` license, no proprietary gates) |

---

## Verified Performance & Memory Budgets

`pkgwall` strictly streams all artifact reads, writes, and upstream cache-fills in bounded `64 KiB` chunks (`mpsc(8)` pipeline — never buffering multi-GB OCI layers in RAM). Reproduced with `./target/release/pkgwall-bench --blob-mb 1024 --pkg-requests 200 --markdown`:

| Metric | Measured | Budget Gate |
| :--- | :---: | :---: |
| **Idle RSS** | **11.97 MiB** | `< 50.00 MiB` |
| **Cold 1024 MiB OCI Layer Peak RSS** | **16.28 MiB** | `< 100.00 MiB` |
| **Cold Cache-Fill Throughput** | **303.57 MiB/s** (`3.37s`) | `>= 30.00 MiB/s` |
| **Warm 1024 MiB OCI Layer Peak RSS** | **16.31 MiB** | `< 100.00 MiB` |
| **Warm Cache-Hit Throughput** | **111.62 MiB/s** (`9.17s`) | `>= 50.00 MiB/s` |
| **Upstream Blob Hits (Cold + Warm + Range)** | **1** | `== 1` |
| **Byte-Range (`bytes=1048576-2097151`)** | **1048576 bytes (`206`)** | Exact SHA-256 & byte match |
| **npm + PyPI Burst (200 reqs @ 16x conc.)** | **6516.7 req/s** (`p95 9.2 ms`, peak **16.39 MiB** RSS) | `< 100.00 MiB` RSS |

Reproduce locally:

```bash
cargo build --release --bin pkgwall --bin pkgwall-bench
./target/release/pkgwall-bench --blob-mb 1024 --pkg-requests 200 --markdown
```

---

## Built-In Supply-Chain Firewall & Auditor-Ready Waiver Trail

Every package pull is evaluated against declarative TOML policies before bytes are delivered:

- **72h Release Quarantine / Cooldown** (`[quarantine]`): defeats zero-day typosquatting & hijacked releases, with scoped glob allowlists (`npm:@internal/*`).
- **Malware & Advisory Blocking** (`[malware]`): background **OSV** & **OpenSSF Malicious Packages (`MAL-*`)** sync plus offline `.tar.gz`/`.json` bundles.
- **Cryptographic Provenance Verification** (`[provenance]`): verifies **Sigstore / Cosign**, **npm**, and **PyPI PEP 740** attestations (ECDSA P-256, Ed25519, X.509, DSSE PAE, subject SHA-256 matching) in `warn` or `block` modes.
- **SPDX License Enforcement** (`[license]`): compound SPDX expression evaluation (`MIT OR Apache-2.0`, `MIT AND AGPL-3.0-only`).
- **Auditor-Ready Waivers & SIEM Exports**: every waiver creation and revocation records *who* approved/revoked, *when*, *expiration*, *rule ID*, and *reason* into the SHA-256 hash-chained audit log:

```bash
pkgwall waiver add --ecosystem npm --package axios --version 1.8.2 \
  --rule quarantine.cooldown --approved-by "secops@acme.com" \
  --reason "CVE-2026-12345 emergency hotfix" --ttl-hours 72

pkgwall waiver list --json
pkgwall waiver revoke <WAIVER_ID> --revoked-by "lead@acme.com" --reason "aged past 72h"

# Verify tamper-evident hash chain and export for Splunk, Datadog, auditors, or GitHub Code Scanning
pkgwall audit --verify --csv --output audit.csv
pkgwall audit --ndjson --output audit.ndjson
pkgwall audit --sarif pkgwall.sarif
```

---

## Zero-Downtime Migration from Artifactory or Nexus (`pkgwall migrate`)

Front your legacy registry on Day 1 and stream artifacts into `pkgwall`'s SHA-256 CAS without downtime (see [`docs/migration.md`](docs/migration.md)):

```bash
# Discover repositories, generate fronting pkgwall.toml, and pre-warm CAS from Artifactory
pkgwall migrate --from-artifactory https://artifactory.corp.internal/artifactory \
  --token "$ARTIFACTORY_TOKEN" --output pkgwall.toml --warm

# Or from Sonatype Nexus 3 / Nexus Pro
pkgwall migrate --from-nexus https://nexus.corp.internal \
  --username admin --password "$NEXUS_PASSWORD" --output pkgwall.toml --warm
```

---

## Release Trust & Verification (Cosign + SBOM + SLSA Level 3)

Every release ships Cosign/Sigstore signature bundles (`*.sigstore.json`), **CycloneDX** (`*.cdx.json`) & **SPDX** (`*.spdx.json`) SBOMs, and **SLSA Level 3** GitHub provenance attestations:

```bash
# Verify release binary archive with Cosign and SLSA Level 3 attestation
cosign verify-blob \
  --bundle pkgwall-x86_64-unknown-linux-musl.tar.gz.sigstore.json \
  --certificate-identity-regexp "^https://github.com/rxxusp/pkgwall/.github/workflows/release.yml@" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  pkgwall-x86_64-unknown-linux-musl.tar.gz

gh attestation verify pkgwall-x86_64-unknown-linux-musl.tar.gz --repo rxxusp/pkgwall

# Verify multi-arch distroless container image
cosign verify \
  --certificate-identity-regexp "^https://github.com/rxxusp/pkgwall/.github/workflows/release.yml@" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/rxxusp/pkgwall:1.1.0
```

---

## Self-Hosted Deployment & Scaling Matrix

| Profile | Storage & Metadata | Auth & Network | Deployment Artifact |
| :--- | :--- | :--- | :--- |
| **Developer / CI Wedge** | Local disk CAS + embedded SQLite (WAL) | Loopback or scoped API tokens | `pkgwall init --preset supply-chain-shield` or [`deploy/docker-compose.yml`](deploy/docker-compose.yml) (Prometheus + Grafana) |
| **Enterprise Fleet (HA)** | S3 / GCS-compatible object storage + PostgreSQL | OIDC/JWT (JWKS) + scoped API tokens + optional mTLS (`rustls`) | [`deploy/helm/pkgwall/`](deploy/helm/pkgwall/) |
| **Air-Gapped / Regulated** | Local CAS or internal S3/MinIO + SQLite/Postgres seeded via `pkgwall mirror import` | Zero outbound calls (`server.airgapped = true`), offline OSV bundles, mTLS | [`deploy/helm/pkgwall/values-airgapped.yaml`](deploy/helm/pkgwall/values-airgapped.yaml) & [`docs/airgapped.md`](docs/airgapped.md) |

---

## Documentation

- [`docs/quickstart.md`](docs/quickstart.md) — 15-minute drop-in wedge setup + GitHub Actions / GitLab CI / AI agents
- [`docs/migration.md`](docs/migration.md) — Phased migration from JFrog Artifactory and Sonatype Nexus Pro (`pkgwall migrate`)
- [`docs/architecture.md`](docs/architecture.md) — Workspace architecture, streaming tee pipeline, CAS layout, and FIPS-ready TLS boundary
- [`docs/configuration.md`](docs/configuration.md) — Complete `pkgwall.toml` and `policy.toml` reference
- [`docs/protocols.md`](docs/protocols.md) — Detailed protocol & client guides (OCI/Docker, npm, PyPI, Cargo, Maven 2, Go, NuGet)
- [`docs/airgapped.md`](docs/airgapped.md) — Offline mirror export/import and air-gapped advisory feed runbook
- [`SECURITY.md`](SECURITY.md) — Cosign/SBOM/SLSA release verification and vulnerability disclosure

---

## License

Strictly licensed under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)) — no dual license, no AGPL/BSL, no proprietary gates.

Copyright 2026 Graham Richards.
