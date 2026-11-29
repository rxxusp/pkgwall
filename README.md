# pkgwall

**A fast, lightweight, single-binary Universal Artifact Cache & Supply-Chain Firewall in Rust — an Apache-2.0 self-hosted replacement for JFrog Artifactory and Sonatype Nexus Pro + Firewall.**

[![CI](https://github.com/rxxusp/pkgwall/actions/workflows/ci.yml/badge.svg)](https://github.com/rxxusp/pkgwall/actions/workflows/ci.yml)
[![Security](https://github.com/rxxusp/pkgwall/actions/workflows/security.yml/badge.svg)](https://github.com/rxxusp/pkgwall/actions/workflows/security.yml)
[![Release](https://github.com/rxxusp/pkgwall/actions/workflows/release.yml/badge.svg)](https://github.com/rxxusp/pkgwall/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`pkgwall` proxies and caches **OCI / Docker Registry v2, npm, PyPI, Cargo sparse index, and Maven 2** behind one streaming Rust binary (`~12 MiB` idle RSS) with a built-in Policy-as-Code supply-chain firewall, tamper-evident hash-chained auditing, SARIF 2.1.0 reporting, live `ratatui` TUI, and true zero-outbound air-gapped mirror mode.

---

## 15-Second Supply-Chain Firewall Demo

> Rendered with [VHS](https://github.com/charmbracelet/vhs) from [`docs/vhs/firewall-demo.tape`](docs/vhs/firewall-demo.tape) against the real release `pkgwall` binary.

![pkgwall supply-chain firewall demo](docs/assets/demo.gif)

```text
pkgwall-demo $ pkgwall policy check --ecosystem npm --package event-stream-evil --version 4.0.1 --sarif report.sarif
npm:event-stream-evil@4.0.1 -> block (1 violation(s))
  - [critical / malware / malware.known_malicious] known malicious package event-stream-evil@4.0.1 (MAL-2026-4201): Malicious code in event-stream-evil (npm) - credential exfiltration in postinstall

pkgwall-demo $ pkgwall policy check --ecosystem pypi --package urllib3 --version 2.5.0 --published-at "$RECENT_TS"
pypi:urllib3@2.5.0 -> quarantine (1 violation(s))
  - [high / quarantine / quarantine.cooldown] package urllib3@2.5.0 was published 2h ago, inside the 72h release quarantine window

pkgwall-demo $ pkgwall policy check --ecosystem cargo --package serde --version 1.0.219 --published-at 2025-01-15T00:00:00Z --license MIT
cargo:serde@1.0.219 -> allow (0 violation(s))
```

### Live Interactive TUI Dashboard

> Rendered from [`docs/vhs/tui-demo.tape`](docs/vhs/tui-demo.tape) against a live `pkgwall serve` instance handling traffic across all 5 package protocols.

![pkgwall live ratatui dashboard demo](docs/assets/tui-demo.gif)

---

## Quick Install (macOS, Linux & Windows)

Prebuilt binaries with SHA-256 checksums (`SHA256SUMS.txt`) and SLSA build provenance attestations are published on [GitHub Releases](https://github.com/rxxusp/pkgwall/releases/latest) for **macOS (`arm64`, `x86_64`)**, **Linux (`x86_64`, `aarch64`, GNU & static musl)**, and **Windows (`x86_64`, `arm64`)**:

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

# Multi-arch distroless container image (linux/amd64 & linux/arm64, nonroot)
docker pull ghcr.io/rxxusp/pkgwall:latest
```

Initialize Policy-as-Code and start your universal artifact cache in seconds:

```bash
pkgwall init                          # generates pkgwall.toml + policy.toml (72h quarantine + OSV feeds)
pkgwall serve --config pkgwall.toml   # starts proxy on 127.0.0.1:8080 (zero-config SQLite WAL + local CAS)
pkgwall tui                           # opens live interactive terminal dashboard
```

---

## Verified Performance & Memory Budgets

`pkgwall` strictly streams all artifact reads, writes, and upstream cache-fills in bounded `64 KiB` chunks (`mpsc(8)` pipeline — never buffering multi-GB OCI layers or archives in RAM). The reproducible release benchmark harness ([`crates/pkgwall-bench`](crates/pkgwall-bench/src/main.rs)) launches the real `pkgwall` binary, streams a 512 MiB procedural OCI layer cold and warm while continuously sampling OS RSS, verifies exact SHA-256 and `206 Partial Content` byte ranges, and fails CI if any budget regresses:

| Metric | Measured (`pkgwall-bench --blob-mb 512`) | Budget Gate |
| :--- | :---: | :---: |
| **Idle RSS** | **11.75 MiB** | `< 50.00 MiB` |
| **Cold 512 MiB OCI Layer Peak RSS** | **15.92 MiB** | `< 100.00 MiB` |
| **Cold Cache-Fill Streaming Throughput** | **302.61 MiB/s** (`1.69s`) | `>= 30.00 MiB/s` |
| **Warm 512 MiB OCI Layer Peak RSS** | **14.53 MiB** | `< 100.00 MiB` |
| **Warm Cache-Hit Streaming Throughput** | **96.20 MiB/s** (`5.32s`) | `>= 50.00 MiB/s` |
| **Upstream Blob Requests (Cold + Warm + Range)** | **1** | `== 1` |
| **Byte-Range (`bytes=1048576-2097151`)** | **1,048,576 bytes (`206`)** | Exact SHA-256 & byte match |

Reproduce locally:

```bash
cargo build --release --bin pkgwall --bin pkgwall-bench
./target/release/pkgwall-bench --blob-mb 512
```

---

## 5 Universal Package Protocols

All five protocols share one content-addressable SHA-256 blob store (local disk or S3/GCS-compatible object storage), single-flight cache coalescing, stale-while-revalidate offline resilience, and unified firewall enforcement:

| Ecosystem | Mount Path | Key Wire Capabilities | Client Configuration |
| :--- | :--- | :--- | :--- |
| **OCI / Docker Registry v2** | `/v2/` | Multi-arch OCI Image Indexes & Docker manifest lists, `Docker-Content-Digest`, streaming/Range blobs, automatic `WWW-Authenticate: Bearer` token exchange | `docker pull localhost:8080/library/alpine:3.21` |
| **npm** | `/npm/` | Unscoped & scoped (`@scope/pkg`, `@scope%2fpkg`), abbreviated & full packuments, tarball URL rewriting, dist-tag quarantine recalculation, Basic/Bearer auth | `npm config set registry http://127.0.0.1:8080/npm` |
| **PyPI** | `/pypi/` | PEP 503 HTML & PEP 691 JSON Simple API content negotiation, PEP 503 name normalization, preserved `#sha256=` & `hashes`, wheel/sdist streaming | `pip install --index-url http://127.0.0.1:8080/pypi/simple/ requests` |
| **Cargo Sparse Index** | `/cargo/` | RFC 2789 `config.json` + prefix paths (`1/`, `2/`, `3/`, `aa/bb/`), `ETag`/`If-None-Match` `304`, NDJSON yanking of blocked versions, `.crate` SHA-256 streaming | `CARGO_REGISTRIES_PKGWALL_INDEX="sparse+http://127.0.0.1:8080/cargo/index/"` |
| **Maven 2** | `/maven/` | POM/JAR/AAR/WAR/module streaming, `-SNAPSHOT` mutability vs release immutability, `.md5`/`.sha1`/`.sha256`/`.sha512` served from CAS `BlobMeta`, `maven-metadata.xml` filtering | `<url>http://127.0.0.1:8080/maven</url>` |

Full client setup examples for Docker/containerd, npm/pnpm/yarn, pip/uv/Poetry, Cargo, Maven, and Gradle live in [`docs/protocols.md`](docs/protocols.md).

---

## Built-In Supply-Chain Firewall (Policy-as-Code TOML)

Every package pull is evaluated against declarative TOML policies before bytes are delivered:

| Control | Policy Section | What It Enforces |
| :--- | :--- | :--- |
| **Release Quarantine / Cooldown** | `[quarantine]` | Holds or blocks releases newer than a configurable window (default `72h`) to defeat zero-day typosquatting & account takeovers, with glob allowlists (`npm:@internal/*`) and audited expiring waivers. |
| **Malware & Advisory Blocking** | `[malware]` | Background ingestion of **OSV** and **OpenSSF Malicious Packages (`MAL-*`)** feeds (plus offline `.tar.gz`/`.json` bundles for air-gapped networks) with CVSS & critical-severity thresholds. |
| **Provenance Verification** | `[provenance]` | Cryptographic verification of **Sigstore / Cosign** bundles, **npm** provenance attestations, and **PyPI PEP 740** attestations (ECDSA P-256, Ed25519, X.509 cert extraction, DSSE PAE, subject SHA-256 digest matching) in `warn` or `block` mode. |
| **SPDX License Enforcement** | `[license]` | Full compound SPDX expression evaluation (`MIT OR Apache-2.0`, `MIT AND AGPL-3.0-only`) via allow/deny lists and `require_known` enforcement. |
| **Tamper-Evident Audit & SARIF** | `pkgwall audit` | Every allow, warn, quarantine, block, and waiver event is SHA-256 hash-chained (`pkgwall audit --verify`) and exportable to **SARIF 2.1.0** for GitHub Code Scanning / SIEM ingestion. |

```toml
# policy.toml
mode = "enforce" # enforce | audit | disabled

[quarantine]
enabled = true
min_age_hours = 72
action = "quarantine"
allowlist = ["npm:@internal/*", "cargo:my-org-*"]

[malware]
enabled = true
block_malicious = true
block_critical_advisories = true
min_cvss_block = 9.0

[provenance]
enabled = true
mode = "warn" # warn | block

[license]
enabled = true
deny = ["AGPL-3.0-only", "GPL-3.0-only"]
action = "block"
```

---

## Self-Hosted Deployment & Scaling Matrix

| Profile | Storage & Metadata | Auth & Network | Deployment Artifact |
| :--- | :--- | :--- | :--- |
| **Developer / Team Box** | Local disk CAS + embedded SQLite (WAL) | Scoped API tokens or local loopback | `pkgwall serve` or [`deploy/docker-compose.yml`](deploy/docker-compose.yml) (includes Prometheus + Grafana dashboard) |
| **Enterprise Fleet (HA)** | S3 / GCS-compatible object storage + PostgreSQL | OIDC/JWT (JWKS) + scoped API tokens + optional mTLS (`rustls`) | [`deploy/helm/pkgwall/`](deploy/helm/pkgwall/) |
| **Air-Gapped / Regulated** | Local CAS or internal S3/MinIO + SQLite/Postgres seeded via `pkgwall mirror import` | Zero outbound calls (`server.airgapped = true`), offline OSV bundles, mTLS | [`deploy/helm/pkgwall/values-airgapped.yaml`](deploy/helm/pkgwall/values-airgapped.yaml) & [`docs/airgapped.md`](docs/airgapped.md) |

Start the full observability stack (`pkgwall` + Prometheus + provisioned Grafana dashboard) in one command:

```bash
docker compose -f deploy/docker-compose.yml up -d
```

---

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — Workspace crate design, streaming tee pipeline, CAS layout, and engineering trade-offs
- [`docs/configuration.md`](docs/configuration.md) — Complete `pkgwall.toml` and `policy.toml` reference
- [`docs/protocols.md`](docs/protocols.md) — Client configuration for OCI/Docker, npm, PyPI, Cargo, and Maven 2
- [`docs/airgapped.md`](docs/airgapped.md) — Offline mirror export/import and air-gapped advisory feed sync runbook
- [`SECURITY.md`](SECURITY.md) — Threat model highlights and vulnerability disclosure policy
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Build, test, benchmark, and contribution guidelines

---

## License

Licensed under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

Copyright 2026 Graham Richards.
