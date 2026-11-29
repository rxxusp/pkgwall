# pkgwall

**Unified enterprise package proxy, content-addressable cache, and supply-chain firewall** written in Rust.

`pkgwall` acts as a single, zero-trust caching gateway and policy enforcement point for five ecosystems simultaneously:

- **OCI / Docker Registry v2** (`/v2`)
- **npm** (`/npm`)
- **PyPI (PEP 503 / PEP 691)** (`/pypi`)
- **Cargo Sparse Index** (`/cargo`)
- **Maven 2** (`/maven`)

## Key Capabilities

- **Bounded-Memory Streaming Proxy**: Streams blobs in 64 KiB chunks directly to clients while teeing to SHA-256 content-addressable storage (local disk, S3, or GCS) with HTTP `Range` support.
- **Supply-Chain Firewall**: Enforces release quarantine (e.g., 72-hour minimum package age), OSV/OpenSSF malicious package & critical advisory blocking, cryptographic provenance verification, SPDX license filtering, and time-bounded audited waivers.
- **Tamper-Evident Audit Log & SARIF 2.1.0**: Every policy decision and waiver change is chained via SHA-256 hashes (`prev_hash` -> `event_hash`) and exportable to SARIF 2.1.0.
- **Enterprise Auth & Transport**: Supports TLS 1.2/1.3, mutual TLS (mTLS), scoped API tokens (`Bearer` and `Basic` auth), and OIDC/JWT (HS256, static PEM, or dynamic JWKS).
- **True Air-Gapped Mirror Mode**: Guarantees zero outbound network calls while serving cached artifacts and offline `.tar.gz` mirror & advisory bundles.
- **Observability & Live TUI**: Built-in `/healthz`, `/readyz`, `/metrics` (Prometheus 0.0.4 with process RSS), `/api/v1/...` admin endpoints, and a live `ratatui` terminal dashboard (`pkgwall tui`).

## Quick Start

```bash
# Build the pkgwall binary
cargo build --release --bin pkgwall

# Generate starter pkgwall.toml and policy.toml
./target/release/pkgwall init

# Start the server (or run with zero-config defaults directly)
./target/release/pkgwall serve --bind 127.0.0.1:8080
```

Launch the live terminal dashboard in another terminal:

```bash
./target/release/pkgwall tui --url http://127.0.0.1:8080
```

## Configuring Package Clients

- **npm**: `npm config set registry http://127.0.0.1:8080/npm`
- **pip / uv**: `pip install --index-url http://127.0.0.1:8080/pypi/simple/ <pkg>`
- **Cargo** (`.cargo/config.toml`):
  ```toml
  [registries.pkgwall]
  index = "sparse+http://127.0.0.1:8080/cargo/"
  ```
- **Docker / OCI**: `docker pull 127.0.0.1:8080/library/alpine:latest`
- **Maven** (`settings.xml` mirror): `<url>http://127.0.0.1:8080/maven</url>`

See [docs/protocols.md](docs/protocols.md) for full authentication and client examples.

## CLI Overview

| Command | Purpose |
| --- | --- |
| `pkgwall serve` | Start the HTTP/HTTPS/mTLS proxy, admin API, and background feed sync |
| `pkgwall init` | Generate commented `pkgwall.toml` and `policy.toml` |
| `pkgwall policy check` | Evaluate a package against policy + advisory DB (exits `2` on block/quarantine) |
| `pkgwall feed sync` | Sync online OSV/OpenSSF feeds or import/export offline advisory bundles |
| `pkgwall mirror export/import` | Create or ingest air-gapped `.tar.gz` mirror bundles |
| `pkgwall audit` | Query audit logs, export SARIF 2.1.0, or `--verify` the hash chain |
| `pkgwall waiver add/list/revoke` | Manage audited policy waivers |
| `pkgwall token hash <raw>` | Compute SHA-256 hex hash for `[[auth.tokens]]` |
| `pkgwall tui` | Open the live terminal dashboard |

## Deployment

- **Docker & Compose Stack** (`pkgwall` + Prometheus + provisioned Grafana): see [`deploy/Dockerfile`](deploy/Dockerfile) and [`deploy/docker-compose.yml`](deploy/docker-compose.yml).
- **Kubernetes Helm v3 Chart**: see [`deploy/helm/pkgwall/`](deploy/helm/pkgwall/Chart.yaml) (includes `values-airgapped.yaml`, `ServiceMonitor`, `Ingress`, and PVC support).

## Documentation

- [Architecture & Trade-offs](docs/architecture.md)
- [Configuration & Policy Reference](docs/configuration.md)
- [Protocol Adapters & Client Setup](docs/protocols.md)
- [Air-Gapped Operations Guide](docs/airgapped.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
