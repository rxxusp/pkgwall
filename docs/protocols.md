# Protocol Adapters & Client Configuration

`pkgwall` serves all five package protocols from a single HTTP/HTTPS listener.

| Ecosystem | Base Path | Upstream Default | Required Scope (when auth enabled) |
| --- | --- | --- | --- |
| OCI / Docker Registry v2 | `/v2` | `https://registry-1.docker.io` | `pull:oci` or `pull:*` |
| npm | `/npm` | `https://registry.npmjs.org` | `pull:npm` or `pull:*` |
| PyPI (PEP 503 / 691) | `/pypi` | `https://pypi.org` | `pull:pypi` or `pull:*` |
| Cargo Sparse Index | `/cargo` | `https://index.crates.io` | `pull:cargo` or `pull:*` |
| Maven 2 | `/maven` | `https://repo1.maven.org/maven2` | `pull:maven` or `pull:*` |

Every streamed artifact response includes diagnostic headers:
- `X-Pkgwall-Cache`: `HIT`, `MISS`, `STALE`, or `BYPASS`
- `X-Pkgwall-Digest`: `sha256:<hex>` when backed by CAS
- `Accept-Ranges: bytes` (and `Content-Range` on `206 Partial Content` responses)

---

## 1. OCI / Docker Registry v2 (`/v2`)

Pull images directly through `pkgwall`:

```bash
docker pull localhost:8080/library/alpine:latest
```

With authentication enabled:

```bash
docker login localhost:8080 -u ci -p <raw-api-token>
```

Multi-registry routing is configurable via `[upstreams.oci.registries]` in `pkgwall.toml`.

## 2. npm (`/npm`)

Configure `.npmrc`:

```ini
registry=http://localhost:8080/npm
//localhost:8080/npm/:_authToken=<raw-api-token>
```

Tarball URLs inside package metadata JSON are rewritten to `<base_url>/npm/...` so every download passes through the supply-chain firewall and CAS cache.

## 3. PyPI (`/pypi`)

Configure `pip` or `uv` (supports both PEP 503 HTML and PEP 691 JSON simple indexes):

```bash
pip install --index-url http://localhost:8080/pypi/simple/ requests
```

With Basic auth (for token authentication):

```bash
pip install --index-url http://token:<raw-api-token>@localhost:8080/pypi/simple/ requests
```

## 4. Cargo Sparse Index (`/cargo`)

Configure `.cargo/config.toml`:

```toml
[registries.pkgwall]
index = "sparse+http://localhost:8080/cargo/"

[source.crates-io]
replace-with = "pkgwall"
```

Note: `pkgwall` serves `/cargo/config.json` pointing `dl` at `<base_url>/cargo/api/v1/crates`.

## 5. Maven 2 (`/maven`)

Configure `~/.m2/settings.xml`:

```xml
<settings>
  <mirrors>
    <mirror>
      <id>pkgwall</id>
      <mirrorOf>*</mirrorOf>
      <url>http://localhost:8080/maven</url>
    </mirror>
  </mirrors>
  <servers>
    <server>
      <id>pkgwall</id>
      <username>ci</username>
      <password><!-- raw-api-token --></password>
    </server>
  </servers>
</settings>
```

---

## Operational & Admin Endpoints

- `GET /healthz` — Liveness probe (`200 OK`, unauthenticated)
- `GET /readyz` — Readiness probe checking `MetadataStore::health_check()` (`200 OK` / `503 Service Unavailable`)
- `GET /metrics` — Prometheus text exposition `0.0.4` (`metrics:read` scope when auth enabled)
- `GET /api/v1/stats` — JSON snapshot of telemetry, cache stats, RSS bytes, and policy mode
- `GET /api/v1/audit` — Query audit events (`ecosystem`, `outcome`, `package`, `limit`, `offset`, `format=sarif`)
- `GET /api/v1/audit/verify` — Verify the tamper-evident SHA-256 audit hash chain
- `GET/POST /api/v1/waivers` & `DELETE /api/v1/waivers/{id}` — Manage audited waivers
- `POST /api/v1/policy/check` — Dry-run policy evaluation for a `PackageEvaluationInput` JSON payload
