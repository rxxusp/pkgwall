# 15-Minute Drop-In Quickstart

Start `pkgwall` as a stateless, zero-migration pull-through cache and supply-chain firewall in front of public registries—or your existing Artifactory / Nexus instance—in under 15 minutes.

## 1. Initialize & Start the Supply-Chain Shield (60 Seconds)

```bash
# Install (macOS / Linux)
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/rxxusp/pkgwall/releases/latest/download/install.sh | sh

# Generate 72h release cooldown + OSV/OpenSSF malware-blocking preset
pkgwall init --preset supply-chain-shield

# Start locally (zero-config SQLite WAL + local SHA-256 CAS, ~12 MiB idle RSS)
pkgwall serve --config pkgwall.toml
```

> **Fronting an existing Artifactory or Nexus instance on Day 1?** Pass `--upstream-artifactory` or `--upstream-nexus`—or auto-discover repositories with `pkgwall migrate`:
> ```bash
> pkgwall init --preset supply-chain-shield --upstream-artifactory https://artifactory.corp.internal/artifactory
> # or:
> pkgwall init --preset supply-chain-shield --upstream-nexus https://nexus.corp.internal
> ```

---

## 2. Copy-Paste 3-Line Client Setup

### npm / pnpm / Yarn (`.npmrc`)

```ini
registry=http://127.0.0.1:8080/npm/
strict-ssl=false
# //127.0.0.1:8080/npm/:_authToken=${PKGWALL_TOKEN}
```

### pip (`pip.conf`) & uv (`uv.toml`)

```ini
# ~/.config/pip/pip.conf (or %APPDATA%\pip\pip.ini on Windows)
[global]
index-url = http://127.0.0.1:8080/pypi/simple/
trusted-host = 127.0.0.1
```

```toml
# uv.toml (project root or ~/.config/uv/uv.toml)
[[index]]
url = "http://127.0.0.1:8080/pypi/simple/"
default = true
```

### Cargo (`.cargo/config.toml`)

```toml
[source.crates-io]
replace-with = "pkgwall"
[source.pkgwall]
registry = "sparse+http://127.0.0.1:8080/cargo/index/"
```

### Maven (`~/.m2/settings.xml`)

```xml
<settings><mirrors><mirror>
  <id>pkgwall</id><mirrorOf>*</mirrorOf>
  <url>http://127.0.0.1:8080/maven</url>
</mirror></mirrors></settings>
```

### Docker (`/etc/docker/daemon.json`)

```json
{
  "registry-mirrors": ["http://127.0.0.1:8080"],
  "insecure-registries": ["127.0.0.1:8080"]
}
```

---

## 3. Drop-In CI Pull-Through Cache & AI-Agent Guardrail

### GitHub Actions (Service Container)

```yaml
services:
  pkgwall:
    image: ghcr.io/rxxusp/pkgwall:1.1.0
    ports: ["8080:8080"]
env:
  NPM_CONFIG_REGISTRY: http://127.0.0.1:8080/npm/
  PIP_INDEX_URL: http://127.0.0.1:8080/pypi/simple/
  CARGO_REGISTRIES_CRATES_IO_PROTOCOL: sparse
```

### GitLab CI (Service)

```yaml
services:
  - name: ghcr.io/rxxusp/pkgwall:1.1.0
    alias: pkgwall
variables:
  NPM_CONFIG_REGISTRY: "http://pkgwall:8080/npm/"
  PIP_INDEX_URL: "http://pkgwall:8080/pypi/simple/"
```

### AI Coding Agent Sandboxes (Claude Code / Cursor / Codex / Antigravity)

Run `pkgwall init --preset supply-chain-shield` on developer laptops or agent runner hosts and point `.npmrc`, `pip.conf`, `uv.toml`, and `.cargo/config.toml` at `http://127.0.0.1:8080`. Autonomous agents installing dependencies immediately inherit:
- **72-hour release cooldown** against fresh typosquatted / hijacked releases
- **Real-time OpenSSF `MAL-*` & OSV malware blocking**
- **Tamper-evident SHA-256 audit logging** (`pkgwall audit --verify --csv`) of every package requested by the agent

---

## 4. Handle Exceptions with Auditor-Ready Waivers

When an urgent patch needs to bypass the 72-hour cooldown window, issue a time-bounded, attributed waiver recorded in the SHA-256 hash-chained audit log:

```bash
pkgwall waiver add \
  --ecosystem npm \
  --package axios \
  --version 1.8.2 \
  --rule quarantine.cooldown \
  --approved-by "secops@acme.com" \
  --reason "CVE-2026-12345 emergency hotfix (CAB-904)" \
  --ttl-hours 72

# Export tamper-evident trail for Splunk / Datadog / Compliance Auditors
pkgwall audit --verify --csv --output audit.csv
pkgwall audit --ndjson --output audit.ndjson
pkgwall audit --sarif pkgwall.sarif
```
