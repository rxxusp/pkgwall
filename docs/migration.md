# Migrating from JFrog Artifactory or Sonatype Nexus Pro

`pkgwall` is designed for **zero-downtime, phased migration**—never a risky big-bang cutover.

```
Phase 1 (Day 1):   CI / Devs ──► pkgwall (pull-through shield) ──► Artifactory / Nexus
Phase 2 (Week 2):  pkgwall migrate --warm (streams hot artifacts into SHA-256 CAS / S3)
Phase 3 (Cutover): Switch upstreams to public registries or S3/GCS + decommission legacy JVM cluster
```

---

## Automated Discovery & Cache Warming (`pkgwall migrate`)

### From JFrog Artifactory

`pkgwall migrate --from-artifactory` queries `/api/repositories`, maps Docker/OCI, npm, PyPI, Cargo, and Maven repositories into a ready-to-run `pkgwall.toml` (preferring `VIRTUAL > REMOTE > LOCAL`), and—when `--warm` is passed—streams artifacts from `/api/storage/<repo>?list&deep=1` directly into `pkgwall`'s SHA-256 content-addressable store in bounded `64 KiB` chunks:

```bash
# 1. Dry-run repository discovery first
pkgwall migrate \
  --from-artifactory https://artifactory.corp.internal/artifactory \
  --token "$ARTIFACTORY_TOKEN" \
  --dry-run

# 2. Generate Day-1 fronting config and pre-warm local / S3 CAS
pkgwall migrate \
  --from-artifactory https://artifactory.corp.internal/artifactory \
  --token "$ARTIFACTORY_TOKEN" \
  --repos libs-release,npm-virtual,pypi-virtual,docker-virtual \
  --output pkgwall.toml \
  --warm \
  --max-artifacts 2000
```

### From Sonatype Nexus 3 / Nexus Pro

`pkgwall migrate --from-nexus` queries `/service/rest/v1/repositories`, maps `docker`, `npm`, `pypi`, `cargo`, and `maven2` repositories (preferring `group > proxy > hosted`), and—when `--warm` is passed—paginates `/service/rest/v1/assets` via `continuationToken` to stream assets directly into `pkgwall`:

```bash
# 1. Dry-run repository discovery
pkgwall migrate \
  --from-nexus https://nexus.corp.internal \
  --username admin \
  --password "$NEXUS_PASSWORD" \
  --dry-run

# 2. Generate Day-1 fronting config and stream assets into CAS
pkgwall migrate \
  --from-nexus https://nexus.corp.internal \
  --username admin \
  --password "$NEXUS_PASSWORD" \
  --output pkgwall.toml \
  --warm \
  --max-artifacts 2000
```

---

## Phased Rollout Playbook

1. **Day 1 — Shadow / Shield Wedge (15 minutes):**
   - Run `pkgwall migrate --from-artifactory ... --output pkgwall.toml` (without cutting over Artifactory/Nexus yet).
   - Point one CI pipeline or developer group to `pkgwall`. All cache misses transparently fall through to Artifactory/Nexus while `pkgwall` enforces 72h release cooldown, OSV malware blocking, and hash-chained auditing.
2. **Week 2 — Cache Warming & Fleet Scale-Out:**
   - Switch `[storage]` to S3 or GCS (`backend = "s3"` or `"gcs"`) and `[metadata]` to PostgreSQL (`backend = "postgres"`) using the Helm chart in [`deploy/helm/pkgwall/`](../deploy/helm/pkgwall/).
   - Run `pkgwall migrate --warm` for remaining hosted/local repositories (or `pkgwall mirror export` / `import` for air-gapped enclaves).
3. **Cutover & Decommission:**
   - Repoint `[upstreams.*]` directly to public registries (or keep internal hosted artifacts in S3/GCS CAS).
   - Verify cache hit ratios and zero upstream errors via `/metrics` or Grafana (`deploy/grafana/dashboards/pkgwall-overview.json`), then retire the legacy JVM cluster before renewal.
