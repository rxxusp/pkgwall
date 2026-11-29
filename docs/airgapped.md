# Air-Gapped Operations Guide

`pkgwall` supports **true air-gapped mirror mode**, guaranteeing zero outbound network calls while continuing to enforce supply-chain firewall policies and serving OCI, npm, PyPI, Cargo, and Maven packages from local/object CAS storage.

---

## Guarantees in Air-Gapped Mode

When `server.airgapped = true` (or `pkgwall serve --airgapped`):

1. **Outbound Proxy Blocked**: `StreamingProxy::upstream_request_raw`, `fetch_stream`, `fetch_bytes`, and `head` never open outbound TCP connections on cache miss; uncached paths return `503 Service Unavailable` (`AirGappedBlocked`) and increment `pkgwall_airgap_blocked_total`.
2. **Background Feed Sync Disabled**: `spawn_background_feed_sync` skips remote OSV/OpenSSF fetches.
3. **JWKS Fetch Blocked**: Dynamic OIDC JWKS fetches (`oidc.jwks_url`) are rejected; use static `oidc.public_key_pem`, `oidc.hs256_secret`, or SHA-256 scoped API tokens (`[[auth.tokens]]`).

---

## Step 1: Populate & Export on a Connected Staging Node

On a connected build/staging machine:

```bash
# 1. Warm the cache by running builds/pulls through pkgwall
pkgwall serve --config staging.toml

# 2. Sync latest OSV/OpenSSF advisories
pkgwall feed sync --config staging.toml --export-bundle advisories.tar.gz

# 3. Export cached blobs, metadata, and advisories into a single verified .tar.gz bundle
pkgwall mirror export --config staging.toml --output mirror-bundle.tar.gz
# Optional: filter to a single ecosystem
pkgwall mirror export --config staging.toml --ecosystem npm --output npm-mirror.tar.gz
```

Transfer `mirror-bundle.tar.gz` (and optionally `advisories.tar.gz`) across the air-gap boundary.

---

## Step 2: Import & Serve Inside the Air-Gapped Enclave

Generate an air-gapped configuration:

```bash
pkgwall init --airgapped --output /etc/pkgwall/pkgwall.toml --policy-output /etc/pkgwall/policy.toml
```

Import the mirror bundle (all blobs are streamed and SHA-256 verified on import):

```bash
pkgwall mirror import --config /etc/pkgwall/pkgwall.toml --input mirror-bundle.tar.gz
```

If you also exported standalone offline advisory updates:

```bash
pkgwall feed sync --config /etc/pkgwall/pkgwall.toml --offline-bundle advisories.tar.gz
```

Start `pkgwall` in air-gapped mode:

```bash
pkgwall serve --config /etc/pkgwall/pkgwall.toml --airgapped
```

---

## Kubernetes Air-Gapped Deployment

Use the provided Helm values override [`deploy/helm/pkgwall/values-airgapped.yaml`](../deploy/helm/pkgwall/values-airgapped.yaml):

```bash
helm install pkgwall ./deploy/helm/pkgwall \
  -f ./deploy/helm/pkgwall/values-airgapped.yaml \
  --set image.repository=registry.internal/pkgwall/pkgwall
```
