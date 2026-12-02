# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately via GitHub Security Advisories:
- https://github.com/rxxusp/pkgwall/security/advisories/new

Include as much detail as possible:
- Affected component (protocol adapter, proxy engine, supply-chain firewall, auth/mTLS, storage/CAS)
- Steps to reproduce or minimal proof-of-concept
- Potential impact (e.g., quarantine bypass, SSRF, digest spoofing, auth bypass, memory exhaustion)

We aim to acknowledge reports within 48 hours and provide a coordinated disclosure timeline once a fix is verified.

---

## Verifying Official Releases (Cosign + SBOM + SLSA Level 3)

Every `pkgwall` release (`v1.1.0+`) publishes:
1. **SHA-256 checksums** (`SHA256SUMS.txt`)
2. **Cosign / Sigstore keyless OIDC signatures** (`*.sigstore.json` bundles for every binary archive, SBOM, and `SHA256SUMS.txt`, plus container image digest signing)
3. **CycloneDX (`*.cdx.json`) and SPDX (`*.spdx.json`) SBOMs**
4. **SLSA Level 3 build provenance attestations** via GitHub Attestations

### Verify a Downloaded Release Archive

```bash
# 1. Verify Cosign/Sigstore signature bundle
cosign verify-blob \
  --bundle pkgwall-x86_64-unknown-linux-musl.tar.gz.sigstore.json \
  --certificate-identity-regexp "^https://github.com/rxxusp/pkgwall/.github/workflows/release.yml@" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  pkgwall-x86_64-unknown-linux-musl.tar.gz

# 2. Verify SLSA Level 3 GitHub build provenance attestation
gh attestation verify pkgwall-x86_64-unknown-linux-musl.tar.gz --repo rxxusp/pkgwall
```

### Verify the Multi-Arch Container Image

```bash
cosign verify \
  --certificate-identity-regexp "^https://github.com/rxxusp/pkgwall/.github/workflows/release.yml@" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/rxxusp/pkgwall:1.1.0

gh attestation verify oci://ghcr.io/rxxusp/pkgwall:1.1.0 --repo rxxusp/pkgwall
```

---

## Security Architecture Highlights

- **Digest Integrity:** Every cached blob is stored content-addressably by SHA-256 and verified during streaming write before atomic commit.
- **Redirect Auth Stripping:** `Authorization` headers are automatically stripped on cross-origin upstream redirects.
- **SSRF Protection:** Encoded upstream URLs (e.g., PyPI package paths) reject non-`http`/`https` schemes and path traversal.
- **Tamper-Evident Audit Chain:** Every allow, warn, quarantine, block, waiver creation, and waiver revocation event is SHA-256 hash-chained (`pkgwall audit --verify`) and exportable to JSON, NDJSON (Splunk/Datadog), RFC 4180 CSV, and SARIF 2.1.0.
- **Air-Gap Guarantee:** When `server.airgapped = true`, all outbound HTTP calls fail closed with HTTP `503` before any socket is opened.
- **FIPS-Ready TLS Boundary:** All TLS/mTLS transport uses `rustls` with a pluggable `CryptoProvider`, keeping the build clean for future FIPS 140-3 (`aws-lc-rs` FIPS module) enterprise packaging without altering application logic.
