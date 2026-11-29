# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories:
- https://github.com/rxxusp/pkgwall/security/advisories/new

Include as much detail as possible:
- Affected component (protocol adapter, proxy engine, supply-chain firewall, auth/mTLS, storage/CAS)
- Steps to reproduce or minimal proof-of-concept
- Potential impact (e.g., quarantine bypass, SSRF, digest spoofing, auth bypass, memory exhaustion)

We aim to acknowledge reports within 48 hours and provide a coordinated disclosure timeline once a fix is verified.

## Security Design Highlights

- **Digest Integrity:** Every cached blob is stored content-addressably by SHA-256 and verified during streaming write before atomic commit.
- **Redirect Auth Stripping:** `Authorization` headers are automatically stripped on cross-origin upstream redirects.
- **SSRF Protection:** Encoded upstream URLs (e.g., PyPI package paths) reject non-`http`/`https` schemes and path traversal.
- **Tamper-Evident Audit Chain:** Every allow, block, quarantine, and waiver decision is SHA-256 hash-chained and verifiable via `pkgwall audit --verify`.
- **Air-Gap Guarantee:** When `server.airgapped = true`, all outbound HTTP calls fail closed with HTTP `503` before any socket is opened.
