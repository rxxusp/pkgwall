#!/usr/bin/env bash
# Prepares a disposable demo workspace for docs/vhs/firewall-demo.tape
set -euo pipefail

DEMO_DIR="${1:-/tmp/pkgwall-vhs-demo}"
rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR"

cat > "$DEMO_DIR/openssf-malicious.json" <<'EOF'
[
  {
    "id": "MAL-2026-4201",
    "summary": "Malicious code in event-stream-evil (npm) - credential exfiltration in postinstall",
    "affected": [
      {
        "package": {
          "ecosystem": "npm",
          "name": "event-stream-evil"
        },
        "versions": ["4.0.1"]
      }
    ],
    "references": [
      {
        "type": "ADVISORY",
        "url": "https://osv.dev/vulnerability/MAL-2026-4201"
      }
    ],
    "database_specific": {
      "malicious-packages-origins": [
        { "source": "openssf-malicious-packages" }
      ]
    }
  }
]
EOF

cat > "$DEMO_DIR/demo-policy.toml" <<'EOF'
mode = "enforce"

[quarantine]
enabled = true
min_age_hours = 72
action = "quarantine"
allowlist = ["npm:@internal/*"]

[malware]
enabled = true
block_malicious = true
block_critical_advisories = true
min_cvss_block = 9.0
feeds = []

[license]
enabled = true
deny = ["AGPL-3.0-only", "GPL-3.0-only"]
action = "block"
EOF

echo "$DEMO_DIR"
