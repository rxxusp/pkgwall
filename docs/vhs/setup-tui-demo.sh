#!/usr/bin/env bash
# Starts a disposable local pkgwall server + mock upstream with live 5-ecosystem traffic for tui-demo.tape
set -euo pipefail

DEMO_DIR="${1:-/tmp/pkgwall-vhs-tui}"
# Stop any stale demo processes from prior runs
for f in "$DEMO_DIR"/*.pid; do
    [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true
done
rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR"

# Start tiny local mock upstream server on 127.0.0.1:19191
cat > "$DEMO_DIR/mock_upstream.py" <<'PY'
import hashlib, http.server, json, socketserver, datetime

OCI_BLOB = b"pkgwall-oci-layer-demo-payload-" * 8192
OCI_SHA = hashlib.sha256(OCI_BLOB).hexdigest()
NPM_TGZ = b"pkgwall-npm-tarball-demo-" * 4096
PYPI_WHL = b"pkgwall-pypi-wheel-demo-" * 4096
PYPI_SHA = hashlib.sha256(PYPI_WHL).hexdigest()
CRATE_BYTES = b"pkgwall-cargo-crate-demo-" * 4096
CRATE_SHA = hashlib.sha256(CRATE_BYTES).hexdigest()
JAR_BYTES = b"PK\x03\x04pkgwall-maven-jar-demo-" * 4096

OLD_TS = "2025-01-15T00:00:00Z"
NEW_TS = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        p = self.path
        if p == "/v2/":
            self.send_response(200)
            self.send_header("Docker-Distribution-Api-Version", "registry/2.0")
            self.end_headers()
            self.wfile.write(b"{}")
        elif p.startswith("/v2/library/alpine/blobs/"):
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(OCI_BLOB)))
            self.end_headers()
            self.wfile.write(OCI_BLOB)
        elif p == "/npm/lodash":
            doc = {
                "name": "lodash",
                "dist-tags": {"latest": "4.17.21"},
                "time": {"4.17.21": OLD_TS, "4.17.22": NEW_TS},
                "versions": {
                    "4.17.21": {"name": "lodash", "version": "4.17.21", "license": "MIT", "dist": {"tarball": "http://127.0.0.1:19191/npm/lodash/-/lodash-4.17.21.tgz"}},
                    "4.17.22": {"name": "lodash", "version": "4.17.22", "license": "MIT", "dist": {"tarball": "http://127.0.0.1:19191/npm/lodash/-/lodash-4.17.22.tgz"}},
                },
            }
            raw = json.dumps(doc).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif p.startswith("/npm/lodash/-/"):
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(NPM_TGZ)))
            self.end_headers()
            self.wfile.write(NPM_TGZ)
        elif p.startswith("/pypi/simple/requests"):
            doc = {
                "meta": {"api-version": "1.1"},
                "name": "requests",
                "files": [
                    {"filename": "requests-2.32.3-py3-none-any.whl", "url": "http://127.0.0.1:19191/pypi/files/requests-2.32.3-py3-none-any.whl", "hashes": {"sha256": PYPI_SHA}, "upload-time": OLD_TS}
                ],
            }
            raw = json.dumps(doc).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.pypi.simple.v1+json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif p.startswith("/pypi/files/"):
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(PYPI_WHL)))
            self.end_headers()
            self.wfile.write(PYPI_WHL)
        elif p == "/cargo/index/se/rd/serde":
            line = json.dumps({"name": "serde", "vers": "1.0.219", "deps": [], "cksum": CRATE_SHA, "features": {}, "yanked": False}) + "\n"
            raw = line.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif p.startswith("/cargo/dl/"):
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(CRATE_BYTES)))
            self.end_headers()
            self.wfile.write(CRATE_BYTES)
        elif p.startswith("/maven/"):
            self.send_response(200)
            self.send_header("Content-Type", "application/java-archive")
            self.send_header("Content-Length", str(len(JAR_BYTES)))
            self.end_headers()
            self.wfile.write(JAR_BYTES)
        else:
            self.send_response(404)
            self.end_headers()

socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("127.0.0.1", 19191), Handler) as httpd:
    httpd.serve_forever()
PY

nohup python3 "$DEMO_DIR/mock_upstream.py" >/dev/null 2>&1 </dev/null &
UPSTREAM_PID=$!
echo "$UPSTREAM_PID" > "$DEMO_DIR/upstream.pid"

cat > "$DEMO_DIR/policy.toml" <<'EOF'
mode = "enforce"

[quarantine]
enabled = true
min_age_hours = 72
action = "quarantine"
allowlist = []

[malware]
enabled = true
block_malicious = true
block_critical_advisories = true
min_cvss_block = 9.0
feeds = []

[license]
enabled = true
deny = ["AGPL-3.0-only"]
action = "block"
EOF

cat > "$DEMO_DIR/pkgwall.toml" <<EOF
policy_path = "$DEMO_DIR/policy.toml"

[server]
bind = "127.0.0.1:18181"
public_url = "http://127.0.0.1:18181"
airgapped = false

[storage]
backend = "local"
root = "$DEMO_DIR/blobs"

[metadata]
backend = "sqlite"
path = "$DEMO_DIR/pkgwall.db"

[upstreams.oci]
default_registry = "http://127.0.0.1:19191"

[upstreams.npm]
url = "http://127.0.0.1:19191/npm"

[upstreams.pypi]
url = "http://127.0.0.1:19191/pypi"

[upstreams.cargo]
index_url = "http://127.0.0.1:19191/cargo/index"
dl_url = "http://127.0.0.1:19191/cargo/dl/{crate}/{crate}-{version}.crate"

[upstreams.maven]
url = "http://127.0.0.1:19191/maven"
EOF

cat > "$DEMO_DIR/malicious.json" <<'EOF'
[
  {
    "id": "MAL-2026-4201",
    "summary": "Malicious npm package event-stream-evil",
    "affected": [{"package": {"ecosystem": "npm", "name": "event-stream-evil"}, "versions": ["4.0.1"]}],
    "database_specific": {"malicious-packages-origins": [{"source": "openssf"}]}
  }
]
EOF

pkgwall feed sync --config "$DEMO_DIR/pkgwall.toml" --offline-bundle "$DEMO_DIR/malicious.json" >/dev/null
nohup pkgwall serve --config "$DEMO_DIR/pkgwall.toml" >"$DEMO_DIR/server.log" 2>&1 </dev/null &
SERVER_PID=$!
echo "$SERVER_PID" > "$DEMO_DIR/server.pid"

# Wait for /readyz
for _ in $(seq 1 40); do
    if curl -fsS http://127.0.0.1:18181/readyz >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done

OCI_SHA="$(python3 -c 'import hashlib; print(hashlib.sha256(b"pkgwall-oci-layer-demo-payload-" * 8192).hexdigest())')"

# Prime realistic 5-ecosystem traffic + cache hits + firewall decisions
curl -fsS "http://127.0.0.1:18181/v2/library/alpine/blobs/sha256:${OCI_SHA}" >/dev/null
curl -fsS "http://127.0.0.1:18181/v2/library/alpine/blobs/sha256:${OCI_SHA}" >/dev/null
curl -fsS "http://127.0.0.1:18181/v2/library/alpine/blobs/sha256:${OCI_SHA}" >/dev/null
curl -fsS "http://127.0.0.1:18181/npm/lodash" >/dev/null
curl -fsS "http://127.0.0.1:18181/npm/lodash/-/lodash-4.17.21.tgz" >/dev/null
curl -fsS "http://127.0.0.1:18181/npm/lodash/-/lodash-4.17.21.tgz" >/dev/null
curl -fsS -H "Accept: application/vnd.pypi.simple.v1+json" "http://127.0.0.1:18181/pypi/simple/requests/" >/dev/null
curl -fsS -H "Accept: application/vnd.pypi.simple.v1+json" "http://127.0.0.1:18181/pypi/simple/requests/" >/dev/null
curl -fsS -H "Accept: application/vnd.pypi.simple.v1+json" "http://127.0.0.1:18181/pypi/simple/requests/" >/dev/null
curl -fsS "http://127.0.0.1:18181/cargo/index/se/rd/serde" >/dev/null
curl -fsS "http://127.0.0.1:18181/cargo/api/v1/crates/serde/1.0.219/download" >/dev/null
curl -fsS "http://127.0.0.1:18181/cargo/api/v1/crates/serde/1.0.219/download" >/dev/null
curl -fsS "http://127.0.0.1:18181/maven/com/google/guava/guava/33.3.1-jre/guava-33.3.1-jre.jar" >/dev/null
curl -fsS "http://127.0.0.1:18181/maven/com/google/guava/guava/33.3.1-jre/guava-33.3.1-jre.jar" >/dev/null
curl -fsS "http://127.0.0.1:18181/maven/com/google/guava/guava/33.3.1-jre/guava-33.3.1-jre.jar.sha256" >/dev/null
curl -s "http://127.0.0.1:18181/npm/lodash/-/lodash-4.17.22.tgz" >/dev/null || true
curl -s "http://127.0.0.1:18181/npm/event-stream-evil/-/event-stream-evil-4.0.1.tgz" >/dev/null || true

# Background pulse so throughput sparkline and firewall audit feed stay lively
nohup bash -c '
    for i in $(seq 1 30); do
        curl -fsS "http://127.0.0.1:18181/v2/library/alpine/blobs/sha256:'"$OCI_SHA"'" >/dev/null 2>&1 || true
        curl -fsS "http://127.0.0.1:18181/npm/lodash/-/lodash-4.17.21.tgz" >/dev/null 2>&1 || true
        curl -fsS -H "Accept: application/vnd.pypi.simple.v1+json" "http://127.0.0.1:18181/pypi/simple/requests/" >/dev/null 2>&1 || true
        curl -fsS "http://127.0.0.1:18181/cargo/api/v1/crates/serde/1.0.219/download" >/dev/null 2>&1 || true
        curl -fsS "http://127.0.0.1:18181/maven/com/google/guava/guava/33.3.1-jre/guava-33.3.1-jre.jar" >/dev/null 2>&1 || true
        if (( i % 3 == 0 )); then
            curl -s "http://127.0.0.1:18181/npm/lodash/-/lodash-4.17.22.tgz" >/dev/null 2>&1 || true
        fi
        if (( i % 4 == 0 )); then
            curl -s "http://127.0.0.1:18181/npm/event-stream-evil/-/event-stream-evil-4.0.1.tgz" >/dev/null 2>&1 || true
        fi
        sleep 0.45
    done
' >/dev/null 2>&1 </dev/null &
echo "$!" > "$DEMO_DIR/pulse.pid"

echo "$DEMO_DIR"
