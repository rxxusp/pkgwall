#!/usr/bin/env sh
# pkgwall installer for macOS and Linux
# Usage:
#   curl --proto '=https' --tlsv1.2 -LsSf https://github.com/rxxusp/pkgwall/releases/latest/download/install.sh | sh
#   PKGWALL_VERSION=v0.1.0 PKGWALL_INSTALL_DIR=/usr/local/bin sh install.sh

set -eu

REPO="${PKGWALL_REPO:-rxxusp/pkgwall}"
INSTALL_DIR="${PKGWALL_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${PKGWALL_VERSION:-latest}"

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "error: required command '$1' not found" >&2
        exit 1
    fi
}

need_cmd curl
need_cmd tar
need_cmd mktemp

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
    Darwin)
        case "$ARCH" in
            arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
            x86_64|amd64)  TARGET="x86_64-apple-darwin" ;;
            *) echo "error: unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
        esac
        ;;
    Linux)
        LIBC="gnu"
        if command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl; then
            LIBC="musl"
        elif [ ! -e /lib64/ld-linux-x86-64.so.2 ] && [ ! -e /lib/ld-linux-aarch64.so.1 ] && [ ! -e /lib/x86_64-linux-gnu/libc.so.6 ] && [ ! -e /lib/aarch64-linux-gnu/libc.so.6 ]; then
            LIBC="musl"
        fi
        case "$ARCH" in
            x86_64|amd64)  TARGET="x86_64-unknown-linux-${LIBC}" ;;
            arm64|aarch64) TARGET="aarch64-unknown-linux-${LIBC}" ;;
            *) echo "error: unsupported Linux architecture: $ARCH" >&2; exit 1 ;;
        esac
        ;;
    *)
        echo "error: unsupported OS '$OS' — on Windows use install.ps1" >&2
        exit 1
        ;;
esac

if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
    case "$VERSION" in
        v*) TAG="$VERSION" ;;
        *)  TAG="v$VERSION" ;;
    esac
    BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

ARCHIVE="pkgwall-${TARGET}.tar.gz"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT INT TERM

echo "Downloading ${ARCHIVE} from ${BASE_URL}..."
curl --proto '=https' --tlsv1.2 -fLsS "${BASE_URL}/${ARCHIVE}" -o "${TMPDIR}/${ARCHIVE}"

if curl --proto '=https' --tlsv1.2 -fLsS "${BASE_URL}/SHA256SUMS.txt" -o "${TMPDIR}/SHA256SUMS.txt" 2>/dev/null; then
    EXPECTED="$(grep "  ${ARCHIVE}\$" "${TMPDIR}/SHA256SUMS.txt" | awk '{print $1}' | head -n 1 || true)"
    if [ -n "$EXPECTED" ]; then
        if command -v sha256sum >/dev/null 2>&1; then
            ACTUAL="$(sha256sum "${TMPDIR}/${ARCHIVE}" | awk '{print $1}')"
        elif command -v shasum >/dev/null 2>&1; then
            ACTUAL="$(shasum -a 256 "${TMPDIR}/${ARCHIVE}" | awk '{print $1}')"
        else
            ACTUAL=""
        fi
        if [ -n "$ACTUAL" ]; then
            if [ "$ACTUAL" != "$EXPECTED" ]; then
                echo "error: SHA-256 verification failed for ${ARCHIVE}!" >&2
                echo "  expected: ${EXPECTED}" >&2
                echo "  actual:   ${ACTUAL}" >&2
                exit 1
            fi
            echo "Verified SHA-256: ${ACTUAL}"
        fi
    fi
fi

mkdir -p "$INSTALL_DIR"
tar -xzf "${TMPDIR}/${ARCHIVE}" -C "${TMPDIR}"

BIN_PATH="$(find "${TMPDIR}" -maxdepth 3 -type f -name pkgwall | head -n 1)"
if [ -z "$BIN_PATH" ]; then
    echo "error: pkgwall binary not found in ${ARCHIVE}" >&2
    exit 1
fi

chmod +x "$BIN_PATH"
mv "$BIN_PATH" "${INSTALL_DIR}/pkgwall"

echo "Installed pkgwall to ${INSTALL_DIR}/pkgwall"
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        echo ""
        echo "Add ${INSTALL_DIR} to your PATH:"
        echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
        ;;
esac
"${INSTALL_DIR}/pkgwall" --version || true
