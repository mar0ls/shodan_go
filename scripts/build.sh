#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT"

# Shodan-Go POSIX build helper (Linux/macOS)
# Usage:
#   ./scripts/build.sh                         # build local binary (default name)
#   ./scripts/build.sh linux-amd64            # cross-build Linux AMD64
#   ./scripts/build.sh macos-arm64            # cross-build macOS ARM64
#   ./scripts/build.sh windows-amd64          # cross-build Windows AMD64
#   ./scripts/build.sh local my-custom-name   # custom output name

OUT=${2:-shodan-go}
TARGET=${1:-local}
VERSION=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
COMMIT=${COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo none)}
DATE=${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
LDFLAGS="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}"

case "$TARGET" in
  local)
    echo "Building local binary -> $OUT"
    go build -ldflags "$LDFLAGS" -o "$OUT" .
    ;;
  linux-amd64)
    echo "Cross-building linux/amd64 -> $OUT-linux-amd64"
    GOOS=linux GOARCH=amd64 go build -ldflags "$LDFLAGS" -o "$OUT-linux-amd64" .
    ;;
  linux-arm64)
    echo "Cross-building linux/arm64 -> $OUT-linux-arm64"
    GOOS=linux GOARCH=arm64 go build -ldflags "$LDFLAGS" -o "$OUT-linux-arm64" .
    ;;
  macos-amd64)
    echo "Cross-building darwin/amd64 -> $OUT-macos-amd64"
    GOOS=darwin GOARCH=amd64 go build -ldflags "$LDFLAGS" -o "$OUT-macos-amd64" .
    ;;
  macos-arm64)
    echo "Cross-building darwin/arm64 -> $OUT-macos-arm64"
    GOOS=darwin GOARCH=arm64 go build -ldflags "$LDFLAGS" -o "$OUT-macos-arm64" .
    ;;
  windows-amd64)
    echo "Cross-building windows/amd64 -> $OUT-windows-amd64.exe"
    GOOS=windows GOARCH=amd64 go build -ldflags "$LDFLAGS" -o "$OUT-windows-amd64.exe" .
    ;;
  windows-arm64)
    echo "Cross-building windows/arm64 -> $OUT-windows-arm64.exe"
    GOOS=windows GOARCH=arm64 go build -ldflags "$LDFLAGS" -o "$OUT-windows-arm64.exe" .
    ;;
  *)
    echo "Unknown target: $TARGET" >&2
    exit 2
    ;;
esac

echo "Build complete."
