#!/usr/bin/env bash
set -euo pipefail

ART_DIR="${ARTIFACTS_DIR:-artifacts}/integration"
mkdir -p "${ART_DIR}" evidence

APP_COMMIT="${APP_COMMIT:-$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)}"
APP_VERSION="${APP_VERSION:-1.2.0}"
APP_BUILD_TIME="${APP_BUILD_TIME:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"

echo "[test-integration] Building server binary (commit=${APP_COMMIT})..."
go build -trimpath -buildvcs=false \
  -ldflags="-s -w -X main.buildVersion=${APP_VERSION} -X main.buildCommit=${APP_COMMIT} -X main.buildTime=${APP_BUILD_TIME}" \
  -o ./filecrypt ./cmd/server

echo "[test-integration] Running Go HTTP integration tests (internal/web)..."
go test -count=1 -timeout 3m -json ./internal/web > "${ART_DIR}/http.jsonl"

echo "[test-integration] Running configured limits test (test-config.cjs)..."
node scripts/test-config.cjs ./filecrypt "${ART_DIR}/config.json"

echo "[test-integration] Running process/timeout/crash-cleanup test (test-process.cjs)..."
node scripts/test-process.cjs ./filecrypt > "${ART_DIR}/process-stdout.txt"
if [ -f evidence/process.json ]; then
  cp evidence/process.json "${ART_DIR}/process.json"
else
  echo "[test-integration] ERROR: missing evidence/process.json" >&2
  exit 1
fi

echo "[test-integration] PASS"
