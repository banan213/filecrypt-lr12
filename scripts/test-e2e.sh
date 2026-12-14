#!/usr/bin/env bash
set -euo pipefail

ART_DIR="${ARTIFACTS_DIR:-artifacts}/e2e"
mkdir -p "${ART_DIR}" evidence

APP_COMMIT="${APP_COMMIT:-$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)}"
APP_VERSION="${APP_VERSION:-1.2.0}"
APP_BUILD_TIME="${APP_BUILD_TIME:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"

if [ ! -x ./filecrypt ]; then
  echo "[test-e2e] Building server binary..."
  go build -trimpath -buildvcs=false \
    -ldflags="-s -w -X main.buildVersion=${APP_VERSION} -X main.buildCommit=${APP_COMMIT} -X main.buildTime=${APP_BUILD_TIME}" \
    -o ./filecrypt ./cmd/server
fi

echo "[test-e2e] Running Playwright browser E2E suite..."
LR10_BROWSER="${LR10_BROWSER:-bundled}" node scripts/test-browser.cjs ./filecrypt | tee "${ART_DIR}/browser-stdout.txt"

for f in browser.json js-v8.json; do
  if [ -f "evidence/${f}" ]; then
    cp "evidence/${f}" "${ART_DIR}/${f}"
  else
    echo "[test-e2e] ERROR: expected report evidence/${f} was not created" >&2
    exit 1
  fi
done

echo "[test-e2e] PASS"
