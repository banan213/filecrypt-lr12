#!/usr/bin/env bash
set -euo pipefail

ART_DIR="${ARTIFACTS_DIR:-artifacts}/unit"
mkdir -p "${ART_DIR}"

echo "[test-unit] Go version: $(go version)"
go version > "${ART_DIR}/go-version.txt"

echo "[test-unit] Running go vet..."
go vet ./... 2>&1 | tee "${ART_DIR}/go-vet.txt"

echo "[test-unit] Running unit tests (internal/cryptobox)..."
go test -count=1 -timeout 3m -json ./internal/cryptobox > "${ART_DIR}/unit.jsonl"

echo "[test-unit] Running full test suite with coverage and shuffle..."
go test -count=1 -timeout 4m -shuffle=on -coverprofile="${ART_DIR}/coverage.out" -json ./... > "${ART_DIR}/all-tests.jsonl"
go tool cover -func="${ART_DIR}/coverage.out" > "${ART_DIR}/go-coverage.txt"

if command -v gcc >/dev/null 2>&1; then
  echo "[test-unit] Running race detector (CGO_ENABLED=1 go test -race)..."
  CGO_ENABLED=1 go test -race -count=1 -timeout 4m -json ./... > "${ART_DIR}/race.jsonl"
  echo "race=PASS" > "${ART_DIR}/race-status.txt"
else
  echo "[test-unit] ERROR: gcc not found; race detector is required in Linux CI" >&2
  echo "race=MISSING_GCC" > "${ART_DIR}/race-status.txt"
  exit 1
fi

echo "[test-unit] PASS"
