#!/usr/bin/env bash
set -euo pipefail

ART_DIR="${ARTIFACTS_DIR:-artifacts}/sca"
mkdir -p "${ART_DIR}"

echo "[scan-sca] Running govulncheck..."
govulncheck -version > "${ART_DIR}/govulncheck-version.txt" 2>&1 || true
set +e
govulncheck -json ./... > "${ART_DIR}/govulncheck.json" 2> "${ART_DIR}/govulncheck-stderr.txt"
GO_RC=$?
set -e

echo "[scan-sca] Running npm audit (devDependencies)..."
if [ ! -f package-lock.json ]; then
  npm install --package-lock-only --ignore-scripts --no-audit --no-fund >/dev/null 2>&1 || true
fi
set +e
npm audit --json > "${ART_DIR}/npm-audit.json" 2> "${ART_DIR}/npm-audit-stderr.txt"
NPM_RAW_RC=$?
set -e

python3 - "${ART_DIR}/govulncheck.json" "${ART_DIR}/npm-audit.json" "${GO_RC}" "${NPM_RAW_RC}" <<'PY' > "${ART_DIR}/sca-summary.json"
import json, sys

go_path, npm_path, go_rc, npm_raw_rc = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])

# govulncheck outputs a stream of JSON objects
go_findings = []
raw = open(go_path, encoding="utf-8").read()
dec = json.JSONDecoder()
idx = 0
while idx < len(raw):
    while idx < len(raw) and raw[idx].isspace():
        idx += 1
    if idx >= len(raw):
        break
    obj, idx = dec.raw_decode(raw, idx)
    if "finding" in obj:
        go_findings.append(obj["finding"])

npm_data = json.loads(open(npm_path, encoding="utf-8").read() or "{}")
vulns = npm_data.get("metadata", {}).get("vulnerabilities", {})
high_or_crit = int(vulns.get("high", 0)) + int(vulns.get("critical", 0))

status = "PASS"
if go_rc != 0 or go_findings or high_or_crit > 0:
    status = "FAIL"

summary = {
    "govulncheck_exit_code": go_rc,
    "govulncheck_findings": len(go_findings),
    "npm_audit_raw_exit_code": npm_raw_rc,
    "npm_vulnerabilities": vulns,
    "npm_high_or_critical": high_or_crit,
    "policy": "block on any govulncheck finding/error or npm high/critical vulnerability",
    "status": status,
}
print(json.dumps(summary, indent=2))
if status != "PASS":
    sys.exit(1)
PY

cat "${ART_DIR}/sca-summary.json"
echo "[scan-sca] PASS"
