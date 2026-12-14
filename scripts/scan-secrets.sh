#!/usr/bin/env bash
set -euo pipefail

ART_DIR="${ARTIFACTS_DIR:-artifacts}/secrets"
mkdir -p "${ART_DIR}"
REPORT="${ART_DIR}/gitleaks.json"
rm -f "${REPORT}"

echo "[scan-secrets] gitleaks version: $(gitleaks version)"
gitleaks version > "${ART_DIR}/gitleaks-version.txt"

set +e
gitleaks detect \
  --source . \
  --no-git \
  --redact \
  --exit-code 1 \
  --report-format json \
  --report-path "${REPORT}" \
  > "${ART_DIR}/gitleaks-stdout.txt" 2> "${ART_DIR}/gitleaks-stderr.txt"
RC=$?
set -e

if [ ! -f "${REPORT}" ]; then
  echo "[]" > "${REPORT}"
fi

python3 - "${REPORT}" "${RC}" <<'PY' > "${ART_DIR}/secrets-summary.json"
import json, sys
report_path, rc = sys.argv[1], int(sys.argv[2])
findings = json.loads(open(report_path, encoding="utf-8").read() or "[]")
summary = {
    "tool": "gitleaks",
    "findings_count": len(findings),
    "exit_code": rc,
    "status": "PASS" if rc == 0 and len(findings) == 0 else "FAIL",
}
print(json.dumps(summary, indent=2))
PY

cat "${ART_DIR}/secrets-summary.json"
if [ "${RC}" -ne 0 ]; then
  echo "[scan-secrets] FAILED: potential secrets detected or scanner error (rc=${RC})" >&2
  cat "${ART_DIR}/gitleaks-stderr.txt" >&2 || true
  cat "${REPORT}" >&2 || true
  exit "${RC}"
fi

echo "[scan-secrets] PASS (0 secrets found)"
