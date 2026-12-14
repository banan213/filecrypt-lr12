#!/usr/bin/env bash
set -euo pipefail

ART_DIR="${ARTIFACTS_DIR:-artifacts}/sast"
mkdir -p "${ART_DIR}"
REPORT="${ART_DIR}/semgrep.json"
rm -f "${REPORT}"

echo "[scan-sast] Semgrep version: $(semgrep --version)"
semgrep --version > "${ART_DIR}/semgrep-version.txt"

set +e
python3 security/check_sast.py . "${REPORT}" 2> "${ART_DIR}/semgrep-stderr.txt"
RC=$?
set -e

if [ ! -f "${REPORT}" ]; then
  echo "[scan-sast] ERROR: report ${REPORT} was not produced (rc=${RC})" >&2
  cat "${ART_DIR}/semgrep-stderr.txt" >&2 || true
  exit 2
fi

python3 - "${REPORT}" "${RC}" <<'PY' > "${ART_DIR}/sast-summary.json"
import json, sys
report_path, rc = sys.argv[1], int(sys.argv[2])
data = json.loads(open(report_path, encoding="utf-8").read())
summary = {
    "tool": "semgrep-ce",
    "version": data.get("version"),
    "scanned_files": len(data.get("paths", {}).get("scanned", [])),
    "findings_count": len(data.get("results", [])),
    "errors_count": len(data.get("errors", [])),
    "exit_code": rc,
    "status": "PASS" if rc == 0 else ("BLOCKED_FINDINGS" if rc == 1 else "TOOL_OR_POLICY_ERROR"),
}
print(json.dumps(summary, indent=2))
PY

cat "${ART_DIR}/sast-summary.json"
if [ "${RC}" -ne 0 ]; then
  echo "[scan-sast] FAILED with exit code ${RC}" >&2
  exit "${RC}"
fi

echo "[scan-sast] PASS (0 findings, 0 analyzer errors)"
