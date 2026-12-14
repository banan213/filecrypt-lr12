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
  npm install --package-lock-only --ignore-scripts --no-audit --no-fund > "${ART_DIR}/npm-lock.log" 2>&1 || true
fi
set +e
npm audit --json > "${ART_DIR}/npm-audit.json" 2> "${ART_DIR}/npm-audit-stderr.txt"
NPM_RAW_RC=$?
set -e

set +e
python3 - "${ART_DIR}/govulncheck.json" "${ART_DIR}/govulncheck-stderr.txt" "${ART_DIR}/npm-audit.json" "${GO_RC}" "${NPM_RAW_RC}" "${ART_DIR}/sca-summary.json" <<'PY'
import json, pathlib, sys

go_path, go_err_path, npm_path, go_rc, npm_raw_rc, out_path = (
    sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
)

go_all_findings = []
go_called_osvs = set()
go_uncalled_osvs = set()
raw = pathlib.Path(go_path).read_text(encoding="utf-8", errors="replace")
dec = json.JSONDecoder()
idx = 0
parse_error = None
try:
    while idx < len(raw):
        while idx < len(raw) and raw[idx].isspace():
            idx += 1
        if idx >= len(raw):
            break
        obj, idx = dec.raw_decode(raw, idx)
        if "finding" in obj:
            f = obj["finding"]
            go_all_findings.append(f)
            osv = f.get("osv", "unknown")
            trace = f.get("trace") or []
            has_call_frame = any(frame.get("function") for frame in trace)
            if has_call_frame:
                go_called_osvs.add(osv)
            else:
                go_uncalled_osvs.add(osv)
except Exception as exc:
    parse_error = str(exc)

go_stderr = pathlib.Path(go_err_path).read_text(encoding="utf-8", errors="replace").strip()

npm_raw = pathlib.Path(npm_path).read_text(encoding="utf-8", errors="replace").strip()
npm_data = {}
npm_parse_error = None
try:
    npm_data = json.loads(npm_raw) if npm_raw else {}
except Exception as exc:
    npm_parse_error = str(exc)

vulns = npm_data.get("metadata", {}).get("vulnerabilities", {})
npm_error = npm_data.get("error")
high_or_crit = int(vulns.get("high", 0)) + int(vulns.get("critical", 0))

reasons = []
if parse_error:
    reasons.append(f"govulncheck json parse error: {parse_error}")
if go_rc not in (0, 3):
    reasons.append(f"govulncheck tool error (rc={go_rc}): {go_stderr[:300]}")
if go_rc == 3 or go_called_osvs:
    reasons.append(f"reachable Go vulnerabilities detected: {sorted(go_called_osvs)}")
if npm_parse_error:
    reasons.append(f"npm audit json parse error: {npm_parse_error}")
if npm_error:
    reasons.append(f"npm audit error: {npm_error}")
if high_or_crit > 0:
    reasons.append(f"npm high/critical vulnerabilities: {high_or_crit}")

status = "PASS" if not reasons else "FAIL"
summary = {
    "govulncheck_exit_code": go_rc,
    "govulncheck_called_vulnerabilities": sorted(go_called_osvs),
    "govulncheck_informational_uncalled_osvs": sorted(go_uncalled_osvs - go_called_osvs),
    "govulncheck_stderr_preview": go_stderr[:300],
    "npm_audit_raw_exit_code": npm_raw_rc,
    "npm_vulnerabilities": vulns,
    "npm_high_or_critical": high_or_crit,
    "policy": "block on reachable Go vulnerabilities, scanner error, or npm high/critical vulnerabilities",
    "failure_reasons": reasons,
    "status": status,
}
text = json.dumps(summary, indent=2)
pathlib.Path(out_path).write_text(text + "\n", encoding="utf-8")
print(text)
sys.exit(0 if status == "PASS" else 1)
PY
EVAL_RC=$?
set -e

if [ "${EVAL_RC}" -ne 0 ]; then
  echo "[scan-sca] FAILED (rc=${EVAL_RC})" >&2
  exit "${EVAL_RC}"
fi

echo "[scan-sca] PASS"
