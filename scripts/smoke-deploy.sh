#!/usr/bin/env bash
set -euo pipefail

TARGET_URL="${1:?Usage: smoke-deploy.sh <target_url> <expected_commit> [report_path]}"
EXPECTED_COMMIT="${2:?Usage: smoke-deploy.sh <target_url> <expected_commit> [report_path]}"
REPORT_PATH="${3:-artifacts/smoke/deploy-smoke.json}"

TARGET_URL="${TARGET_URL%/}"
TIMEOUT_SECONDS="${SMOKE_TIMEOUT_SECONDS:-300}"
POLL_INTERVAL="${SMOKE_POLL_INTERVAL:-10}"

mkdir -p "$(dirname "${REPORT_PATH}")"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[smoke-deploy] Waiting for ${TARGET_URL} to serve commit=${EXPECTED_COMMIT} (timeout=${TIMEOUT_SECONDS}s)..."
START_TS="$(date +%s)"
MATCHED=0
ATTEMPTS=0
LAST_COMMIT="none"
LAST_HEALTH="none"

while true; do
  ATTEMPTS=$((ATTEMPTS + 1))
  NOW_TS="$(date +%s)"
  ELAPSED=$((NOW_TS - START_TS))
  if [ "${ELAPSED}" -gt "${TIMEOUT_SECONDS}" ]; then
    echo "[smoke-deploy] ERROR: timeout after ${ELAPSED}s (attempts=${ATTEMPTS}, last_commit=${LAST_COMMIT}, last_health=${LAST_HEALTH})" >&2
    exit 1
  fi

  H_CODE="$(curl -sS -o "${TMP_DIR}/healthz.json" -w '%{http_code}' --max-time 25 "${TARGET_URL}/healthz" || echo 000)"
  V_CODE="$(curl -sS -o "${TMP_DIR}/version.json" -w '%{http_code}' --max-time 25 "${TARGET_URL}/version" || echo 000)"

  if [ "${H_CODE}" = "200" ] && [ "${V_CODE}" = "200" ]; then
    LAST_HEALTH="$(python3 -c 'import json,sys; d=json.loads(open(sys.argv[1]).read()); print(d.get("status","?"))' "${TMP_DIR}/healthz.json" 2>/dev/null || echo parse_err)"
    LAST_COMMIT="$(python3 -c 'import json,sys; d=json.loads(open(sys.argv[1]).read()); print(d.get("commit","?"))' "${TMP_DIR}/version.json" 2>/dev/null || echo parse_err)"
    echo "[smoke-deploy] attempt=${ATTEMPTS} elapsed=${ELAPSED}s health=${LAST_HEALTH} commit=${LAST_COMMIT}"
    if [ "${LAST_HEALTH}" = "ok" ] && [ "${LAST_COMMIT}" = "${EXPECTED_COMMIT}" ]; then
      MATCHED=1
      break
    fi
  else
    echo "[smoke-deploy] attempt=${ATTEMPTS} elapsed=${ELAPSED}s health_http=${H_CODE} version_http=${V_CODE}"
  fi
  sleep "${POLL_INTERVAL}"
done

if [ "${MATCHED}" -ne 1 ]; then
  exit 1
fi

ROOT_CODE="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 20 "${TARGET_URL}/")"
curl -fsS --max-time 30 -X POST -H "X-Lab-Request: 1" -H "Origin: ${TARGET_URL}" "${TARGET_URL}/api/keys" > "${TMP_DIR}/keys.json"
python3 - "${TMP_DIR}/keys.json" "${TMP_DIR}/pub.pem" "${TMP_DIR}/priv.pem" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1], encoding="utf-8").read())
open(sys.argv[2], "w", encoding="utf-8").write(d["public"])
open(sys.argv[3], "w", encoding="utf-8").write(d["private"])
PY

printf 'LR12 post-deploy synthetic payload %s\n' "${EXPECTED_COMMIT}" > "${TMP_DIR}/plain.bin"
curl -fsS --max-time 30 -X POST \
  -H "X-Lab-Request: 1" \
  -H "Origin: ${TARGET_URL}" \
  -F "file=@${TMP_DIR}/plain.bin;filename=plain.bin" \
  -F "key=@${TMP_DIR}/pub.pem;filename=pub.pem" \
  "${TARGET_URL}/api/encrypt" -o "${TMP_DIR}/enc.l09f"

curl -fsS --max-time 30 -X POST \
  -H "X-Lab-Request: 1" \
  -H "Origin: ${TARGET_URL}" \
  -F "file=@${TMP_DIR}/enc.l09f;filename=enc.l09f" \
  -F "key=@${TMP_DIR}/priv.pem;filename=priv.pem" \
  "${TARGET_URL}/api/decrypt" -o "${TMP_DIR}/restored.bin"

cmp -s "${TMP_DIR}/plain.bin" "${TMP_DIR}/restored.bin"

python3 - "${TMP_DIR}/enc.l09f" "${TMP_DIR}/tampered.l09f" <<'PY'
import sys
b = bytearray(open(sys.argv[1], "rb").read())
b[-1] ^= 1
open(sys.argv[2], "wb").write(b)
PY

TAMPER_CODE="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 30 -X POST \
  -H "X-Lab-Request: 1" \
  -H "Origin: ${TARGET_URL}" \
  -F "file=@${TMP_DIR}/tampered.l09f;filename=tampered.l09f" \
  -F "key=@${TMP_DIR}/priv.pem;filename=priv.pem" \
  "${TARGET_URL}/api/decrypt")"

END_TS="$(date +%s)"
TOTAL_WAIT=$((END_TS - START_TS))

python3 - "${TARGET_URL}" "${EXPECTED_COMMIT}" "${ATTEMPTS}" "${TOTAL_WAIT}" \
  "${TMP_DIR}/healthz.json" "${TMP_DIR}/version.json" "${ROOT_CODE}" "${TAMPER_CODE}" \
  "${TMP_DIR}/plain.bin" "${TMP_DIR}/enc.l09f" "${TMP_DIR}/restored.bin" "${REPORT_PATH}" <<'PY'
import hashlib, json, sys, datetime

(target_url, expected_commit, attempts, total_wait,
 health_p, ver_p, root_code, tamper_code, plain_p, enc_p, rest_p, out_p) = sys.argv[1:]

health = json.loads(open(health_p, encoding="utf-8").read())
ver = json.loads(open(ver_p, encoding="utf-8").read())
plain = open(plain_p, "rb").read()
enc = open(enc_p, "rb").read()
rest = open(rest_p, "rb").read()

assert health.get("status") == "ok" and health.get("temp_store") == "ready"
assert ver.get("commit") == expected_commit
assert int(root_code) == 200
assert int(tamper_code) == 400
assert plain == rest

report = {
    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "target_url": target_url,
    "expected_commit": expected_commit,
    "observed_commit": ver.get("commit"),
    "observed_version": ver.get("version"),
    "build_time": ver.get("build_time"),
    "poll_attempts": int(attempts),
    "total_seconds": int(total_wait),
    "healthz": health,
    "get_root_http": int(root_code),
    "tampered_tag_http": int(tamper_code),
    "plain_bytes": len(plain),
    "container_bytes": len(enc),
    "byte_exact": plain == rest,
    "plain_sha256": hashlib.sha256(plain).hexdigest(),
    "synthetic_cleanup": "local temp files deleted; server temp result auto-removed after HTTP response",
    "status": "PASS",
}
open(out_p, "w", encoding="utf-8").write(json.dumps(report, indent=2))
print(json.dumps(report, indent=2))
PY

echo "[smoke-deploy] PASS"
