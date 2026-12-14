#!/usr/bin/env bash
set -euo pipefail

IMAGE_REF="${1:?Usage: smoke-container.sh <image_ref> <expected_commit> [report_path]}"
EXPECTED_COMMIT="${2:?Usage: smoke-container.sh <image_ref> <expected_commit> [report_path]}"
REPORT_PATH="${3:-artifacts/smoke/container-smoke.json}"

mkdir -p "$(dirname "${REPORT_PATH}")"
CONTAINER_NAME="filecrypt-smoke-$$"
HOST_PORT="${SMOKE_PORT:-18080}"
BASE_URL="http://127.0.0.1:${HOST_PORT}"
TMP_DIR="$(mktemp -d)"

cleanup() {
  local rc=$?
  if [ "${rc}" -ne 0 ]; then
    echo "[smoke-container] Capturing container logs on failure..." >&2
    docker logs "${CONTAINER_NAME}" > "$(dirname "${REPORT_PATH}")/container-failure.log" 2>&1 || true
  fi
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "[smoke-container] Starting ${IMAGE_REF} on ${BASE_URL}..."
docker run -d \
  --name "${CONTAINER_NAME}" \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  -p "127.0.0.1:${HOST_PORT}:8080" \
  -e "BIND_HOST=0.0.0.0" \
  -e "PORT=8080" \
  -e "ALLOWED_HOSTS=127.0.0.1:${HOST_PORT},localhost:${HOST_PORT},127.0.0.1:8080,localhost:8080" \
  -e "ALLOWED_ORIGINS=http://127.0.0.1:${HOST_PORT},http://localhost:${HOST_PORT}" \
  "${IMAGE_REF}" >/dev/null

READY=0
for _ in $(seq 1 40); do
  if curl -fsS --max-time 2 "${BASE_URL}/healthz" > "${TMP_DIR}/healthz.json" 2>/dev/null; then
    READY=1
    break
  fi
  sleep 0.5
done

if [ "${READY}" -ne 1 ]; then
  echo "[smoke-container] ERROR: container failed readiness check within timeout" >&2
  exit 1
fi

curl -fsS --max-time 5 "${BASE_URL}/version" > "${TMP_DIR}/version.json"
ROOT_CODE="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "${BASE_URL}/")"
BAD_HOST_CODE="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 -H 'Host: evil.invalid' "${BASE_URL}/version")"

# Synthetic end-to-end crypto roundtrip
curl -fsS --max-time 15 -X POST -H "X-Lab-Request: 1" -H "Origin: ${BASE_URL}" "${BASE_URL}/api/keys" > "${TMP_DIR}/keys.json"
python3 - "${TMP_DIR}/keys.json" "${TMP_DIR}/pub.pem" "${TMP_DIR}/priv.pem" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1], encoding="utf-8").read())
open(sys.argv[2], "w", encoding="utf-8").write(d["public"])
open(sys.argv[3], "w", encoding="utf-8").write(d["private"])
PY

printf 'LR12 synthetic container smoke payload %s\n' "${EXPECTED_COMMIT}" > "${TMP_DIR}/plain.bin"
curl -fsS --max-time 15 -X POST \
  -H "X-Lab-Request: 1" \
  -H "Origin: ${BASE_URL}" \
  -F "file=@${TMP_DIR}/plain.bin;filename=plain.bin" \
  -F "key=@${TMP_DIR}/pub.pem;filename=pub.pem" \
  "${BASE_URL}/api/encrypt" -o "${TMP_DIR}/enc.l09f"

curl -fsS --max-time 15 -X POST \
  -H "X-Lab-Request: 1" \
  -H "Origin: ${BASE_URL}" \
  -F "file=@${TMP_DIR}/enc.l09f;filename=enc.l09f" \
  -F "key=@${TMP_DIR}/priv.pem;filename=priv.pem" \
  "${BASE_URL}/api/decrypt" -o "${TMP_DIR}/restored.bin"

cmp -s "${TMP_DIR}/plain.bin" "${TMP_DIR}/restored.bin"

# Tampered GCM tag must return 400
python3 - "${TMP_DIR}/enc.l09f" "${TMP_DIR}/tampered.l09f" <<'PY'
import sys
b = bytearray(open(sys.argv[1], "rb").read())
b[-1] ^= 1
open(sys.argv[2], "wb").write(b)
PY
TAMPER_CODE="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 -X POST \
  -H "X-Lab-Request: 1" \
  -H "Origin: ${BASE_URL}" \
  -F "file=@${TMP_DIR}/tampered.l09f;filename=tampered.l09f" \
  -F "key=@${TMP_DIR}/priv.pem;filename=priv.pem" \
  "${BASE_URL}/api/decrypt")"

python3 - "${IMAGE_REF}" "${EXPECTED_COMMIT}" "${TMP_DIR}/healthz.json" "${TMP_DIR}/version.json" \
  "${ROOT_CODE}" "${BAD_HOST_CODE}" "${TAMPER_CODE}" "${TMP_DIR}/plain.bin" "${TMP_DIR}/enc.l09f" "${TMP_DIR}/restored.bin" "${REPORT_PATH}" <<'PY'
import hashlib, json, sys, datetime

(image_ref, expected_commit, health_p, ver_p,
 root_code, bad_host_code, tamper_code, plain_p, enc_p, rest_p, out_p) = sys.argv[1:]

health = json.loads(open(health_p, encoding="utf-8").read())
ver = json.loads(open(ver_p, encoding="utf-8").read())
plain = open(plain_p, "rb").read()
enc = open(enc_p, "rb").read()
rest = open(rest_p, "rb").read()

assert health.get("status") == "ok" and health.get("temp_store") == "ready", f"unhealthy: {health}"
assert ver.get("commit") == expected_commit, f"commit mismatch: got {ver.get('commit')}, want {expected_commit}"
assert int(root_code) == 200, f"GET / returned {root_code}"
assert int(bad_host_code) == 403, f"foreign Host returned {bad_host_code}"
assert int(tamper_code) == 400, f"tampered container returned {tamper_code}"
assert plain == rest, "restored bytes mismatch"

report = {
    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "image_ref": image_ref,
    "expected_commit": expected_commit,
    "observed_commit": ver.get("commit"),
    "observed_version": ver.get("version"),
    "healthz": health,
    "get_root_http": int(root_code),
    "foreign_host_http": int(bad_host_code),
    "tampered_tag_http": int(tamper_code),
    "plain_bytes": len(plain),
    "container_bytes": len(enc),
    "byte_exact": plain == rest,
    "plain_sha256": hashlib.sha256(plain).hexdigest(),
    "status": "PASS",
}
open(out_p, "w", encoding="utf-8").write(json.dumps(report, indent=2))
print(json.dumps(report, indent=2))
PY

echo "[smoke-container] PASS"
