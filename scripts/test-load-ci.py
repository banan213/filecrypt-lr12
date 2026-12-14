#!/usr/bin/env python3
"""Bounded Linux CI load experiment for filecrypt (LR12 controlled manual workflow)."""
import concurrent.futures
import contextlib
import csv
import datetime
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import platform
import random
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "filecrypt"
OUT_DIR = Path(os.environ.get("LOAD_ARTIFACTS_DIR", ROOT / "artifacts/load"))
FILE_BYTES = int(os.environ.get("LOAD_FILE_BYTES", str(1024 * 1024)))  # 1 MiB
WORKERS = int(os.environ.get("LOAD_WORKERS", "2"))
PILOT_PER_WORKER = int(os.environ.get("LOAD_PILOT_PER_WORKER", "3"))
MAIN_PER_WORKER = int(os.environ.get("LOAD_MAIN_PER_WORKER", "40"))
MAIN_RUNS = int(os.environ.get("LOAD_MAIN_RUNS", "3"))
RUN_LIMIT_S = float(os.environ.get("LOAD_RUN_LIMIT_SECONDS", "60"))
RSS_STOP_BYTES = int(os.environ.get("LOAD_RSS_STOP_BYTES", str(1024 * 1024 * 1024)))
HTTP_TIMEOUT_S = float(os.environ.get("LOAD_HTTP_TIMEOUT_SECONDS", "10"))

BOUNDARY = b"lr12-MultipartBoundary7B4E21AC"
BASE = random.Random(97731).randbytes(FILE_BYTES - 8)
CLOCK = time.perf_counter
NOW = lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()


def proc_rss_bytes(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


def multipart(data: bytes, key: bytes) -> bytes:
    def field(name: bytes, filename: bytes, value: bytes) -> bytes:
        return (
            b"--" + BOUNDARY + b'\r\nContent-Disposition: form-data; name="'
            + name + b'"; filename="' + filename
            + b'"\r\nContent-Type: application/octet-stream\r\n\r\n'
            + value + b"\r\n"
        )
    return field(b"file", b"training.bin", data) + field(b"key", b"key.pem", key) + b"--" + BOUNDARY + b"--\r\n"


def file_request(conn, mode, data, key, record, filename, expected_length):
    started = CLOCK()
    try:
        conn.request("POST", "/api/" + mode, multipart(data, key), {
            "X-Lab-Request": "1",
            "Content-Type": "multipart/form-data; boundary=" + BOUNDARY.decode(),
        })
        res = conn.getresponse()
        record[mode + "_status"] = res.status
        result = res.read()
        if res.status != 200:
            raise ValueError(f"{mode}: HTTP {res.status}")
        disp = res.getheader("Content-Disposition", "").replace('"', "")
        if disp != "attachment; filename=" + filename or len(result) != expected_length:
            raise ValueError(f"{mode}: unexpected filename or length")
        return result
    finally:
        record[mode + "_ms"] = (CLOCK() - started) * 1000


def cycle(conn, keys, worker, index, phase):
    rec = {"worker": worker, "index": index, "phase": phase}
    start = CLOCK()
    try:
        plain = struct.pack("<II", worker, index) + BASE
        enc = file_request(conn, "encrypt", plain, keys[0], rec, "encrypted.l09f", len(plain) + 420)
        restored = file_request(conn, "decrypt", enc, keys[1], rec, "restored.bin", len(plain))
        if restored != plain:
            raise ValueError("restored mismatch")
        rec["byte_equal"] = True
    except Exception as exc:
        rec["error"] = str(exc)
    rec["cycle_ms"] = (CLOCK() - start) * 1000
    return rec


@contextlib.contextmanager
def start_server(folder: Path):
    with tempfile.TemporaryDirectory(prefix="lr12-load-") as tmp:
        tmp_path = Path(tmp)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
        cfg["addr"] = f"127.0.0.1:{port}"
        (folder / "config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        with (folder / "server.log").open("w", encoding="utf-8") as logf:
            env = {k: v for k, v in os.environ.items() if k not in ("BIND_HOST", "PORT", "ALLOWED_HOSTS", "ALLOWED_ORIGINS", "RENDER_EXTERNAL_HOSTNAME")}
            env["TMPDIR"] = tmp
            env["TMP"] = tmp
            env["TEMP"] = tmp
            proc = subprocess.Popen([str(BIN), "-config", str(folder / "config.json")], cwd=ROOT, stdout=logf, stderr=subprocess.STDOUT, env=env)
            try:
                for _ in range(100):
                    if proc.poll() is not None:
                        raise RuntimeError("server exited early")
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)
                    try:
                        conn.request("GET", "/healthz")
                        r = conn.getresponse()
                        r.read()
                        if r.status == 200:
                            break
                    except OSError:
                        time.sleep(0.05)
                    finally:
                        conn.close()
                else:
                    raise TimeoutError("server readiness timeout")
                sessions = list(tmp_path.glob("lab09-session-*"))
                if len(sessions) != 1:
                    raise RuntimeError("expected one session directory")
                yield proc, port, sessions[0]
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)


def run_phase(folder: Path, name: str, per_worker: int, keys: list):
    folder.mkdir(parents=True, exist_ok=True)
    result = {"name": name, "started_utc": NOW(), "status": "FAIL"}
    try:
        with start_server(folder) as (proc, port, session), contextlib.ExitStack() as stack:
            conns = [stack.enter_context(contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=HTTP_TIMEOUT_S))) for _ in range(WORKERS)]
            if not keys:
                conns[0].request("POST", "/api/keys", b"", {"X-Lab-Request": "1"})
                res = conns[0].getresponse()
                if res.status != 200:
                    raise RuntimeError(f"key generation HTTP {res.status}")
                data = json.loads(res.read())
                keys.extend([data["public"].encode(), data["private"].encode()])

            warm = [cycle(conn, keys, lane, 0, "warmup") for lane, conn in enumerate(conns)]
            if any("error" in row for row in warm):
                raise RuntimeError("warmup failed")

            cancelled = threading.Event()
            gate = threading.Event()
            ready = threading.Barrier(WORKERS + 1, timeout=10)
            lock = threading.Lock()
            records = []
            rss_samples = []
            issues = []

            def worker(lane):
                ready.wait()
                gate.wait()
                for i in range(1, per_worker + 1):
                    if cancelled.is_set():
                        break
                    row = cycle(conns[lane], keys, lane, i, "measurement")
                    if "error" in row:
                        cancelled.set()
                    with lock:
                        records.append(row)

            with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
                futs = [pool.submit(worker, i) for i in range(WORKERS)]
                ready.wait()
                start = CLOCK()
                rss_samples.append(proc_rss_bytes(proc.pid))
                gate.set()
                while True:
                    _, pending = concurrent.futures.wait(futs, timeout=0.2)
                    rss = proc_rss_bytes(proc.pid)
                    rss_samples.append(rss)
                    if rss > RSS_STOP_BYTES or (CLOCK() - start) >= RUN_LIMIT_S:
                        issues.append("guard reached")
                        cancelled.set()
                    if not pending:
                        break
                end = CLOCK()
                for f in futs:
                    f.result()

            elapsed = end - start
            valid = [r for r in records if r.get("byte_equal") is True and "error" not in r]
            lats = sorted(r["cycle_ms"] for r in valid)
            completed = len(valid)
            rem = len(list(session.iterdir()))
            result.update({
                "expected": per_worker * WORKERS,
                "successful": completed,
                "errors": len(records) - completed,
                "elapsed_s": round(elapsed, 3),
                "cycles_per_s": round(completed / elapsed, 2) if elapsed > 0 else 0,
                "p50_ms": round(statistics.median(lats), 2) if completed else None,
                "p95_ms": round(lats[math.ceil(0.95 * completed) - 1], 2) if completed else None,
                "server_max_rss_mib": round(max(rss_samples) / (1024 * 1024), 2) if rss_samples else 0,
                "remaining_files": rem,
                "issues": issues,
            })
            if completed != result["expected"] or rem != 0 or issues:
                raise RuntimeError("acceptance criteria unmet")
            result["status"] = "PASS"
    except Exception as exc:
        result["failure"] = str(exc)
        raise
    finally:
        result["ended_utc"] = NOW()
        (folder / "summary.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"[load-ci] {name}: {result['status']} ({result.get('successful', 0)}/{result.get('expected', 0)}, p95={result.get('p95_ms')} ms)", flush=True)
    return result


def main():
    if not BIN.exists():
        raise SystemExit("Build ./filecrypt before running scripts/test-load-ci.py")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    env_info = {
        "timestamp_utc": NOW(),
        "os": platform.platform(),
        "cpu_count": os.cpu_count(),
        "python": sys.version,
        "binary_sha256": hashlib.sha256(BIN.read_bytes()).hexdigest(),
        "limits": {
            "workers": WORKERS,
            "file_bytes": FILE_BYTES,
            "pilot_per_worker": PILOT_PER_WORKER,
            "main_per_worker": MAIN_PER_WORKER,
            "main_runs": MAIN_RUNS,
            "run_limit_seconds": RUN_LIMIT_S,
            "rss_stop_bytes": RSS_STOP_BYTES,
        },
        "note": "Shared GitHub Actions runner measurements are valid only for these recorded conditions.",
    }
    (OUT_DIR / "environment.json").write_text(json.dumps(env_info, indent=2), encoding="utf-8")

    keys = []
    summaries = [run_phase(OUT_DIR / "pilot", "pilot", PILOT_PER_WORKER, keys)]
    for i in range(1, MAIN_RUNS + 1):
        time.sleep(1.0)
        summaries.append(run_phase(OUT_DIR / f"main-{i}", f"main-{i}", MAIN_PER_WORKER, keys))

    (OUT_DIR / "load-summary.json").write_text(json.dumps({"environment": env_info, "runs": summaries}, indent=2), encoding="utf-8")
    with (OUT_DIR / "load-summary.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["name", "status", "expected", "successful", "errors", "elapsed_s", "cycles_per_s", "p50_ms", "p95_ms", "server_max_rss_mib", "remaining_files"])
        w.writeheader()
        for s in summaries:
            w.writerow({k: s.get(k) for k in w.fieldnames})


if __name__ == "__main__":
    main()
