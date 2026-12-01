"""Bounded Windows experiment on the filecrypt process started by this script."""
import concurrent.futures
import contextlib
import ctypes
from ctypes import wintypes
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
import winreg

ROOT = Path(__file__).resolve().parents[1]
PLAN = json.loads((ROOT / "evidence/load-plan.json").read_text(encoding="utf-8"))
EXE = ROOT / "filecrypt.exe"
BOUNDARY = b"lr10-MultipartBoundary9F19F7AC"
BASE = random.Random(97731).randbytes(PLAN["file_bytes"] - 8)
CLOCK = time.perf_counter
NOW = lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()


def dump(path, obj):
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Memory(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
        (k, ctypes.c_size_t) for k in ("peak", "working", "peakPaged", "paged",
                                        "peakNonPaged", "nonPaged", "commit", "peakCommit")]


class SystemMemory(ctypes.Structure):
    _fields_ = [("length", wintypes.DWORD), ("load", wintypes.DWORD)] + [
        (k, ctypes.c_ulonglong) for k in ("totalPhysical", "availablePhysical", "totalPage",
                                          "availablePage", "totalVirtual", "availableVirtual", "extended")]


kernel = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
kernel.OpenProcess.restype = wintypes.HANDLE
kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
kernel.GetProcessTimes.argtypes = (wintypes.HANDLE,) + (ctypes.POINTER(wintypes.FILETIME),) * 4
psapi.GetProcessMemoryInfo.argtypes = (wintypes.HANDLE, ctypes.POINTER(Memory), wintypes.DWORD)
kernel.GlobalMemoryStatusEx.argtypes = (ctypes.POINTER(SystemMemory),)


@contextlib.contextmanager
def process_handle(pid):
    handle = kernel.OpenProcess(0x0410, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield handle
    finally:
        kernel.CloseHandle(handle)


def metrics(handle):
    times = [wintypes.FILETIME() for _ in range(4)]
    if not kernel.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
        raise ctypes.WinError(ctypes.get_last_error())
    cpu = sum((t.dwHighDateTime << 32) + t.dwLowDateTime for t in times[2:]) / 10_000_000
    mem = Memory()
    mem.cb = ctypes.sizeof(mem)
    if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(mem), mem.cb):
        raise ctypes.WinError(ctypes.get_last_error())
    return cpu, mem.working


def host_info():
    mem = SystemMemory()
    mem.length = ctypes.sizeof(mem)
    if not kernel.GlobalMemoryStatusEx(ctypes.byref(mem)):
        raise ctypes.WinError(ctypes.get_last_error())
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as k:
        cpu = winreg.QueryValueEx(k, "ProcessorNameString")[0].strip()
    return dict(os=platform.platform(), windowsVersion=str(sys.getwindowsversion()), cpu=cpu,
                logicalProcessors=os.cpu_count(), physicalMemoryBytes=mem.totalPhysical,
                python=sys.version, executableSHA256=sha(EXE), planSHA256=sha(ROOT / "evidence/load-plan.json"),
                driverSHA256=sha(Path(__file__)), configSHA256=sha(ROOT / "config.json"),
                appRevision=PLAN["app_revision"])


def multipart(data, key):
    def field(name, filename, value):
        return b'--' + BOUNDARY + b'\r\nContent-Disposition: form-data; name="' + name + b'"; filename="' + filename + b'"\r\nContent-Type: application/octet-stream\r\n\r\n' + value + b'\r\n'
    return field(b"file", b"training.bin", data) + field(b"key", b"key.pem", key) + b"--" + BOUNDARY + b"--\r\n"


def file_request(conn, mode, data, key, record, filename, expected_length):
    started = CLOCK()
    try:
        conn.request("POST", "/api/" + mode, multipart(data, key), {
            "X-Lab-Request": "1", "Content-Type": "multipart/form-data; boundary=" + BOUNDARY.decode()})
        res = conn.getresponse()
        record[mode + "_status"] = res.status
        result = res.read()
        if res.status != 200:
            raise ValueError(f"{mode}: HTTP {res.status}")
        disp = res.getheader("Content-Disposition", "").replace('"', '')
        if disp != "attachment; filename=" + filename or len(result) != expected_length:
            raise ValueError(f"{mode}: incorrect output name or length")
        return result
    finally:
        record[mode + "_ms"] = (CLOCK() - started) * 1000


def cycle(connection, keys, worker, index, phase):
    record = dict(worker=worker, index=index, phase=phase)
    start = CLOCK()
    try:
        plain = struct.pack("<II", worker, index) + BASE
        encrypted = file_request(connection, "encrypt", plain, keys[0], record, "encrypted.l09f", len(plain) + 420)
        restored = file_request(connection, "decrypt", encrypted, keys[1], record, "restored.bin", len(plain))
        if restored != plain:
            raise ValueError("restored content mismatch")
        record["byte_equal"] = True
    except Exception as exc:
        record["error"] = str(exc)
    record["cycle_ms"] = (CLOCK() - start) * 1000
    return record


@contextlib.contextmanager
def server(folder):
    with tempfile.TemporaryDirectory(prefix="lr10-load-") as temp:
        tmp = Path(temp)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        config = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
        config["addr"] = f"127.0.0.1:{port}"
        dump(folder / "config.json", config)
        with (folder / "server.log").open("w", encoding="utf-8") as log:
            proc = subprocess.Popen([str(EXE), "-config", str(folder / "config.json")], cwd=ROOT,
                                    stdout=log, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW,
                                    env={**os.environ, "TEMP": temp, "TMP": temp})
            try:
                for _ in range(100):
                    if proc.poll() is not None:
                        raise RuntimeError("server exited before ready")
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=.3)
                    try:
                        conn.request("GET", "/")
                        r = conn.getresponse()
                        r.read()
                        if r.status == 200:
                            break
                    except OSError:
                        time.sleep(.05)
                    finally:
                        conn.close()
                else:
                    raise TimeoutError("server readiness")
                sessions = list(tmp.glob("lab09-session-*"))
                if len(sessions) != 1 or list(sessions[0].iterdir()):
                    raise RuntimeError("initial result directory not empty or not unique")
                yield proc, port, sessions[0]
            finally:
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=5)


def measured(connections, keys, count, app_handle, generator_handle, folder):
    cancelled = threading.Event()
    gate = threading.Event()
    ready = threading.Barrier(len(connections) + 1, timeout=10)
    write_lock = threading.Lock()
    records, samples = [], []
    issues = []
    def worker(lane, out):
        ready.wait()
        gate.wait()
        for i in range(1, count + 1):
            if cancelled.is_set():
                break
            row = cycle(connections[lane], keys, lane, i, "measurement")
            row["start_offset_ms"] = (CLOCK() - start) * 1000 - row["cycle_ms"]
            if "error" in row:
                cancelled.set()
            with write_lock:
                records.append(row)
                out.write(json.dumps(row) + "\n")
    def sample():
        srv, gen = metrics(app_handle), metrics(generator_handle)
        samples.append(dict(offset_ms=(CLOCK()-start)*1000, server_cpu_s=srv[0], generator_cpu_s=gen[0],
                            server_rss=srv[1], generator_rss=gen[1]))
        if srv[1] > PLAN["rss_stop_bytes"] or CLOCK()-start >= PLAN["run_limit_seconds"]:
            if not issues:
                issues.append("resource or duration guard reached")
            cancelled.set()
    with (folder / "cycles.jsonl").open("w",encoding="utf-8",buffering=1) as out, concurrent.futures.ThreadPoolExecutor(max_workers=len(connections)) as pool:
        futures = [pool.submit(worker, i, out) for i in range(len(connections))]
        try:
            ready.wait()
            start = CLOCK()
            sample()
            gate.set()
            while True:
                _, pending = concurrent.futures.wait(futures, timeout=PLAN["sample_interval_ms"]/1000)
                if not pending:
                    break
                sample()
            end = CLOCK()
            sample()
            for f in futures:
                f.result()
        finally:
            cancelled.set()
            gate.set()
            dump(folder / "resources.json", samples)
    elapsed = end-start
    valid = [r for r in records if r.get("byte_equal") is True and "error" not in r]
    latencies = sorted(r["cycle_ms"] for r in valid)
    completed = len(valid)
    last,first = samples[-1],samples[0]
    return dict(expected=count*len(connections), attempted=len(records), successful=completed,
                errors=len(records)-completed, elapsed_s=elapsed, cycles_per_s=completed/elapsed,
                p50_ms=statistics.median(latencies) if completed else None,
                p95_ms=latencies[math.ceil(.95*completed)-1] if completed else None,
                checked_payload_bytes=completed*PLAN["file_bytes"],
                server_cpu_s=last["server_cpu_s"]-first["server_cpu_s"],
                generator_cpu_s=last["generator_cpu_s"]-first["generator_cpu_s"],
                server_max_sampled_rss=max(s["server_rss"] for s in samples),
                generator_max_sampled_rss=max(s["generator_rss"] for s in samples),
                samples=len(samples), issues=issues)


def run(folder, name, per_worker, key_cache):
    folder.mkdir()
    result = dict(name=name, started_utc=NOW(), status="FAIL")
    try:
        with server(folder) as (proc,port,session), process_handle(proc.pid) as app, process_handle(os.getpid()) as gen, contextlib.ExitStack() as stack:
            conns = [stack.enter_context(contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=PLAN["http_timeout_seconds"]))) for _ in range(PLAN["workers"])]
            if not key_cache:
                conns[0].request("POST","/api/keys",b"",{"X-Lab-Request":"1"})
                response = conns[0].getresponse()
                if response.status != 200:
                    raise RuntimeError(f"key generation: HTTP {response.status}")
                data = json.loads(response.read())
                key_cache.extend([data["public"].encode(), data["private"].encode()])
            result["public_pem_sha256"]=hashlib.sha256(key_cache[0]).hexdigest()
            warm = [cycle(conn,key_cache,lane,0,"warmup") for lane,conn in enumerate(conns)]
            dump(folder / "warmup.json", warm)
            if any("error" in row for row in warm):
                raise RuntimeError("warmup failed")
            result.update(measured(conns,key_cache,per_worker,app,gen,folder))
            result["remaining_files"]=len(list(session.iterdir()))
            if result["successful"] != result["expected"] or result["remaining_files"] or result["issues"]:
                raise RuntimeError("acceptance criteria unmet")
            result["status"]="PASS"
    except Exception as exc:
        result["failure"]=str(exc)
        raise
    finally:
        result["ended_utc"] = NOW()
        dump(folder / "summary.json", result)
        print(name, result["status"],result.get("successful",0),result.get("failure",""),flush=True)


def main():
    if os.name != "nt" or len(sys.argv) != 1:
        raise SystemExit("Use on Windows: python scripts/test-load.py")
    if sha(EXE) != PLAN["app_sha256"]:
        raise SystemExit("Executable fingerprint differs from the approved experiment. Inspect revision and build flags.")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    batch = ROOT / "evidence/load" / stamp
    batch.mkdir(parents=True)
    dump(batch / "environment.json",host_info())
    dump(batch / "plan.json",PLAN)
    print(batch,flush=True)
    keys=[]
    run(batch/"pilot","pilot",PLAN["pilot_per_worker"],keys)
    for i in range(1,PLAN["main_runs"]+1):
        time.sleep(PLAN["reset_pause_seconds"])
        run(batch/f"main-{i}",f"main-{i}",PLAN["main_per_worker"],keys)


if __name__ == "__main__":
    main()

