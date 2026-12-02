"""
Prepare and scan the official OWASP Benchmark v1.2 locally.

Run from project root:
    python scripts/run_owasp_benchmark_full_scan.py

What it does:
1. Downloads official expectedresults-1.2.csv.
2. Starts the OWASP-published owasp/benchmark Docker image.
3. Binds host access ONLY to 127.0.0.1:8443.
4. Connects the lab to caq-zap-net.
5. Runs ZAP FULL scan against the local benchmark app.
6. Prints the exact command to score the result.

This is an intentionally vulnerable local test application. Do not publish it
to the internet. Full Scan performs active tests, but the target is fixed to
the local benchmark container; no arbitrary URL is accepted by this script.

OWASP notes that the Benchmark app can consume about 6 GB RAM and recommends
a 16 GB machine for full DAST scans.
"""

from __future__ import annotations

import csv
import json
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
NETWORK = "caq-zap-net"
CONTAINER = "caq-owasp-benchmark"
IMAGE = "owasp/benchmark:latest"
HOST_PORT = 8443
TARGET = f"https://{CONTAINER}:8443/benchmark/"

EXPECTED_URL = (
    "https://raw.githubusercontent.com/OWASP-Benchmark/"
    "BenchmarkJava/master/expectedresults-1.2.csv"
)
EXPECTED_FILE = ROOT / "data" / "raw" / "owasp_benchmark" / "expectedresults-1.2.csv"
OUTPUT_DIR = ROOT / "data" / "processed" / "owasp_benchmark"
JSON_REPORT = OUTPUT_DIR / "owasp_benchmark_zap.json"
HTML_REPORT = OUTPUT_DIR / "owasp_benchmark_zap.html"
LOG_FILE = OUTPUT_DIR / "zap_full_scan.log"

ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
SPIDER_MINUTES = "30"


def run_process(
    args: list[str],
    *,
    cwd: Path | None = None,
    capture: bool = True,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        args,
        cwd=str(cwd) if cwd else None,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=capture,
        check=False,
    )
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise RuntimeError(
            f"Command failed ({result.returncode}): {' '.join(args)}\n{detail[-5000:]}"
        )
    return result


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run_process(["docker", *args], check=check)


def fetch_expected_results() -> None:
    EXPECTED_FILE.parent.mkdir(parents=True, exist_ok=True)
    print("[1/5] Downloading official OWASP Benchmark expected results...")
    request = urllib.request.Request(
        EXPECTED_URL,
        headers={"User-Agent": "CAQ-WSRA-Benchmark-Evaluator"},
    )
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            content = response.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"Could not download official expected-results CSV: {exc}") from exc

    text = content.decode("utf-8-sig", errors="replace")
    EXPECTED_FILE.write_text(text, encoding="utf-8", newline="")
    ids = sum(1 for line in text.splitlines() if line.strip().lower().startswith("benchmarktest"))
    if ids < 2500:
        raise RuntimeError(
            f"Expected-results download looks incomplete: found {ids} test rows."
        )
    print(f"Downloaded {ids} labelled test cases: {EXPECTED_FILE}")


def ensure_network() -> None:
    result = docker("network", "inspect", NETWORK, check=False)
    if result.returncode != 0:
        print(f"Creating Docker network {NETWORK}...")
        docker("network", "create", NETWORK)


def inspect_container() -> dict[str, Any] | None:
    result = docker("inspect", CONTAINER, check=False)
    if result.returncode != 0 or not result.stdout:
        return None
    try:
        data = json.loads(result.stdout)
        return data[0] if data else None
    except (json.JSONDecodeError, TypeError, IndexError):
        return None


def ensure_benchmark_container() -> None:
    info = inspect_container()

    if info is not None:
        image_name = info.get("Config", {}).get("Image", "")
        if image_name != IMAGE:
            raise RuntimeError(
                f"A container named {CONTAINER} exists but uses image "
                f"{image_name!r}, not {IMAGE!r}. Rename/remove it manually."
            )

        state = info.get("State", {}).get("Status", "")
        open_stdin = bool(info.get("Config", {}).get("OpenStdin", False))
        port_bindings = (
            info.get("HostConfig", {})
            .get("PortBindings", {})
            .get("8443/tcp", [])
        )

        # Never remove a running container automatically.
        if state == "running":
            host_ips = {binding.get("HostIp", "") for binding in port_bindings}
            if not port_bindings or host_ips != {"127.0.0.1"}:
                raise RuntimeError(
                    f"{CONTAINER} is already running but its port binding is "
                    "not confirmed localhost-only. Stop it manually and inspect "
                    "the Docker configuration before proceeding."
                )
            if not open_stdin:
                raise RuntimeError(
                    f"{CONTAINER} is running without OpenStdin. Do not continue "
                    "with this old instance; inspect it and recreate it manually."
                )
        else:
            host_ips = {binding.get("HostIp", "") for binding in port_bindings}
            needs_recreate = (
                not open_stdin
                or not port_bindings
                or host_ips != {"127.0.0.1"}
            )
            if needs_recreate:
                print(
                    f"[2/5] Recreating stopped {CONTAINER}: previous container "
                    "was created without the required interactive stdin (-i) "
                    "or a verified localhost-only port binding."
                )
                docker("rm", CONTAINER)
                info = None
            else:
                print(f"[2/5] Starting existing correctly configured {CONTAINER}...")
                docker("start", CONTAINER)

    if info is None:
        print("[2/5] Pulling and starting official OWASP Benchmark container...")
        docker("pull", IMAGE)
        # The official image requires -i so its startup wrapper keeps stdin open.
        docker(
            "run", "-i", "-d",
            "--name", CONTAINER,
            "--network", NETWORK,
            "-p", f"127.0.0.1:{HOST_PORT}:8443",
            IMAGE,
        )

    current = inspect_container()
    if current is None:
        raise RuntimeError(f"Docker did not create {CONTAINER} successfully.")

    networks = current.get("NetworkSettings", {}).get("Networks", {})
    if NETWORK not in networks:
        docker("network", "connect", NETWORK, CONTAINER, check=False)


def wait_for_benchmark(timeout_seconds: int = 600) -> bool:
    print("[3/5] Waiting for local OWASP Benchmark application...")
    url = f"https://127.0.0.1:{HOST_PORT}/benchmark/"
    context = ssl._create_unverified_context()  # local lab uses a self-signed cert
    started = time.time()
    while time.time() - started < timeout_seconds:
        try:
            request = urllib.request.Request(
                url, headers={"User-Agent": "CAQ-WSRA-Local-Health-Check"}
            )
            with urllib.request.urlopen(request, context=context, timeout=6) as response:
                if 200 <= response.status < 400:
                    print(f"Benchmark READY: {url}")
                    return True
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        time.sleep(5)
    return False


def memory_info_gb() -> tuple[float, float] | None:
    """Return (total, available) physical RAM in GiB on Windows."""
    try:
        import ctypes

        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        status = MEMORYSTATUSEX()
        status.dwLength = ctypes.sizeof(status)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            total = status.ullTotalPhys / (1024 ** 3)
            available = status.ullAvailPhys / (1024 ** 3)
            return total, available
    except Exception:
        pass
    return None


def memory_warning() -> tuple[float, float] | None:
    info = memory_info_gb()
    if info is None:
        print("Memory check unavailable; ensure sufficient RAM before scanning.")
        return None

    total_gb, available_gb = info
    print(
        f"System memory: {total_gb:.1f} GB total, "
        f"{available_gb:.1f} GB available."
    )
    if total_gb < 16:
        print(
            "WARNING: OWASP recommends a 16 GB system for the full DAST test. "
            "The app may use up to 6 GB and ZAP may need another 3+ GB."
        )
    if available_gb < 4.0:
        print(
            "ERROR: Less than 4 GB RAM is currently available. OWASP recommends "
            "at least 4 GB (ideally 8 GB) just to run the Benchmark application."
        )
    return info


def run_zap_full_scan() -> int:
    info = memory_info_gb()
    if info is not None:
        _, available_gb = info
        if available_gb < 3.0:
            print(
                f"Only {available_gb:.1f} GB RAM is available after starting "
                "the Benchmark app. ZAP's full scan needs roughly 3+ GB. "
                "Skipping the scan to avoid exhausting system memory. The "
                "Benchmark container will be left running; free memory and "
                "rerun this script to continue."
            )
            return 3

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    report_mount = OUTPUT_DIR.resolve().as_posix()

    print("[4/5] Running ZAP FULL scan (includes active scanning) against local Benchmark...")
    print(f"Target: {TARGET}")
    print("This may take a while; do not stop Docker while the scan is running.")

    command = [
        "docker", "run", "--rm",
        "--network", NETWORK,
        "-v", f"{report_mount}:/zap/wrk/:rw",
        ZAP_IMAGE,
        "zap-full-scan.py",
        "-t", TARGET,
        "-m", SPIDER_MINUTES,
        "-J", JSON_REPORT.name,
        "-r", HTML_REPORT.name,
        "-I",
    ]

    with LOG_FILE.open("w", encoding="utf-8", errors="replace") as log:
        proc = subprocess.run(
            command,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=log,
            stderr=subprocess.STDOUT,
            check=False,
        )

    print(f"ZAP exit code: {proc.returncode}")
    print(f"ZAP log: {LOG_FILE}")
    print(f"JSON report exists: {JSON_REPORT.exists()}")
    print(f"HTML report exists: {HTML_REPORT.exists()}")
    return proc.returncode


def main() -> int:
    if shutil.which("docker") is None:
        print("ERROR: Docker CLI not found. Start Docker Desktop.")
        return 2

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    memory = memory_warning()
    if memory is not None and memory[1] < 4.0:
        print(
            "\\nFree at least 4 GB of RAM (preferably 8 GB) before starting "
            "the Benchmark app. Close memory-heavy applications and rerun."
        )
        return 2
    ensure_network()
    fetch_expected_results()
    ensure_benchmark_container()

    if not wait_for_benchmark():
        logs = docker("logs", "--tail", "100", CONTAINER, check=False)
        raise RuntimeError(
            "OWASP Benchmark did not become ready within 10 minutes.\n"
            + (logs.stdout or logs.stderr or "")
        )

    scan_exit = run_zap_full_scan()

    print("\n[5/5] Benchmark scan stage finished.")
    print("\nNext command (run after the JSON report exists):")
    print(
        'python scripts/score_owasp_benchmark_zap.py '
        f'--expected "{EXPECTED_FILE.relative_to(ROOT)}" '
        f'--report "{JSON_REPORT.relative_to(ROOT)}"'
    )
    print("\nExpected-results source: official OWASP BenchmarkJava v1.2 repository.")
    print("This is an evaluation of ZAP detection, not CRS ranking accuracy.")
    return 0 if JSON_REPORT.exists() else (scan_exit or 1)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
