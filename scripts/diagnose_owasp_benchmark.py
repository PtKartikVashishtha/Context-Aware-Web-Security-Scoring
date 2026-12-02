"""
Diagnose a stuck local OWASP Benchmark Docker startup.

Run from the project root:
    python scripts/diagnose_owasp_benchmark.py

This script is read-only. It does not stop, remove, restart, or modify containers.
"""

from __future__ import annotations

import json
import shutil
import socket
import ssl
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

CONTAINER = "caq-owasp-benchmark"
HOST = "127.0.0.1"
PORT = 8443
URL = f"https://{HOST}:{PORT}/benchmark/"


def run_docker(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args],
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )


def inspect_container() -> dict[str, Any] | None:
    result = run_docker("inspect", CONTAINER)
    if result.returncode != 0 or not result.stdout:
        print("Container inspect: NOT FOUND or Docker returned an error.")
        if result.stderr:
            print(result.stderr.strip())
        return None
    try:
        data = json.loads(result.stdout)
        return data[0] if data else None
    except (json.JSONDecodeError, TypeError, IndexError):
        print("Could not parse docker inspect output.")
        print((result.stdout or "")[-3000:])
        return None


def check_port() -> bool:
    try:
        with socket.create_connection((HOST, PORT), timeout=3):
            return True
    except OSError:
        return False


def check_http() -> tuple[str, str]:
    context = ssl._create_unverified_context()
    request = urllib.request.Request(
        URL,
        headers={"User-Agent": "CAQ-WSRA-Benchmark-Diagnostic"},
    )
    try:
        with urllib.request.urlopen(request, context=context, timeout=8) as response:
            return str(response.status), response.geturl()
    except urllib.error.HTTPError as exc:
        return f"HTTP {exc.code}", exc.geturl()
    except Exception as exc:
        return type(exc).__name__, str(exc)


def main() -> int:
    if shutil.which("docker") is None:
        print("Docker CLI not found. Start Docker Desktop.")
        return 2

    print("\n=== OWASP BENCHMARK STARTUP DIAGNOSTIC (READ-ONLY) ===")
    info = inspect_container()
    if info is None:
        print("\nNo container information available.")
        print("Check whether Docker Desktop is running and retry.")
        return 2

    state = info.get("State", {})
    config = info.get("Config", {})
    host_config = info.get("HostConfig", {})
    networks = info.get("NetworkSettings", {}).get("Networks", {})
    ports = info.get("NetworkSettings", {}).get("Ports", {})

    print(f"Container: {info.get('Name', '').lstrip('/')}")
    print(f"Image: {config.get('Image', 'unknown')}")
    print(f"State: {state.get('Status', 'unknown')}")
    print(f"Running: {state.get('Running')}")
    print(f"Restarting: {state.get('Restarting')}")
    print(f"OOMKilled: {state.get('OOMKilled')}")
    print(f"ExitCode: {state.get('ExitCode')}")
    print(f"Error: {state.get('Error') or '(none)'}")
    print(f"StartedAt: {state.get('StartedAt')}")
    print(f"FinishedAt: {state.get('FinishedAt')}")
    print(f"Memory limit configured: {host_config.get('Memory', 0)} bytes")
    print(f"Networks: {', '.join(networks.keys()) or '(none)'}")
    print(f"Published ports: {json.dumps(ports, ensure_ascii=False)}")

    print(f"\nTCP {HOST}:{PORT} reachable: {check_port()}")
    status, detail = check_http()
    print(f"Benchmark HTTPS check: {status}")
    print(f"Detail: {detail}")

    print("\n=== LAST 100 CONTAINER LOG LINES ===")
    logs = run_docker("logs", "--tail", "100", CONTAINER)
    output = (logs.stdout or "") + (logs.stderr or "")
    print(output[-18000:] if output else "(no logs returned)")

    print("\n=== INTERPRETATION ===")
    if state.get("OOMKilled"):
        print("LIKELY OUT-OF-MEMORY: Docker reports OOMKilled=true.")
        print("Free RAM/close heavy apps before trying again.")
    elif state.get("Status") in {"restarting", "exited", "dead"}:
        print("CONTAINER NOT RUNNING: inspect the log tail above for startup/build failure.")
    elif state.get("Running") and check_port() and status.isdigit():
        print("APPLICATION RESPONDS: the local Benchmark endpoint is available.")
    elif state.get("Running"):
        print("CONTAINER RUNNING, APP NOT READY: inspect logs for Maven/build/Tomcat errors.")
        print("If logs show Tomcat started, check the published port mapping above.")
    else:
        print("Container state is inconclusive; use the state and logs above.")

    print("\nNo container was stopped, removed, or restarted.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
