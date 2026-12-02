"""
Run quick OWASP ZAP baseline scans against three LOCAL, intentionally
vulnerable training applications.

Targets:
  1. Existing CAQ Juice Shop container: caq-juice-shop:3000
  2. OWASP WebGoat: caq-webgoat:8080/WebGoat
  3. DVWA: caq-dvwa:80

Run from project root:
    python scripts/run_local_multisite_zap.py

Safety:
- This script only scans the three named local lab containers.
- It does not accept arbitrary public URLs.
- ZAP Baseline is passive: it spiders and passively analyses responses; it does
  NOT run active attack payloads. Use a full scan only against labs you own.
- WebGoat/DVWA are deliberately vulnerable. Keep them isolated and localhost
  bound. The existing Juice Shop container's old port binding is not changed.
"""

from __future__ import annotations

import csv
import json
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
NETWORK = "caq-zap-net"
REPORT_DIR = ROOT / "data" / "processed" / "multisite_benchmark" / "scans"
SUMMARY_JSON = ROOT / "data" / "processed" / "multisite_benchmark" / "multisite_scan_summary.json"
SUMMARY_CSV = ROOT / "data" / "processed" / "multisite_benchmark" / "multisite_scan_summary.csv"

ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
ZAP_BASELINE_MINUTES = "2"

# container_name, image, internal_target, localhost_port_mapping, local_health_url
LABS = [
    {
        "key": "juice_shop",
        "container": "caq-juice-shop",
        "image": "bkimminich/juice-shop:latest",
        "target": "http://caq-juice-shop:3000",
        "ports": ["127.0.0.1:3000:3000"],
        "health": "http://127.0.0.1:3000",
        "must_already_exist": False,
    },
    {
        "key": "webgoat",
        "container": "caq-webgoat",
        "image": "webgoat/webgoat:latest",
        "target": "http://caq-webgoat:8080/WebGoat",
        "ports": ["127.0.0.1:8080:8080", "127.0.0.1:9090:9090"],
        "health": "http://127.0.0.1:8080/WebGoat",
        "must_already_exist": False,
    },
    {
        "key": "dvwa",
        "container": "caq-dvwa",
        "image": "vulnerables/web-dvwa:latest",
        "target": "http://caq-dvwa",
        "ports": ["127.0.0.1:4280:80"],
        "health": "http://127.0.0.1:4280",
        "must_already_exist": False,
    },
]


def docker(*args: str, check: bool = True, capture: bool = True) -> subprocess.CompletedProcess[str]:
    cmd = ["docker", *args]
    result = subprocess.run(
        cmd,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=capture,
        check=False,
    )
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise RuntimeError(f"Docker command failed ({result.returncode}): {' '.join(cmd)}\n{detail}")
    return result


def ensure_network() -> None:
    result = docker("network", "inspect", NETWORK, check=False)
    if result.returncode != 0:
        print(f"Creating Docker network: {NETWORK}")
        docker("network", "create", NETWORK)


def inspect_container(name: str) -> dict[str, Any] | None:
    result = docker("inspect", name, check=False)
    if result.returncode != 0:
        return None
    try:
        if not result.stdout:
            return None
        data = json.loads(result.stdout)
        return data[0] if data else None
    except (json.JSONDecodeError, IndexError, TypeError):
        return None


def ensure_container(lab: dict[str, Any]) -> None:
    name = lab["container"]
    info = inspect_container(name)

    if info is None:
        print(f"Starting lab container: {name} ({lab['image']})")
        cmd = ["run", "-d", "--name", name, "--network", NETWORK]
        for port in lab["ports"]:
            cmd.extend(["-p", port])
        cmd.append(lab["image"])
        docker(*cmd)
        return

    state = info.get("State", {}).get("Status", "")
    if state != "running":
        print(f"Starting existing container: {name}")
        docker("start", name)

    networks = (
        info.get("NetworkSettings", {})
        .get("Networks", {})
    )
    if NETWORK not in networks:
        print(f"Connecting {name} to {NETWORK}")
        docker("network", "connect", NETWORK, name, check=False)


def wait_for_http(url: str, timeout_seconds: int = 150) -> bool:
    start = time.time()
    while time.time() - start < timeout_seconds:
        try:
            request = urllib.request.Request(
                url,
                headers={"User-Agent": "CAQ-WSRA-Local-Lab-Health-Check"},
            )
            with urllib.request.urlopen(request, timeout=4) as response:
                if 200 <= response.status < 500:
                    return True
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        time.sleep(3)
    return False


def parse_zap_report(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"json_found": False, "alert_types": 0, "alert_instances": 0, "risk_counts": {}, "cwes": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"json_found": True, "parse_error": True, "alert_types": 0, "alert_instances": 0, "risk_counts": {}, "cwes": []}

    sites = data.get("site", [])
    if isinstance(sites, dict):
        sites = [sites]
    alert_types = set()
    cwes = set()
    risk_counts: dict[str, int] = {}
    instance_count = 0

    for site in sites:
        for alert in site.get("alerts", []) or []:
            alert_types.add(str(alert.get("pluginid") or alert.get("alert") or "unknown"))
            risk = str(alert.get("riskdesc") or "Unknown").split(" ")[0].title()
            risk_counts[risk] = risk_counts.get(risk, 0) + 1
            cwe = str(alert.get("cweid", "")).strip()
            if cwe and cwe not in ("0", "-1", "N/A"):
                cwes.add(cwe if cwe.upper().startswith("CWE-") else f"CWE-{cwe}")
            instance_count += len(alert.get("instances", []) or [])

    return {
        "json_found": True,
        "alert_types": len(alert_types),
        "alert_instances": instance_count,
        "risk_counts": risk_counts,
        "cwes": sorted(cwes),
        "site_count_in_report": len(sites),
    }


def main() -> int:
    if shutil.which("docker") is None:
        print("ERROR: Docker CLI not found. Start Docker Desktop and verify `docker version`.")
        return 2

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    ensure_network()

    print("\n=== PREPARING LOCAL VULNERABLE LABS ===")
    for lab in LABS:
        ensure_container(lab)

    print("\n=== WAITING FOR LOCAL APPLICATIONS ===")
    ready_labs = []
    for lab in LABS:
        ready = wait_for_http(lab["health"])
        print(f"{lab['key']:<14} {'READY' if ready else 'NOT READY'}  {lab['health']}")
        if ready:
            ready_labs.append(lab)

    if not ready_labs:
        print("ERROR: None of the local lab applications became reachable.")
        return 2

    results: list[dict[str, Any]] = []
    print("\n=== RUNNING ZAP BASELINE SCANS (PASSIVE ONLY) ===")

    for lab in ready_labs:
        json_name = f"{lab['key']}.json"
        html_name = f"{lab['key']}.html"
        report_mount = REPORT_DIR.resolve().as_posix()

        command = [
            "docker", "run", "--rm",
            "--network", NETWORK,
            "-v", f"{report_mount}:/zap/wrk/:rw",
            ZAP_IMAGE,
            "zap-baseline.py",
            "-t", lab["target"],
            "-m", ZAP_BASELINE_MINUTES,
            "-J", json_name,
            "-r", html_name,
            "-I",
        ]

        print(f"\nScanning {lab['key']}: {lab['target']}")
        start = time.time()
        try:
            proc = subprocess.run(
                command,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                check=False,
            )
            elapsed = round(time.time() - start, 2)
            if proc.stdout:
                print(proc.stdout[-5000:])
            if proc.stderr:
                print(proc.stderr[-1500:], file=sys.stderr)

            json_path = REPORT_DIR / json_name
            parsed = parse_zap_report(json_path)
            completed = json_path.exists() and not parsed.get("parse_error", False)
            results.append({
                "site": lab["key"],
                "target": lab["target"],
                "scan_mode": "ZAP Baseline (passive)",
                "completed": completed,
                "docker_exit_code": proc.returncode,
                "duration_seconds": elapsed,
                "json_report": str(json_path.relative_to(ROOT)),
                "html_report": str((REPORT_DIR / html_name).relative_to(ROOT)),
                **parsed,
            })
        except Exception as exc:
            results.append({
                "site": lab["key"],
                "target": lab["target"],
                "scan_mode": "ZAP Baseline (passive)",
                "completed": False,
                "error": str(exc),
            })

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "LOCAL intentionally vulnerable training applications only",
        "scan_type": "ZAP Baseline passive scan; no active attack tests performed",
        "results": results,
        "warning": (
            "These results measure scan coverage and alert output. They are not "
            "accuracy, precision, recall, or CRS ranking metrics because the three "
            "apps do not share a supplied finding-level ground-truth label set."
        ),
    }
    SUMMARY_JSON.parent.mkdir(parents=True, exist_ok=True)
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    fields = [
        "site", "target", "scan_mode", "completed", "docker_exit_code",
        "duration_seconds", "alert_types", "alert_instances",
        "json_report", "html_report", "error",
    ]
    with SUMMARY_CSV.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in results:
            writer.writerow(row)

    print("\n=== MULTI-SITE SCAN SUMMARY ===")
    for row in results:
        print(
            f"{row['site']:<14} completed={row.get('completed')} "
            f"alert_types={row.get('alert_types', 'N/A')} "
            f"instances={row.get('alert_instances', 'N/A')}"
        )
    print(f"\nCreated: {SUMMARY_JSON}")
    print(f"Created: {SUMMARY_CSV}")
    print("\nNo accuracy percentage is calculated from alert counts alone.")
    return 0 if any(row.get("completed") for row in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
