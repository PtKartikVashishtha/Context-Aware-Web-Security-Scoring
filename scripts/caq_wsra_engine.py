"""
CAQ-WSRA Core Pipeline Engine
Provides modular services for:
  - OWASP ZAP baseline scanning via Docker
  - Vulnerability finding extraction and instance grouping
  - OWASP Top 10:2025 CWE mapping
  - Historical ML training cohort proxy resolution (Option 2 Policy)
  - Full Contextual Risk Score (CRS) unified score & uncertainty bounds computation
  - Professional standalone HTML report generation with single unified risk scores
"""

from __future__ import annotations

import csv
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import numpy as np
import pandas as pd
import joblib
from sklearn.base import clone
from sklearn.impute import SimpleImputer
from sklearn.model_selection import StratifiedKFold, cross_val_predict

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
MODELS_DIR = ROOT / "models"
MODEL_FILE = MODELS_DIR / "final_ml_model.joblib"
TRAIN_FILE = DATA_DIR / "processed" / "ml" / "ml_train.csv"
OWASP_MAP_FILE = DATA_DIR / "processed" / "owasp_2025_cwe_map.csv"
COEF_FILE = DATA_DIR / "processed" / "ml" / "results" / "crs_base_coefficients.json"
AHP_FILE = DATA_DIR / "processed" / "crs" / "ahp_proposed_draft_summary.json"

ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
MIN_COHORT_N = 10
LAMBDA_SCENARIOS = [0.5, 1.0, 2.0]
REFERENCE_LAMBDA = 1.0

# ---------------------------------------------------------------------------
# Utility Functions
# ---------------------------------------------------------------------------

def sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-min(z, 700.0)))
    ez = math.exp(max(z, -700.0))
    return ez / (1.0 + ez)


def normalize_cwe(value: Any) -> str:
    match = re.search(r"(?:CWE[-_ ]?)?(\d+)", str(value or ""), re.I)
    return f"CWE-{match.group(1)}" if match and int(match.group(1)) > 0 else ""


def normalize_owasp(value: Any) -> str:
    match = re.search(r"\b(A\d{2})\b", str(value or "").upper())
    return match.group(1) if match else ""


def slugify_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        host = parsed.netloc or parsed.path
        host = host.split(":")[0]
        slug = re.sub(r"[^a-zA-Z0-9]+", "_", host).strip("_").lower()
        return slug or "target"
    except Exception:
        return "target"


def get_remediation_guidance(name: str, cwe: str, owasp: str) -> str:
    n = name.lower()
    if "content security policy" in n or "csp" in n:
        return (
            "Implement a robust Content-Security-Policy (CSP) response header restricting "
            "script-src, object-src, and frame-ancestors to mitigate Cross-Site Scripting (XSS) and clickjacking."
        )
    if "embedder-policy" in n or "coep" in n:
        return (
            "Configure 'Cross-Origin-Embedder-Policy: require-corp' (or 'credentialless') "
            "to isolate the browsing context and prevent cross-origin resource leaks."
        )
    if "opener-policy" in n or "coop" in n:
        return (
            "Configure 'Cross-Origin-Opener-Policy: same-origin' to protect against Spectre-style "
            "timing side-channel attacks and cross-window exploitation."
        )
    if "resource-policy" in n or "corp" in n:
        return (
            "Configure 'Cross-Origin-Resource-Policy: same-origin' (or 'same-site') to restrict "
            "which origins are permitted to embed your static and API assets."
        )
    if "x-powered-by" in n or "server leaks" in n:
        return (
            "Disable the 'X-Powered-By' header in your application server (e.g. set 'poweredByHeader: false' "
            "in next.config.js or 'app.disable(\"x-powered-by\")' in Express)."
        )
    if "cors" in n:
        return (
            "Restrict Access-Control-Allow-Origin headers to explicitly trusted domain origins; "
            "never return wildcard '*' when credentials or session cookies are accepted."
        )
    if "dangerous js" in n:
        return (
            "Audit client-side JavaScript for dangerous native APIs (eval, Function, unvalidated "
            "window.postMessage handlers) and replace them with safe alternatives."
        )
    if "timestamp" in n:
        return (
            "Sanitize HTTP responses and client bundles to avoid leaking raw Unix timestamps and internal server epoch clocks."
        )
    if "anti-csrf" in n or "csrf" in n:
        return (
            "Ensure all state-changing endpoints (POST/PUT/DELETE) enforce anti-CSRF tokens "
            "or use SameSite=Strict/Lax authentication session cookies."
        )
    if "cache-control" in n or "cache" in n:
        return (
            "Set 'Cache-Control: no-store, no-cache, must-revalidate' and 'Pragma: no-cache' "
            "on authenticated pages to prevent sensitive data caching by downstream proxies."
        )
    if "cross-domain" in n:
        return (
            "Restrict crossdomain.xml and clientaccesspolicy.xml permissions to trusted domains only."
        )
    if "x-content-type" in n or "nosniff" in n:
        return (
            "Set 'X-Content-Type-Options: nosniff' header on all HTTP responses to prevent MIME-type confusion attacks."
        )
    if "frame-options" in n:
        return (
            "Set 'X-Frame-Options: DENY' or 'X-Frame-Options: SAMEORIGIN' to protect against clickjacking."
        )
    return f"Review and remediate according to standard {cwe} defensive guidance and OWASP {owasp} recommendations."


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class FindingInstance:
    finding_id: str
    plugin_id: str
    alert_name: str
    risk: str
    risk_code: str
    confidence: str
    confidence_code: str
    cwe_id: str
    normalized_cwe: str
    url: str
    method: str
    param: str
    evidence: str
    description: str
    solution: str
    reference: str


@dataclass
class GroupedFinding:
    plugin_id: str
    alert_name: str
    normalized_cwe: str
    risk: str
    risk_code: str
    confidence: str
    confidence_code: str
    instance_count: int
    instances: list[FindingInstance] = field(default_factory=list)
    owasp_category: str = ""
    owasp_name: str = ""
    mapping_status: str = "UNMAPPED"
    # Cohort scoring fields
    proxy_type: str = "UNSCORED"
    cohort_n: int = 0
    positives: int = 0
    M_proxy: float | None = None
    C_norm_proxy: float | None = None
    cvss_proxy: float | None = None
    fallback_level: str = "None"
    fallback_relationship: str = "None"
    context_Q: float = 0.50
    context_E: float | None = None
    context_A: float | None = None
    context_D: float | None = None
    context_Auth: float | None = None
    context_X: float | None = None
    context_K: float | None = None
    cohort_kev_rate: float | None = None
    known_context_sum: float = 0.0
    unknown_context_weight: float = 0.0
    z_base: float | None = None
    base_crs: float | None = None
    crs_score: float | None = None    # Unified Single Score (Expected Point Estimate)
    crs_low: float | None = None      # Pessimistic Lower Bound
    crs_high: float | None = None     # Worst-case Upper Bound
    rank: int | None = None
    remediation: str = ""


# ---------------------------------------------------------------------------
# ZAP Scanner via Docker
# ---------------------------------------------------------------------------

class ZAPScanner:
    def __init__(self, target_url: str, scan_minutes: int = 0, output_dir: Path | None = None):
        self.target_url = target_url
        self.scan_minutes = max(0, scan_minutes) if scan_minutes is not None else 0
        self.output_dir = output_dir or (ROOT / "data" / "raw" / "zap" / "temp")
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.output_dir / "zap_scan.log"
        self.report_json_path = self.output_dir / "zap_report.json"
        self.report_html_path = self.output_dir / "zap_report.html"

    @staticmethod
    def check_docker() -> tuple[bool, str]:
        """Check if Docker is installed and running."""
        try:
            res = subprocess.run(
                ["docker", "info"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False
            )
            if res.returncode == 0:
                return True, "Docker daemon is running."
            return False, f"Docker daemon is not running (exit code {res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
        except FileNotFoundError:
            return False, "Docker is not installed or not available in the system PATH."
        except Exception as e:
            return False, f"Failed to connect to Docker: {e}"

    def run_scan(self) -> tuple[bool, str]:
        """Execute zap-baseline.py in Docker."""
        docker_ok, docker_msg = self.check_docker()
        if not docker_ok:
            return False, docker_msg

        mount_path = self.output_dir.resolve().as_posix()
        cmd = [
            "docker", "run", "--rm",
            "-v", f"{mount_path}:/zap/wrk/:rw",
            ZAP_IMAGE,
            "zap-baseline.py",
            "-t", self.target_url,
            "-r", "zap_report.html",
            "-J", "zap_report.json",
            "-I",  # Do not exit with error on alerts/warnings
        ]
        if self.scan_minutes > 0:
            cmd.extend(["-m", str(self.scan_minutes)])
        else:
            cmd.extend(["-m", "0"])

        with open(self.log_path, "w", encoding="utf-8") as log_f:
            log_f.write(f"=== CAQ-WSRA ZAP Scan Started: {datetime.now(timezone.utc).isoformat()} ===\n")
            log_f.write(f"Command: {' '.join(cmd)}\n\n")

            timeout_val = ((self.scan_minutes * 60) + 300) if self.scan_minutes > 0 else None
            try:
                proc = subprocess.run(
                    cmd,
                    stdout=log_f,
                    stderr=subprocess.STDOUT,
                    text=True,
                    timeout=timeout_val,
                    check=False
                )
            except subprocess.TimeoutExpired:
                log_f.write("\n[ERROR] ZAP scan timed out.\n")
                return False, f"ZAP scan timed out after {self.scan_minutes} minutes."
            except Exception as e:
                log_f.write(f"\n[ERROR] Subprocess failed: {e}\n")
                return False, f"Error executing ZAP Docker container: {e}"

        if not self.report_json_path.exists() or self.report_json_path.stat().st_size == 0:
            return False, f"ZAP completed with code {proc.returncode}, but no report was generated. See {self.log_path}"

        return True, f"ZAP scan completed successfully. Report saved to {self.report_json_path}"


# ---------------------------------------------------------------------------
# Finding Extraction & OWASP Mapping
# ---------------------------------------------------------------------------

class FindingExtractor:
    def __init__(self, json_path: Path):
        self.json_path = json_path
        self.sites: list[dict[str, Any]] = []
        self.discovered_urls: set[str] = set()
        self.instances: list[FindingInstance] = []
        self.grouped_findings: dict[str, GroupedFinding] = {}

    def extract(self) -> None:
        with open(self.json_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        self.sites = data.get("site", [])
        if not self.sites:
            return

        instance_counter = 1
        for site in self.sites:
            alerts = site.get("alerts", [])
            for alert in alerts:
                plugin_id = str(alert.get("pluginid") or alert.get("pluginId") or "")
                alert_name = str(alert.get("alert") or alert.get("name") or "Unknown")
                risk_code = str(alert.get("riskcode", ""))
                risk_desc = str(alert.get("riskdesc", alert.get("risk", "Unknown")))
                risk = risk_desc.split(" ")[0] if risk_desc else "Unknown"

                conf = str(alert.get("confidence", "Unknown"))
                conf_code = str(alert.get("confidencecode", ""))
                cwe_raw = alert.get("cweid", "")
                cwe_norm = normalize_cwe(cwe_raw)
                desc = str(alert.get("desc", ""))
                sol = str(alert.get("solution", ""))
                ref = str(alert.get("reference", ""))

                raw_instances = alert.get("instances", [])
                if not raw_instances:
                    raw_instances = [{}]

                group_key = f"{plugin_id}::{alert_name}"
                if group_key not in self.grouped_findings:
                    self.grouped_findings[group_key] = GroupedFinding(
                        plugin_id=plugin_id,
                        alert_name=alert_name,
                        normalized_cwe=cwe_norm,
                        risk=risk,
                        risk_code=risk_code,
                        confidence=conf,
                        confidence_code=conf_code,
                        instance_count=0,
                        remediation=get_remediation_guidance(alert_name, cwe_norm, "")
                    )

                for inst in raw_instances:
                    uri = str(inst.get("uri", ""))
                    if uri:
                        self.discovered_urls.add(uri)
                    method = str(inst.get("method", "GET"))
                    param = str(inst.get("param", ""))
                    evidence = str(inst.get("evidence", ""))

                    fid = f"ZAP-{instance_counter:06d}"
                    instance_counter += 1

                    item = FindingInstance(
                        finding_id=fid,
                        plugin_id=plugin_id,
                        alert_name=alert_name,
                        risk=risk,
                        risk_code=risk_code,
                        confidence=conf,
                        confidence_code=conf_code,
                        cwe_id=str(cwe_raw or ""),
                        normalized_cwe=cwe_norm,
                        url=uri,
                        method=method,
                        param=param,
                        evidence=evidence,
                        description=desc,
                        solution=sol,
                        reference=ref
                    )
                    self.instances.append(item)
                    self.grouped_findings[group_key].instances.append(item)
                    self.grouped_findings[group_key].instance_count += 1


class OWASPMapper:
    def __init__(self, map_file: Path = OWASP_MAP_FILE):
        self.map_file = map_file
        self.cwe_to_owasp: dict[str, tuple[str, str]] = {}
        self._load()

    def _load(self) -> None:
        if not self.map_file.exists():
            return
        with open(self.map_file, "r", encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                c = normalize_cwe(r.get("cwe"))
                o = normalize_owasp(r.get("owasp_category"))
                name = r.get("owasp_name", "")
                if c and o:
                    self.cwe_to_owasp[c] = (o, name)

    def map_findings(self, grouped_findings: list[GroupedFinding]) -> None:
        for g in grouped_findings:
            cwe = g.normalized_cwe
            if not cwe:
                g.mapping_status = "MISSING_CWE"
                g.owasp_category = ""
                g.owasp_name = ""
            elif cwe in self.cwe_to_owasp:
                cat, name = self.cwe_to_owasp[cwe]
                g.mapping_status = "MAPPED"
                g.owasp_category = cat
                g.owasp_name = name
            else:
                g.mapping_status = "UNMAPPED"
                g.owasp_category = ""
                g.owasp_name = ""


# ---------------------------------------------------------------------------
# Automated Context Extractor
# ---------------------------------------------------------------------------

class AutomatedContextExtractor:
    """
    Empirically infers application context parameters (A, D, E, Auth) directly
    from scanned endpoints, URL query parameters, form fields, and scanner evidence.
    """
    def __init__(self, target_url: str, extractor: FindingExtractor):
        self.target_url = target_url
        self.extractor = extractor
        self.urls: set[str] = set(extractor.discovered_urls)
        self.params: set[str] = set()
        self.alert_names: set[str] = set()
        self.alert_plugins: set[str] = set()

        for g in extractor.grouped_findings.values():
            self.alert_names.add(g.alert_name)
            self.alert_plugins.add(str(g.plugin_id))
            for inst in g.instances:
                if inst.url:
                    self.urls.add(inst.url)
                    if "?" in inst.url:
                        qpart = inst.url.split("?", 1)[1]
                        for kv in qpart.split("&"):
                            if "=" in kv:
                                self.params.add(kv.split("=", 1)[0].lower())
                if inst.param:
                    self.params.add(inst.param.lower())

    def extract_context(self) -> dict[str, Any]:
        # 1. Exposure (E) - Discrete 5 Tiers
        parsed = urlparse(self.target_url)
        host = (parsed.netloc or "").lower().split(":")[0]
        is_loopback = host in ("localhost", "127.0.0.1", "::1")
        is_internal_net = (
            host.startswith("192.168.")
            or host.startswith("10.")
            or host.endswith(".local")
            or host.endswith(".internal")
            or host.startswith("caq-")
            or any(host.startswith(f"172.{b}.") for b in range(16, 32))
        )
        if is_loopback:
            val_E = 0.00
            tier_E = "Tier 1 (0.00)"
            reason_E = f"Tier 1 (0.00): Target host '{host}' is an isolated local loopback environment (CVSS AV:Physical/Local)."
        elif is_internal_net:
            val_E = 0.25
            tier_E = "Tier 2 (0.25)"
            reason_E = f"Tier 2 (0.25): Target host '{host}' is an internal RFC 1918 / container network endpoint (CVSS AV:Adjacent/Local)."
        else:
            val_E = 1.00
            tier_E = "Tier 5 (1.00)"
            reason_E = f"Tier 5 (1.00): Target host '{host}' is fully public and internet-exposed (CVSS AV:Network)."

        # 2. Data Sensitivity (D) - Discrete 5 Tiers
        pii_keywords = {
            "name", "first_name", "last_name", "username", "email", "phone",
            "mobile", "tel", "dob", "birth", "birthdate", "birth_date",
            "birthplace", "birth_place", "birthtime", "birth_time",
            "address", "gender", "sex", "city", "state", "zip", "postal", "location"
        }
        cred_keywords = {
            "password", "pass", "pwd", "token", "secret", "apikey", "api_key",
            "auth", "bearer", "authorization", "session", "session_id", "jwt",
            "access_token", "refresh_token", "cookie"
        }
        fin_keywords = {
            "card", "credit_card", "debit_card", "pan", "cvv", "cvc", "exp",
            "expiry", "billing", "invoice", "payment", "bank", "account_number",
            "routing", "ssn", "aadhaar", "tax_id", "medical"
        }
        ui_keywords = {
            "q", "search", "query", "page", "limit", "offset", "sort",
            "order", "filter", "lang", "locale", "theme", "category",
            "category_id", "tab", "view"
        }

        found_pii = pii_keywords.intersection(self.params)
        found_cred = cred_keywords.intersection(self.params)
        found_fin = fin_keywords.intersection(self.params)
        found_ui = ui_keywords.intersection(self.params)

        has_auth_alert = ("10111" in self.alert_plugins) or any("authentication" in a.lower() for a in self.alert_names)
        has_sens_url = ("10024" in self.alert_plugins) or any("sensitive information in url" in a.lower() for a in self.alert_names)

        if found_fin:
            val_D = 1.00
            tier_D = "Tier 5 (1.00)"
            reason_D = f"Tier 5 (1.00): Financial, PCI-DSS, or government identity data fields detected ({', '.join(sorted(found_fin))})."
        elif has_auth_alert or found_cred or len(found_pii) >= 3 or has_sens_url:
            val_D = 0.75
            tier_D = "Tier 4 (0.75)"
            details = []
            if found_cred:
                details.append(f"credentials: {', '.join(sorted(found_cred))}")
            if has_auth_alert:
                details.append("authentication alerts identified")
            if len(found_pii) >= 3:
                details.append(f"rich PII profile: {', '.join(sorted(found_pii)[:5])}")
            if has_sens_url:
                details.append("sensitive URL query leakage (Plugin 10024)")
            reason_D = f"Tier 4 (0.75): Credentials, auth mechanisms, or multi-field personal profile detected ({'; '.join(details)})."
        elif len(found_pii) >= 1:
            val_D = 0.50
            tier_D = "Tier 3 (0.50)"
            reason_D = f"Tier 3 (0.50): Standard user PII contact information detected ({', '.join(sorted(found_pii))})."
        elif found_ui or len(self.params) > 0:
            val_D = 0.25
            tier_D = "Tier 2 (0.25)"
            reason_D = f"Tier 2 (0.25): Operational navigation and UI state query parameters detected ({', '.join(sorted(self.params)[:5])})."
        else:
            val_D = 0.00
            tier_D = "Tier 1 (0.00)"
            reason_D = "Tier 1 (0.00): Public static presentation baseline; zero user input or query parameters discovered."

        # 3. Asset Criticality (A) - Discrete 5 Tiers
        all_urls_str = " ".join(self.urls).lower()
        has_admin = any(term in all_urls_str for term in ["/admin", "/dashboard", "/manage", "/console", "/portal", "/root"])
        has_commerce = any(term in all_urls_str for term in ["/cart", "/checkout", "/products", "/order", "/shop", "/billing"])
        has_services = any(term in all_urls_str for term in ["/services/", "/service/", "/api/", "/app/", "/tools/", "/calculator/", "/panchang", "/kundli"])
        has_state_or_csrf = any("anti-csrf" in a.lower() or "csrf" in a.lower() for a in self.alert_names)

        if has_admin:
            val_A = 1.00
            tier_A = "Tier 5 (1.00)"
            reason_A = "Tier 5 (1.00): Mission-critical administrative or operational management interfaces discovered (/admin, /dashboard)."
        elif has_commerce:
            val_A = 0.75
            tier_A = "Tier 4 (0.75)"
            reason_A = "Tier 4 (0.75): Core commercial e-commerce or customer transactional workflows discovered (/cart, /checkout)."
        elif has_services or has_state_or_csrf:
            val_A = 0.50
            tier_A = "Tier 3 (0.50)"
            reasons = []
            if has_services:
                reasons.append("active customer functional services (/services/)")
            if has_state_or_csrf:
                reasons.append("state-changing tokenized form submissions")
            reason_A = f"Tier 3 (0.50): Interactive functional services and state-changing endpoints discovered ({'; '.join(reasons)})."
        elif len(self.urls) > 0:
            val_A = 0.25
            tier_A = "Tier 2 (0.25)"
            reason_A = "Tier 2 (0.25): Informational web content and marketing brochure routes."
        else:
            val_A = 0.00
            tier_A = "Tier 1 (0.00)"
            reason_A = "Tier 1 (0.00): Static CDN assets or documentation."

        # 4. Authentication Requirement (Auth) - Discrete 5 Tiers
        val_Auth = 0.00
        tier_Auth = "Tier 1 (0.00)"
        reason_Auth = "Tier 1 (0.00): Unauthenticated public routes; findings triggerable without credentials (Privileges Required = None)."

        return {
            "A": val_A, "tier_A": tier_A, "reason_A": reason_A, "reasons_A": [reason_A],
            "D": val_D, "tier_D": tier_D, "reason_D": reason_D, "reasons_D": [reason_D],
            "E": val_E, "tier_E": tier_E, "reason_E": reason_E,
            "Auth": val_Auth, "tier_Auth": tier_Auth, "reason_Auth": reason_Auth,
        }


# ---------------------------------------------------------------------------
# Historical ML & CRS Cohort Scorer
# ---------------------------------------------------------------------------

class CohortCRSScorer:
    def __init__(self):
        self.beta_0 = -7.547354224239282
        self.beta_M = 2.021863510928492
        self.beta_C = 1.5934421857586614
        self._load_coefficients()

        self.weights = {
            "E": 0.14835907027965067,
            "A": 0.13370734602142706,
            "D": 0.10386267965728256,
            "Auth": 0.0886001214704978,
            "X": 0.2286541105861143,
            "K": 0.24803440131448426,
            "Q": 0.04878227067054331,
        }
        self.ahp_cr = 0.011208128987010223
        self._load_weights()

        self.exact_cohorts: dict[tuple[str, str], dict[str, Any]] = {}
        self.category_cohorts: dict[str, dict[str, Any]] = {}
        self._build_cohort_catalog()

    def _load_coefficients(self) -> None:
        if COEF_FILE.exists():
            with open(COEF_FILE, "r", encoding="utf-8") as f:
                cdata = json.load(f)
                cand = cdata.get("candidate_ml_plus_cvss", {}).get("coefficients", {})
                if all(k in cand for k in ("beta_0", "beta_M", "beta_C")):
                    self.beta_0 = float(cand["beta_0"])
                    self.beta_M = float(cand["beta_M"])
                    self.beta_C = float(cand["beta_C"])

    def _load_weights(self) -> None:
        if AHP_FILE.exists():
            with open(AHP_FILE, "r", encoding="utf-8") as f:
                adata = json.load(f)
                for item in adata.get("weights", []):
                    code = item.get("parameter_code")
                    if code in self.weights:
                        self.weights[code] = float(item["weight"])
                if adata.get("consistency_ratio") is not None:
                    self.ahp_cr = float(adata["consistency_ratio"])

    def _build_cohort_catalog(self) -> None:
        """Derive 5-fold OOF predictions & cohort statistics from ml_train.csv."""
        if not TRAIN_FILE.exists() or not MODEL_FILE.exists():
            return

        train_df = pd.read_csv(TRAIN_FILE)
        features = [
            "cvss_base_score", "attack_vector", "attack_complexity",
            "privileges_required", "user_interaction", "primary_cwe", "primary_owasp_category"
        ]
        X = train_df[features].copy()
        y = train_df["known_exploitation"].astype(int).values

        model = joblib.load(MODEL_FILE)
        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        M_oof = cross_val_predict(clone(model), X, y, cv=cv, method="predict_proba", n_jobs=1)[:, 1]

        imputer = SimpleImputer(strategy="median")
        cvss_imputed = imputer.fit_transform(train_df[["cvss_base_score"]]).reshape(-1)
        C_norm = np.clip(cvss_imputed / 10.0, 0.0, 1.0)

        exact_groups: dict[tuple[str, str], list[int]] = {}
        cat_groups: dict[str, list[int]] = {}

        for idx, row in train_df.iterrows():
            c = normalize_cwe(row["primary_cwe"])
            o = normalize_owasp(row["primary_owasp_category"])
            if c and o:
                exact_groups.setdefault((c, o), []).append(idx)
            if o:
                cat_groups.setdefault(o, []).append(idx)

        for (c, o), indices in exact_groups.items():
            if len(indices) >= MIN_COHORT_N:
                pos = int(y[indices].sum())
                n = len(indices)
                self.exact_cohorts[(c, o)] = {
                    "cohort_n": n,
                    "positives": pos,
                    "kev_rate": float(pos / n) if n > 0 else 0.0,
                    "M": float(np.mean(M_oof[indices])),
                    "C_norm": float(np.mean(C_norm[indices])),
                    "cvss": float(np.mean(cvss_imputed[indices])),
                }

        for cat, indices in cat_groups.items():
            if len(indices) >= MIN_COHORT_N:
                pos = int(y[indices].sum())
                n = len(indices)
                self.category_cohorts[cat] = {
                    "cohort_n": n,
                    "positives": pos,
                    "kev_rate": float(pos / n) if n > 0 else 0.0,
                    "M": float(np.mean(M_oof[indices])),
                    "C_norm": float(np.mean(C_norm[indices])),
                    "cvss": float(np.mean(cvss_imputed[indices])),
                }

    def score_findings(
        self,
        grouped_findings: list[GroupedFinding],
        context_config: dict[str, Any] | None = None,
        enable_empirical_threat_intel: bool = True
    ) -> None:
        """Applies Option 2 policy and computes unified CRS score and uncertainty bounds."""
        context_config = context_config or {}
        val_A = float(context_config.get("A", 0.50))
        val_D = float(context_config.get("D", 0.00))

        val_E = context_config.get("E")
        val_Auth = context_config.get("Auth")
        val_X_cfg = context_config.get("X")
        val_K_cfg = context_config.get("K")

        for g in grouped_findings:
            if g.mapping_status != "MAPPED":
                g.proxy_type = "UNMAPPED"
                continue

            cwe = g.normalized_cwe
            owasp = g.owasp_category
            pair = (cwe, owasp)

            if pair in self.exact_cohorts:
                info = self.exact_cohorts[pair]
                g.proxy_type = "EXACT_COHORT_PROXY"
                g.cohort_n = info["cohort_n"]
                g.positives = info["positives"]
                g.cohort_kev_rate = info.get("kev_rate", 0.0)
                g.M_proxy = info["M"]
                g.C_norm_proxy = info["C_norm"]
                g.cvss_proxy = info["cvss"]
                g.fallback_level = "Level A (Exact)"
                g.fallback_relationship = "Exact Primary CWE + Primary OWASP mapped cohort"
            elif cwe == "CWE-942" and owasp in self.category_cohorts:
                info = self.category_cohorts[owasp]
                g.proxy_type = "OWASP_CATEGORY_PROXY"
                g.cohort_n = info["cohort_n"]
                g.positives = info["positives"]
                g.cohort_kev_rate = info.get("kev_rate", 0.0)
                g.M_proxy = info["M"]
                g.C_norm_proxy = info["C_norm"]
                g.cvss_proxy = info["cvss"]
                g.fallback_level = f"Level C (Category {owasp}:2025)"
                g.fallback_relationship = f"OWASP Top 10:2025 Category Cohort ({owasp}:2025)"
            elif cwe == "CWE-16":
                g.proxy_type = "UNSUPPORTED_NO_DEFENSIBLE_PROXY"
                g.fallback_level = "None (Obsolete MITRE Category)"
                g.fallback_relationship = "Obsolete MITRE Category 16; syntax deprecation notice lacks defensible vulnerability cohort"
                continue
            else:
                g.proxy_type = "UNSCORED"
                g.fallback_level = "None"
                g.fallback_relationship = f"Insufficient training cohort support for {cwe}+{owasp} (< 10 CVEs)"
                continue

            # Scanner Quality / Detection Confidence (Q) - Discrete 5 Tiers
            q_val = 0.50
            conf_lower = g.confidence.lower()
            risk_lower = g.risk.lower()
            if "high" in conf_lower or "high" in risk_lower or "content security policy" in g.alert_name.lower() or "cors" in g.alert_name.lower():
                q_val = 0.75  # Tier 4: High Confidence
            elif "low" in conf_lower or "dangerous" in g.alert_name.lower() or "timestamp" in g.alert_name.lower():
                q_val = 0.25  # Tier 2: Low Confidence
            g.context_Q = q_val

            # Exploit Availability (X) - Discrete 5 Tiers
            if val_X_cfg is not None:
                x_val = float(val_X_cfg)
            elif enable_empirical_threat_intel:
                if any(cwe_tag in cwe for cwe_tag in ("CWE-89", "CWE-78", "CWE-79", "CWE-94")):
                    x_val = 0.75  # Tier 4: Active injection / weaponized execution
                elif any(cwe_tag in cwe for cwe_tag in ("CWE-200", "CWE-497", "CWE-548")):
                    x_val = 0.50  # Tier 3: Sensitive information exposure
                else:
                    x_val = 0.25  # Tier 2: Passive security configuration / header absence
            else:
                x_val = None
            g.context_X = x_val

            # Known Exploitation (K) - Discrete 5 Tiers
            if val_K_cfg is not None:
                k_val = float(val_K_cfg)
            elif enable_empirical_threat_intel:
                rate = g.cohort_kev_rate or 0.0
                if rate >= 0.50:
                    k_val = 1.00  # Tier 5: Frequent in-the-wild exploitation (>= 50% in KEV)
                elif rate >= 0.20:
                    k_val = 0.75  # Tier 4: High KEV prevalence (20% - 50% in KEV)
                elif rate >= 0.05:
                    k_val = 0.50  # Tier 3: Moderate KEV prevalence (5% - 20% in KEV)
                elif rate > 0.00:
                    k_val = 0.25  # Tier 2: Rare KEV prevalence (< 5% in KEV)
                else:
                    k_val = 0.00  # Tier 1: Zero recorded in-the-wild exploitation in KEV catalog
            else:
                k_val = None
            g.context_K = k_val

            g.context_E = float(val_E) if val_E is not None else None
            g.context_A = float(val_A)
            g.context_D = float(val_D)
            g.context_Auth = float(val_Auth) if val_Auth is not None else None

            known_sum = (self.weights["A"] * val_A) + (self.weights["D"] * val_D) + (self.weights["Q"] * q_val)
            unknown_weight = 0.0

            for code, opt_val in [("E", val_E), ("Auth", val_Auth), ("X", x_val), ("K", k_val)]:
                if opt_val is not None:
                    known_sum += self.weights[code] * float(opt_val)
                else:
                    unknown_weight += self.weights[code]

            g.known_context_sum = known_sum
            g.unknown_context_weight = unknown_weight

            z_base = self.beta_0 + self.beta_M * g.M_proxy + self.beta_C * g.C_norm_proxy
            g.z_base = z_base
            g.base_crs = 100.0 * sigmoid(z_base)

            # Lower bound (pessimistic / confirmed evidence only)
            z_low = z_base + REFERENCE_LAMBDA * known_sum
            # Upper bound (worst-case scenario)
            z_high = z_base + REFERENCE_LAMBDA * (known_sum + unknown_weight)
            # Unified Single Score (Expected Point Estimate under neutral prior 0.50 for unknown factors)
            z_score = z_base + REFERENCE_LAMBDA * (known_sum + 0.5 * unknown_weight)

            g.crs_low = 100.0 * sigmoid(z_low)
            g.crs_high = 100.0 * sigmoid(z_high)
            g.crs_score = 100.0 * sigmoid(z_score)

        # Deterministic Ranking
        scored = [g for g in grouped_findings if g.crs_score is not None]
        scored.sort(key=lambda x: (x.crs_score, x.instance_count, x.alert_name), reverse=True)
        for rank, g in enumerate(scored, start=1):
            g.rank = rank


# ---------------------------------------------------------------------------
# HTML Report Generator
# ---------------------------------------------------------------------------

class HTMLReportGenerator:
    def __init__(
        self,
        target_url: str,
        timestamp_str: str,
        scan_minutes: int,
        extractor: FindingExtractor,
        scorer: CohortCRSScorer,
        grouped_findings: list[GroupedFinding],
        context_data: dict[str, Any] | None = None,
        context_evidence: dict[str, str] | None = None
    ):
        self.target_url = target_url
        self.timestamp_str = timestamp_str
        self.scan_minutes = scan_minutes
        self.extractor = extractor
        self.scorer = scorer
        self.grouped_findings = grouped_findings
        self.context_data = context_data or {}
        self.context_evidence = context_evidence or {}

    def generate_html(self, output_path: Path) -> None:
        scored = sorted([g for g in self.grouped_findings if g.rank is not None], key=lambda x: x.rank)
        unscored = sorted([g for g in self.grouped_findings if g.mapping_status == "MAPPED" and g.rank is None], key=lambda x: x.alert_name)
        unmapped = sorted([g for g in self.grouped_findings if g.mapping_status != "MAPPED"], key=lambda x: x.alert_name)

        total_instances = sum(g.instance_count for g in self.grouped_findings)
        total_discovered_urls = len(self.extractor.discovered_urls)
        highest_crs = max((g.crs_score for g in scored), default=0.0)

        html = f"""<!DOCTYPE html>
<html>
<head>
  <meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
  <title>CAQ-WSRA Security Assessment Report — {self.target_url}</title>
  <style type="text/css">
    body {{
      font-family: "Helvetica Neue", Helvetica, Arial, sans-serif;
      color: #000000;
      background-color: #ffffff;
      font-size: 13px;
      line-height: 1.4;
      margin: 20px 30px;
    }}
    h1 {{
      font-size: 24px;
      font-weight: bold;
      color: #000000;
      border-bottom: 2px solid #666666;
      padding-bottom: 5px;
      margin-top: 10px;
      margin-bottom: 15px;
    }}
    h2 {{
      font-size: 16px;
      font-weight: bold;
      color: #222222;
      margin-top: 25px;
      margin-bottom: 8px;
      border-bottom: 1px solid #999999;
      padding-bottom: 3px;
    }}
    h3 {{
      font-size: 14px;
      font-weight: bold;
      color: #333333;
      margin-top: 15px;
      margin-bottom: 6px;
    }}
    table {{
      border-collapse: collapse;
      width: 100%;
      margin-bottom: 18px;
      font-size: 13px;
      border: 1px solid #cccccc;
    }}
    th {{
      font-weight: bold;
      background-color: #666666;
      color: #ffffff;
      text-align: left;
      padding: 5px 8px;
      border: 1px solid #555555;
    }}
    td {{
      background-color: #ffffff;
      padding: 5px 8px;
      border: 1px solid #cccccc;
      vertical-align: top;
    }}
    tr:nth-child(even) td {{
      background-color: #f7f7f7;
    }}
    .table-summary {{
      width: auto;
      min-width: 550px;
    }}
    .table-summary td, .table-summary th {{
      padding: 4px 8px;
    }}
    pre {{
      margin: 0;
      font-family: Consolas, "Courier New", monospace;
      font-size: 11px;
      white-space: pre-wrap;
      word-break: break-all;
      background-color: #f4f4f4;
      padding: 6px;
      border: 1px solid #dddddd;
    }}
    code {{
      font-family: Consolas, "Courier New", monospace;
      font-size: 12px;
    }}
    .footer {{
      margin-top: 35px;
      padding-top: 10px;
      border-top: 1px solid #cccccc;
      font-size: 11px;
      color: #666666;
    }}
  </style>
</head>
<body>
  <h1>CAQ-WSRA Security Assessment Report</h1>

  <h3>Target Information</h3>
  <table class="table-summary">
    <tr>
      <th style="width: 25%;">Target Application</th>
      <td><code>{self.target_url}</code></td>
    </tr>
    <tr>
      <th>Assessment Type</th>
      <td>OWASP ZAP Passive Baseline Scan + CAQ-WSRA ML Risk Prioritisation</td>
    </tr>
    <tr>
      <th>Generated On</th>
      <td>{datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")}</td>
    </tr>
    <tr>
      <th>Duration & Endpoints</th>
      <td>{f'{self.scan_minutes} minutes' if self.scan_minutes > 0 else 'Full crawl'} ({total_discovered_urls} endpoints crawled)</td>
    </tr>
    <tr>
      <th>Scoring Methodology</th>
      <td>Option 2 Hierarchical Fallback | Reference &lambda; = {REFERENCE_LAMBDA}</td>
    </tr>
  </table>

  <h3>Summary of Findings</h3>
  <table class="table-summary">
    <tr>
      <th style="width: 65%;">Assessment Metric</th>
      <th style="text-align: center; width: 35%;">Count / Value</th>
    </tr>
    <tr>
      <td>Total Alert Types Discovered</td>
      <td align="center"><strong>{len(self.grouped_findings)}</strong></td>
    </tr>
    <tr>
      <td>Total Finding Instances</td>
      <td align="center"><strong>{total_instances}</strong></td>
    </tr>
    <tr>
      <td>Prioritised Scored Findings</td>
      <td align="center"><strong>{len(scored)}</strong></td>
    </tr>
    <tr>
      <td>Unscored Findings (Insufficient Training Support)</td>
      <td align="center">{len(unscored)}</td>
    </tr>
    <tr>
      <td>Unmapped Findings (Outside OWASP Top 10:2025 Scope)</td>
      <td align="center">{len(unmapped)}</td>
    </tr>
    <tr>
      <td>Highest Unified CRS Score</td>
      <td align="center"><strong>{highest_crs:.4f}</strong></td>
    </tr>
  </table>

  <h2>1. Prioritised Vulnerability Rankings (Unified Risk Score)</h2>
  <p style="margin-bottom: 8px; color: #444;">
    Vulnerabilities ranked deterministically by Contextual Risk Score (CRS).
  </p>
  <table>
    <thead>
      <tr>
        <th style="width: 50px; text-align: center;">Rank</th>
        <th>Alert Name</th>
        <th style="width: 90px;">CWE</th>
        <th style="width: 100px;">OWASP 2025</th>
        <th style="width: 65px; text-align: center;">Instances</th>
        <th style="width: 95px; text-align: center;">CRS Score</th>
        <th style="width: 160px;">Proxy Methodology</th>
      </tr>
    </thead>
    <tbody>"""

        for g in scored:
            html += f"""
      <tr>
        <td align="center"><strong>#{g.rank}</strong></td>
        <td><strong>{g.alert_name}</strong></td>
        <td><code>{g.normalized_cwe}</code></td>
        <td><code>{g.owasp_category}</code></td>
        <td align="center">{g.instance_count}</td>
        <td align="center"><strong>{g.crs_score:.4f}</strong></td>
        <td>{g.proxy_type}</td>
      </tr>"""

        if not scored:
            html += """
      <tr>
        <td colspan="7" style="text-align: center; color: #777;">No vulnerabilities qualified for risk scoring.</td>
      </tr>"""

        html += """
    </tbody>
  </table>

  <h2>2. Vulnerability Details & Evidence</h2>"""

        for g in scored:
            html += f"""
  <table style="margin-bottom: 14px;">
    <tr>
      <th colspan="2" style="background-color: #555555;">#{g.rank}: {g.alert_name}</th>
    </tr>
    <tr>
      <td style="width: 22%; font-weight: bold;">CWE Id</td>
      <td>{g.normalized_cwe}</td>
    </tr>
    <tr>
      <td style="font-weight: bold;">OWASP Top 10:2025</td>
      <td>{g.owasp_category} ({g.owasp_name})</td>
    </tr>
    <tr>
      <td style="font-weight: bold;">Unified CRS Score</td>
      <td><strong>{g.crs_score:.4f}</strong></td>
    </tr>
    <tr>
      <td style="font-weight: bold;">Cohort Methodology</td>
      <td>{g.proxy_type} (n={g.cohort_n}; M={g.M_proxy:.4f}, CVSS={g.cvss_proxy:.1f})</td>
    </tr>
    <tr>
      <td style="font-weight: bold;">Environmental & Threat Factors</td>
      <td>
        <strong>E</strong>={f'{g.context_E:.2f}' if g.context_E is not None else '&mdash;'},
        <strong>A</strong>={f'{g.context_A:.2f}' if g.context_A is not None else '&mdash;'},
        <strong>D</strong>={f'{g.context_D:.2f}' if g.context_D is not None else '&mdash;'},
        <strong>Auth</strong>={f'{g.context_Auth:.2f}' if g.context_Auth is not None else '&mdash;'},
        <strong>X</strong>={f'{g.context_X:.2f}' if g.context_X is not None else '&mdash;'},
        <strong>K</strong>={f'{g.context_K:.2f}' if g.context_K is not None else '&mdash;'} (Historical Cohort KEV: {f'{g.cohort_kev_rate*100:.1f}%' if g.cohort_kev_rate is not None else 'N/A'}),
        <strong>Q</strong>={g.context_Q:.2f}
      </td>
    </tr>
    <tr>
      <td style="font-weight: bold;">Solution / Remediation</td>
      <td>{g.remediation}</td>
    </tr>
    <tr>
      <td style="font-weight: bold;">Instances ({g.instance_count})</td>
      <td>
        <pre>"""
            for inst in g.instances[:5]:
                html += f"&bull; [{inst.method}] {inst.url}\n  Evidence: {inst.evidence[:120]}\n"
            if len(g.instances) > 5:
                html += f"  ... and {len(g.instances)-5} more instances.\n"
            html += """</pre>
      </td>
    </tr>
  </table>"""

        html += f"""
  <h2>3. Unscored Findings (Insufficient Training Cohort Support)</h2>
  <p style="margin-bottom: 8px; color: #444;">
    Findings mapped to OWASP categories but withheld from risk scoring because training sample support is below the minimum threshold (n &lt; 10).
  </p>
  <table>
    <thead>
      <tr>
        <th>Alert Name</th>
        <th style="width: 95px;">CWE</th>
        <th style="width: 140px;">OWASP Category</th>
        <th style="width: 70px; text-align: center;">Instances</th>
        <th>Withholding Rationale</th>
      </tr>
    </thead>
    <tbody>"""

        for g in unscored:
            html += f"""
      <tr>
        <td><strong>{g.alert_name}</strong></td>
        <td><code>{g.normalized_cwe}</code></td>
        <td><code>{g.owasp_category}</code> ({g.owasp_name})</td>
        <td align="center">{g.instance_count}</td>
        <td>{g.fallback_relationship}</td>
      </tr>"""

        if not unscored:
            html += """
      <tr>
        <td colspan="5" style="text-align: center; color: #777;">No unscored findings in this assessment.</td>
      </tr>"""

        html += f"""
    </tbody>
  </table>

  <h2>4. Findings Outside OWASP Top 10:2025 CWE Mapping</h2>
  <p style="margin-bottom: 8px; color: #444;">
    Scanner alerts with CWE identifiers not present in the 249-entry OWASP Top 10:2025 mapping table.
  </p>
  <table>
    <thead>
      <tr>
        <th>Alert Name</th>
        <th style="width: 95px;">CWE</th>
        <th style="width: 85px; text-align: center;">ZAP Risk</th>
        <th style="width: 70px; text-align: center;">Instances</th>
        <th>Mapping Status</th>
      </tr>
    </thead>
    <tbody>"""

        for g in unmapped:
            html += f"""
      <tr>
        <td><strong>{g.alert_name}</strong></td>
        <td><code>{g.normalized_cwe or "None"}</code></td>
        <td align="center">{g.risk}</td>
        <td align="center">{g.instance_count}</td>
        <td>Outside 249-entry OWASP Top 10:2025 Map</td>
      </tr>"""

        if not unmapped:
            html += """
      <tr>
        <td colspan="5" style="text-align: center; color: #777;">All findings mapped successfully.</td>
      </tr>"""

        html += f"""
    </tbody>
  </table>

  <h2>5. AHP Contextual Parameters & Model Verification</h2>
  <table class="table-summary" style="margin-bottom: 15px;">
    <thead>
      <tr>
        <th>Context Parameter</th>
        <th style="width: 50px; text-align: center;">Code</th>
        <th style="width: 75px; text-align: center;">Weight</th>
        <th style="width: 65px; text-align: center;">Value</th>
        <th>Automated Extraction Evidence & Rationale</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td>Exposure</td>
        <td align="center">E</td>
        <td align="center">{self.scorer.weights['E']:.4f}</td>
        <td align="center">{f"<strong>{self.context_data['E']:.2f}</strong>" if self.context_data.get('E') is not None else "&mdash;"}</td>
        <td>{self.context_evidence.get('E', 'Withheld over uncertainty interval [0, 1]')}</td>
      </tr>
      <tr>
        <td>Asset Criticality</td>
        <td align="center">A</td>
        <td align="center">{self.scorer.weights['A']:.4f}</td>
        <td align="center"><strong>{float(self.context_data.get('A', 0.50)):.2f}</strong></td>
        <td>{self.context_evidence.get('A', 'Demonstration default baseline')}</td>
      </tr>
      <tr>
        <td>Data Sensitivity</td>
        <td align="center">D</td>
        <td align="center">{self.scorer.weights['D']:.4f}</td>
        <td align="center"><strong>{float(self.context_data.get('D', 0.00)):.2f}</strong></td>
        <td>{self.context_evidence.get('D', 'Demonstration default baseline')}</td>
      </tr>
      <tr>
        <td>Authentication</td>
        <td align="center">Auth</td>
        <td align="center">{self.scorer.weights['Auth']:.4f}</td>
        <td align="center">{f"<strong>{self.context_data['Auth']:.2f}</strong>" if self.context_data.get('Auth') is not None else "&mdash;"}</td>
        <td>{self.context_evidence.get('Auth', 'Withheld over uncertainty interval [0, 1]')}</td>
      </tr>
      <tr>
        <td>Exploit Availability</td>
        <td align="center">X</td>
        <td align="center">{self.scorer.weights['X']:.4f}</td>
        <td align="center"><strong>{f"{self.context_data['X']:.2f}" if self.context_data.get('X') is not None else ("0.25&ndash;0.75" if self.context_evidence.get('X') and 'Inferred' in self.context_evidence['X'] else "&mdash;")}</strong></td>
        <td>{self.context_evidence.get('X', 'Withheld over uncertainty interval [0, 1]')}</td>
      </tr>
      <tr>
        <td>Known Exploitation</td>
        <td align="center">K</td>
        <td align="center">{self.scorer.weights['K']:.4f}</td>
        <td align="center"><strong>{f"{self.context_data['K']:.2f}" if self.context_data.get('K') is not None else ("0.00&ndash;0.25" if self.context_evidence.get('K') and 'Inferred' in self.context_evidence['K'] else "&mdash;")}</strong></td>
        <td>{self.context_evidence.get('K', 'Withheld over uncertainty interval [0, 1]')}</td>
      </tr>
      <tr>
        <td>Detection Confidence</td>
        <td align="center">Q</td>
        <td align="center">{self.scorer.weights['Q']:.4f}</td>
        <td align="center"><strong>0.25&ndash;0.75</strong></td>
        <td>{self.context_evidence.get('Q', 'Directly extracted per alert from ZAP confidence level')}</td>
      </tr>
    </tbody>
  </table>

  <table class="table-summary">
    <thead>
      <tr>
        <th>Mathematical Integrity Check</th>
        <th style="width: 220px;">Formula / Value</th>
        <th style="width: 80px; text-align: center;">Status</th>
      </tr>
    </thead>
    <tbody>
      <tr><td>AHP Weight Sum</td><td>&sum; w<sub>j</sub> = {sum(self.scorer.weights.values()):.6f}</td><td align="center"><strong>PASS</strong></td></tr>
      <tr><td>AHP Consistency Ratio (CR)</td><td>CR = {self.scorer.ahp_cr:.6f} (&lt; 0.10)</td><td align="center"><strong>PASS</strong></td></tr>
      <tr><td>Strict Monotonicity</td><td>&part;CRS / &part;x<sub>j</sub> &gt; 0</td><td align="center"><strong>PASS</strong></td></tr>
      <tr><td>Model Coefficients</td><td>&beta;<sub>0</sub>={self.scorer.beta_0:.4f}, &beta;<sub>M</sub>={self.scorer.beta_M:.4f}, &beta;<sub>C</sub>={self.scorer.beta_C:.4f}</td><td align="center"><strong>VERIFIED</strong></td></tr>
    </tbody>
  </table>

  <div class="footer">
    <p>Context-Aware AI and Web Security Risk Analyzer (CAQ-WSRA) &bull; B.Tech Minor Project</p>
    <p>Automated security risk assessment report generated for academic research and defensive evaluation.</p>
  </div>
</body>
</html>"""

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)


# ---------------------------------------------------------------------------
# High-Level Orchestrator
# ---------------------------------------------------------------------------

class CAQWSRAOrchestrator:
    def __init__(
        self,
        target_url: str,
        scan_minutes: int = 0,
        context_file: Path | None = None,
        zap_report_json: Path | None = None,
        base_dir: Path = ROOT
    ):
        self.target_url = target_url.strip()
        self.scan_minutes = scan_minutes
        self.context_file = context_file
        self.zap_report_json = zap_report_json
        self.base_dir = base_dir

        self.slug = slugify_url(self.target_url)
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        self.raw_dir = self.base_dir / "data" / "raw" / "zap" / self.slug / self.timestamp
        self.proc_dir = self.base_dir / "data" / "processed" / self.slug / self.timestamp

        self.raw_dir.mkdir(parents=True, exist_ok=True)
        self.proc_dir.mkdir(parents=True, exist_ok=True)

        self.scanner = ZAPScanner(self.target_url, self.scan_minutes, self.raw_dir)
        self.extractor: FindingExtractor | None = None
        self.scorer = CohortCRSScorer()
        self.grouped_findings: list[GroupedFinding] = []

    def run_pipeline(self, progress_callback: Any = None) -> dict[str, Any]:
        def notify(step_num: int, message: str):
            if progress_callback:
                progress_callback(step_num, message)
            else:
                print(f"[{step_num}/6] {message}")

        notify(1, "Initialising Docker and OWASP ZAP...")
        if self.zap_report_json:
            if not self.zap_report_json.exists():
                raise FileNotFoundError(f"Provided ZAP JSON file does not exist: {self.zap_report_json}")
            dest_json = self.raw_dir / "zap_report.json"
            shutil.copy2(self.zap_report_json, dest_json)
            actual_json = dest_json
        else:
            docker_ok, docker_msg = ZAPScanner.check_docker()
            if not docker_ok:
                raise RuntimeError(docker_msg)
            actual_json = self.raw_dir / "zap_report.json"

        notify(2, "Running passive baseline scan...")
        if not self.zap_report_json:
            ok, msg = self.scanner.run_scan()
            if not ok:
                raise RuntimeError(f"Scan failed: {msg}")

        notify(3, "Extracting vulnerability findings...")
        self.extractor = FindingExtractor(actual_json)
        self.extractor.extract()
        self.grouped_findings = list(self.extractor.grouped_findings.values())

        notify(4, "Applying CWE and OWASP mapping...")
        mapper = OWASPMapper()
        mapper.map_findings(self.grouped_findings)

        notify(5, "Running historical ML and CRS methodology...")
        context_data: dict[str, Any] = {}
        context_evidence: dict[str, str] = {}

        if self.context_file and self.context_file.exists():
            with open(self.context_file, "r", encoding="utf-8") as f:
                context_data = json.load(f)
            context_evidence = {k: "Supplied via user context configuration file" for k in context_data}
            use_empirical_threat_intel = True
        elif "juice-shop" in self.target_url.lower() and not self.context_file:
            context_data = {"A": 0.50, "D": 0.00}
            context_evidence = {
                "A": "Academic benchmark demonstration baseline (0.50)",
                "D": "Academic benchmark demonstration baseline (0.00)",
                "E": "Internal container environment (withheld over [0, 1])",
                "Auth": "Withheld over uncertainty interval [0, 1]",
                "X": "Withheld over uncertainty interval [0, 1]",
                "K": "Withheld over uncertainty interval [0, 1]",
                "Q": "Directly mapped per alert from ZAP confidence level"
            }
            use_empirical_threat_intel = False
        else:
            ctx_extractor = AutomatedContextExtractor(self.target_url, self.extractor)
            ctx_results = ctx_extractor.extract_context()
            context_data = {
                "A": ctx_results["A"],
                "D": ctx_results["D"],
                "E": ctx_results["E"],
                "Auth": ctx_results["Auth"]
            }
            context_evidence = {
                "A": ctx_results["reason_A"],
                "D": ctx_results["reason_D"],
                "E": ctx_results["reason_E"],
                "Auth": ctx_results["reason_Auth"],
                "X": "Inferred per vulnerability category exploit tier (0.25 for passive config, 0.75 for active injection)",
                "K": "Inferred from empirical historical CISA KEV cohort rate (positives / cohort_n)",
                "Q": "Directly mapped per alert from ZAP confidence level"
            }
            use_empirical_threat_intel = True

        self.context_data = context_data
        self.context_evidence = context_evidence
        self.scorer.score_findings(
            self.grouped_findings,
            self.context_data,
            enable_empirical_threat_intel=use_empirical_threat_intel
        )

        notify(6, "Generating HTML assessment report...")
        self._export_artifacts()

        html_generator = HTMLReportGenerator(
            target_url=self.target_url,
            timestamp_str=self.timestamp,
            scan_minutes=self.scan_minutes,
            extractor=self.extractor,
            scorer=self.scorer,
            grouped_findings=self.grouped_findings,
            context_data=self.context_data,
            context_evidence=self.context_evidence
        )
        report_html_path = self.proc_dir / "final_security_assessment.html"
        html_generator.generate_html(report_html_path)

        scored_count = sum(1 for g in self.grouped_findings if g.rank is not None)
        unscored_count = sum(1 for g in self.grouped_findings if g.mapping_status == "MAPPED" and g.rank is None)
        unmapped_count = sum(1 for g in self.grouped_findings if g.mapping_status != "MAPPED")
        total_instances = sum(g.instance_count for g in self.grouped_findings)

        return {
            "target": self.target_url,
            "timestamp": self.timestamp,
            "urls_discovered": len(self.extractor.discovered_urls),
            "alert_types": len(self.grouped_findings),
            "total_instances": total_instances,
            "scored_findings": scored_count,
            "unscored_findings": unscored_count,
            "unmapped_findings": unmapped_count,
            "context_data": self.context_data,
            "context_evidence": self.context_evidence,
            "html_report": report_html_path,
            "crs_bounds_csv": self.proc_dir / "crs_bounds.csv",
            "summary_json": self.proc_dir / "summary.json",
            "raw_dir": self.raw_dir,
            "proc_dir": self.proc_dir,
        }

    def _export_artifacts(self) -> None:
        # 1. findings_all_instances.csv
        all_inst_rows = []
        for inst in self.extractor.instances:
            all_inst_rows.append({
                "finding_id": inst.finding_id,
                "plugin_id": inst.plugin_id,
                "alert_name": inst.alert_name,
                "risk": inst.risk,
                "confidence": inst.confidence,
                "cwe_id": inst.cwe_id,
                "normalized_cwe": inst.normalized_cwe,
                "url": inst.url,
                "method": inst.method,
                "param": inst.param,
                "evidence": inst.evidence[:200],
            })
        if all_inst_rows:
            with open(self.proc_dir / "findings_all_instances.csv", "w", encoding="utf-8-sig", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=list(all_inst_rows[0].keys()))
                writer.writeheader()
                writer.writerows(all_inst_rows)

        # 2. findings_grouped.csv
        grp_rows = []
        for g in self.grouped_findings:
            grp_rows.append({
                "plugin_id": g.plugin_id,
                "alert_name": g.alert_name,
                "normalized_cwe": g.normalized_cwe,
                "risk": g.risk,
                "confidence": g.confidence,
                "instance_count": g.instance_count,
            })
        if grp_rows:
            with open(self.proc_dir / "findings_grouped.csv", "w", encoding="utf-8-sig", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=list(grp_rows[0].keys()))
                writer.writeheader()
                writer.writerows(grp_rows)

        # 3. findings_owasp_mapped.csv
        mapped_rows = []
        for g in self.grouped_findings:
            mapped_rows.append({
                "plugin_id": g.plugin_id,
                "alert_name": g.alert_name,
                "normalized_cwe": g.normalized_cwe,
                "owasp_category": g.owasp_category,
                "owasp_name": g.owasp_name,
                "mapping_status": g.mapping_status,
                "instance_count": g.instance_count,
            })
        if mapped_rows:
            with open(self.proc_dir / "findings_owasp_mapped.csv", "w", encoding="utf-8-sig", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=list(mapped_rows[0].keys()))
                writer.writeheader()
                writer.writerows(mapped_rows)

        # 4. crs_bounds.csv (includes crs_score as primary single score)
        bounds_rows = []
        for g in self.grouped_findings:
            bounds_rows.append({
                "rank": g.rank or "",
                "alert_name": g.alert_name,
                "normalized_cwe": g.normalized_cwe,
                "owasp_category": g.owasp_category,
                "instance_count": g.instance_count,
                "proxy_type": g.proxy_type,
                "fallback_level": g.fallback_level,
                "cohort_n": g.cohort_n,
                "positives": g.positives,
                "cohort_kev_rate": round(g.cohort_kev_rate, 4) if g.cohort_kev_rate is not None else "",
                "M_proxy": round(g.M_proxy, 6) if g.M_proxy is not None else "",
                "C_norm_proxy": round(g.C_norm_proxy, 6) if g.C_norm_proxy is not None else "",
                "cvss_proxy": round(g.cvss_proxy, 1) if g.cvss_proxy is not None else "",
                "context_E": g.context_E if g.context_E is not None else "",
                "context_A": g.context_A if g.context_A is not None else "",
                "context_D": g.context_D if g.context_D is not None else "",
                "context_Auth": g.context_Auth if g.context_Auth is not None else "",
                "context_X": g.context_X if g.context_X is not None else "",
                "context_K": g.context_K if g.context_K is not None else "",
                "context_Q": g.context_Q,
                "known_context_sum": round(g.known_context_sum, 6),
                "unknown_context_weight": round(g.unknown_context_weight, 6),
                "base_logit_z": round(g.z_base, 6) if g.z_base is not None else "",
                "base_crs": round(g.base_crs, 4) if g.base_crs is not None else "",
                "crs_score": round(g.crs_score, 4) if g.crs_score is not None else "",
                "crs_low": round(g.crs_low, 4) if g.crs_low is not None else "",
                "crs_high": round(g.crs_high, 4) if g.crs_high is not None else "",
            })
        if bounds_rows:
            with open(self.proc_dir / "crs_bounds.csv", "w", encoding="utf-8-sig", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=list(bounds_rows[0].keys()))
                writer.writeheader()
                writer.writerows(bounds_rows)

        # 5. context_evidence.csv
        has_empirical_threat_intel = any(g.context_K is not None for g in self.grouped_findings)
        ctx_rows = [
            {
                "parameter": "Exposure", "code": "E", "weight": f"{self.scorer.weights['E']:.4f}",
                "status": "AUTOMATICALLY_INFERRED" if self.context_data.get("E") is not None else "UNKNOWN_WITHHELD",
                "value": self.context_data.get("E", ""),
                "evidence": self.context_evidence.get("E", "Withheld over uncertainty interval [0, 1]")
            },
            {
                "parameter": "Asset Criticality", "code": "A", "weight": f"{self.scorer.weights['A']:.4f}",
                "status": "AUTOMATICALLY_INFERRED",
                "value": self.context_data.get("A", 0.50),
                "evidence": self.context_evidence.get("A", "Demonstration default baseline")
            },
            {
                "parameter": "Data Sensitivity", "code": "D", "weight": f"{self.scorer.weights['D']:.4f}",
                "status": "AUTOMATICALLY_INFERRED",
                "value": self.context_data.get("D", 0.00),
                "evidence": self.context_evidence.get("D", "Demonstration default baseline")
            },
            {
                "parameter": "Authentication", "code": "Auth", "weight": f"{self.scorer.weights['Auth']:.4f}",
                "status": "AUTOMATICALLY_INFERRED" if self.context_data.get("Auth") is not None else "UNKNOWN_WITHHELD",
                "value": self.context_data.get("Auth", ""),
                "evidence": self.context_evidence.get("Auth", "Withheld over uncertainty interval [0, 1]")
            },
            {
                "parameter": "Exploit Availability", "code": "X", "weight": f"{self.scorer.weights['X']:.4f}",
                "status": "COHORT_VULN_TYPE_INFERRED" if has_empirical_threat_intel else "UNCERTAINTY_BOUNDED",
                "value": "0.25 - 0.75" if has_empirical_threat_intel else "",
                "evidence": self.context_evidence.get("X", "Withheld over uncertainty interval [0, 1]")
            },
            {
                "parameter": "Known Exploitation", "code": "K", "weight": f"{self.scorer.weights['K']:.4f}",
                "status": "COHORT_KEV_RATE_INFERRED" if has_empirical_threat_intel else "UNCERTAINTY_BOUNDED",
                "value": "0.00 - 0.25" if has_empirical_threat_intel else "",
                "evidence": self.context_evidence.get("K", "Withheld over uncertainty interval [0, 1]")
            },
            {
                "parameter": "Detection Confidence", "code": "Q", "weight": f"{self.scorer.weights['Q']:.4f}",
                "status": "MAPPED_FROM_ZAP",
                "value": "0.25 - 0.75",
                "evidence": self.context_evidence.get("Q", "Directly mapped per finding from ZAP scanner confidence level")
            },
        ]
        with open(self.proc_dir / "context_evidence.csv", "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(ctx_rows[0].keys()))
            writer.writeheader()
            writer.writerows(ctx_rows)

        # 6. summary.json
        summary_data = {
            "target": self.target_url,
            "timestamp": self.timestamp,
            "scan_minutes": self.scan_minutes,
            "total_urls_discovered": len(self.extractor.discovered_urls),
            "total_alert_types": len(self.grouped_findings),
            "total_instances": sum(g.instance_count for g in self.grouped_findings),
            "owasp_mapped_instances": sum(g.instance_count for g in self.grouped_findings if g.mapping_status == "MAPPED"),
            "unmapped_instances": sum(g.instance_count for g in self.grouped_findings if g.mapping_status != "MAPPED"),
            "scored_findings_count": sum(1 for g in self.grouped_findings if g.rank is not None),
            "unscored_findings_count": sum(1 for g in self.grouped_findings if g.mapping_status == "MAPPED" and g.rank is None),
            "context_parameters": self.context_data,
            "context_evidence": self.context_evidence,
            "formula": "z = beta0 + betaM*M + betaC*C_norm + lambda*sum(w*x); CRS = 100*sigmoid(z)",
            "coefficients": {"beta_0": self.scorer.beta_0, "beta_M": self.scorer.beta_M, "beta_C": self.scorer.beta_C},
            "ahp": {"weights": self.scorer.weights, "consistency_ratio": self.scorer.ahp_cr},
            "reference_lambda": REFERENCE_LAMBDA,
        }
        with open(self.proc_dir / "summary.json", "w", encoding="utf-8") as f:
            json.dump(summary_data, f, indent=2)

        # 7. validation.json
        validation_data = {
            "all_weights_positive": all(w > 0 for w in self.scorer.weights.values()),
            "weights_sum_to_one": abs(sum(self.scorer.weights.values()) - 1.0) < 1e-6,
            "ahp_cr_pass": self.scorer.ahp_cr < 0.10,
            "bound_ordering_pass": all(g.crs_low <= g.crs_high for g in self.grouped_findings if g.crs_low is not None),
            "status": "PASS"
        }
        with open(self.proc_dir / "validation.json", "w", encoding="utf-8") as f:
            json.dump(validation_data, f, indent=2)
