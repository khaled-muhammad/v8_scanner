"""
V-8 CVSS Auto-Scorer — Calculates CVSS 3.1 base scores for vulnerability findings.

Maps vulnerability type + evidence to CVSS vector strings and numeric scores.
This is an approximation — real CVSS scoring requires manual analyst review,
but auto-scoring provides a useful first-pass prioritization.
"""

import logging
import math
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass
class CVSSScore:
    """CVSS 3.1 base score result."""
    score: float
    severity: str  # NONE, LOW, MEDIUM, HIGH, CRITICAL
    vector: str    # CVSS:3.1/AV:N/AC:L/...

    def to_dict(self) -> Dict[str, Any]:
        return {"score": self.score, "severity": self.severity, "vector": self.vector}


# ============================================================================
# CVSS 3.1 Vector Mappings per Vulnerability Type
# ============================================================================

# Format: (AV, AC, PR, UI, S, C, I, A)
# AV: N=Network, A=Adjacent, L=Local, P=Physical
# AC: L=Low, H=High
# PR: N=None, L=Low, H=High
# UI: N=None, R=Required
# S: U=Unchanged, C=Changed
# C/I/A: N=None, L=Low, H=High

VULN_VECTORS: Dict[str, Tuple[str, str, str, str, str, str, str, str]] = {
    # SQL Injection — full DB access
    "sqli":           ("N", "L", "N", "N", "U", "H", "H", "H"),
    "sql_injection":  ("N", "L", "N", "N", "U", "H", "H", "H"),

    # XSS — session hijack via user interaction
    "xss":            ("N", "L", "N", "R", "C", "L", "L", "N"),
    "cross_site_scripting": ("N", "L", "N", "R", "C", "L", "L", "N"),

    # RCE — full system compromise
    "rce":            ("N", "L", "N", "N", "C", "H", "H", "H"),
    "command_injection": ("N", "L", "N", "N", "C", "H", "H", "H"),

    # LFI — read sensitive files
    "lfi":            ("N", "L", "N", "N", "U", "H", "N", "N"),
    "local_file_inclusion": ("N", "L", "N", "N", "U", "H", "N", "N"),

    # SSRF — internal network access
    "ssrf":           ("N", "L", "N", "N", "C", "H", "L", "N"),

    # IDOR — unauthorized data access
    "idor":           ("N", "L", "L", "N", "U", "H", "L", "N"),

    # JWT — auth bypass
    "jwt":            ("N", "L", "N", "N", "U", "H", "H", "N"),

    # CSRF — state-changing action via victim
    "csrf":           ("N", "L", "N", "R", "U", "N", "L", "N"),

    # Open Redirect — phishing vector
    "open_redirect":  ("N", "L", "N", "R", "C", "L", "L", "N"),

    # BAC — broken access control
    "bac":            ("N", "L", "L", "N", "U", "H", "H", "N"),

    # HTTP Smuggling — request injection
    "smuggling":      ("N", "H", "N", "N", "C", "H", "H", "N"),
    "http_smuggling": ("N", "H", "N", "N", "C", "H", "H", "N"),
}

# Weight tables for CVSS 3.1 calculation
_AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC_WEIGHTS = {"L": 0.77, "H": 0.44}
_PR_WEIGHTS_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_WEIGHTS_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI_WEIGHTS = {"N": 0.85, "R": 0.62}
_CIA_WEIGHTS = {"H": 0.56, "L": 0.22, "N": 0.0}


def _calculate_cvss_score(av, ac, pr, ui, s, c, i, a) -> float:
    """Calculate CVSS 3.1 base score from component values."""
    av_w = _AV_WEIGHTS[av]
    ac_w = _AC_WEIGHTS[ac]
    pr_w = _PR_WEIGHTS_CHANGED[pr] if s == "C" else _PR_WEIGHTS_UNCHANGED[pr]
    ui_w = _UI_WEIGHTS[ui]
    c_w = _CIA_WEIGHTS[c]
    i_w = _CIA_WEIGHTS[i]
    a_w = _CIA_WEIGHTS[a]

    # Impact Sub-Score
    iss = 1 - ((1 - c_w) * (1 - i_w) * (1 - a_w))

    if iss <= 0:
        return 0.0

    # Impact
    if s == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    # Exploitability
    exploitability = 8.22 * av_w * ac_w * pr_w * ui_w

    if impact <= 0:
        return 0.0

    if s == "U":
        score = min(impact + exploitability, 10.0)
    else:
        score = min(1.08 * (impact + exploitability), 10.0)

    # Round up to nearest 0.1
    return math.ceil(score * 10) / 10


def _score_to_severity(score: float) -> str:
    """Map numeric score to severity label."""
    if score == 0.0:
        return "NONE"
    elif score <= 3.9:
        return "LOW"
    elif score <= 6.9:
        return "MEDIUM"
    elif score <= 8.9:
        return "HIGH"
    else:
        return "CRITICAL"


def calculate_cvss(finding: Dict[str, Any]) -> CVSSScore:
    """
    Calculate CVSS 3.1 base score for a vulnerability finding.

    Args:
        finding: Dict with at least 'type' key (e.g. 'sqli', 'xss')

    Returns:
        CVSSScore with score, severity, and vector string
    """
    vuln_type = finding.get("type", "").lower().replace(" ", "_").replace("-", "_")

    # Try exact match, then prefix match
    vector = VULN_VECTORS.get(vuln_type)
    if not vector:
        for key in VULN_VECTORS:
            if key in vuln_type or vuln_type in key:
                vector = VULN_VECTORS[key]
                break

    if not vector:
        # Default: medium generic web vuln
        vector = ("N", "L", "N", "N", "U", "L", "L", "N")

    av, ac, pr, ui, s, c, i, a = vector

    # Adjust based on evidence confidence
    confidence = finding.get("confidence", 0.8)
    if confidence < 0.5:
        # Lower confidence = harder to exploit = higher complexity
        ac = "H"

    score = _calculate_cvss_score(av, ac, pr, ui, s, c, i, a)
    severity = _score_to_severity(score)
    vector_str = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"

    return CVSSScore(score=score, severity=severity, vector=vector_str)


def enrich_finding_with_cvss(finding: Dict[str, Any]) -> Dict[str, Any]:
    """
    Add CVSS score to a finding dict in-place and return it.

    Adds 'cvss_score', 'cvss_severity', 'cvss_vector' keys.
    """
    cvss = calculate_cvss(finding)
    finding["cvss_score"] = cvss.score
    finding["cvss_severity"] = cvss.severity
    finding["cvss_vector"] = cvss.vector
    return finding


__all__ = ["calculate_cvss", "enrich_finding_with_cvss", "CVSSScore"]
