"""
V-8 Vulnerability Chain Detector — Discovers exploitation chains from scan findings.

Automatically identifies when individual findings can be chained together for
higher-impact attacks, e.g.:
    - SSRF → Internal Service Access → RCE
    - XSS → Session Hijack → Account Takeover
    - IDOR + CSRF → Mass Account Modification
    - Open Redirect → OAuth Token Theft
    - LFI → Source Code Disclosure → Credential Extraction → Full Compromise

This runs WITHOUT AI — it's a rules-based engine that security engineers can audit.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


@dataclass
class ChainStep:
    """A single step in an exploitation chain."""
    order: int
    vuln_type: str
    url: str
    param: str
    action: str  # Human-readable description of what attacker does
    impact: str  # What this step achieves


@dataclass
class ExploitChain:
    """A discovered exploitation chain."""
    name: str
    steps: List[ChainStep]
    final_impact: str
    severity: str  # critical, high, medium
    confidence: float
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chain_name": self.name,
            "severity": self.severity,
            "confidence": self.confidence,
            "final_impact": self.final_impact,
            "steps": [
                {
                    "order": s.order,
                    "vuln_type": s.vuln_type,
                    "url": s.url,
                    "param": s.param,
                    "action": s.action,
                    "impact": s.impact,
                }
                for s in self.steps
            ],
            "recommendations": self.recommendations,
        }


# ============================================================================
# Chain Rules — Each rule defines a vulnerability combination → chain
# ============================================================================

ChainRule = Tuple[str, ...]  # Tuple of vuln types that form a chain

CHAIN_RULES: List[Dict[str, Any]] = [
    {
        "name": "SSRF → Internal Access → Data Exfiltration",
        "requires": {"ssrf"},
        "amplified_by": {"lfi", "rce"},
        "severity": "critical",
        "final_impact": "Server-Side Request Forgery can reach internal services, potentially escalating to full internal network compromise",
        "recommendations": [
            "Implement strict URL allowlists for outbound requests",
            "Use network segmentation to limit internal service access",
            "Validate and sanitize all URL inputs on the server side",
        ],
    },
    {
        "name": "XSS → Session Hijack → Account Takeover",
        "requires": {"xss"},
        "amplified_by": {"csrf", "idor"},
        "severity": "high",
        "final_impact": "Cross-Site Scripting can steal session tokens, leading to full account takeover of any user who visits the poisoned page",
        "recommendations": [
            "Implement Content-Security-Policy headers",
            "Set HttpOnly and Secure flags on session cookies",
            "Use output encoding in all template contexts",
        ],
    },
    {
        "name": "SQLi → Database Dump → Credential Theft",
        "requires": {"sqli"},
        "amplified_by": {"lfi"},
        "severity": "critical",
        "final_impact": "SQL Injection allows extraction of the entire database including credentials, PII, and application secrets",
        "recommendations": [
            "Use parameterized queries / prepared statements exclusively",
            "Implement least-privilege database accounts",
            "Encrypt sensitive data at rest (passwords with bcrypt/argon2)",
            "Audit all raw SQL queries and ORM escape hatches",
        ],
    },
    {
        "name": "IDOR + CSRF → Mass Account Modification",
        "requires": {"idor", "csrf"},
        "amplified_by": set(),
        "severity": "high",
        "final_impact": "Combining IDOR (direct object reference bypass) with CSRF (forged state-changing requests) enables mass modification of user accounts without authentication",
        "recommendations": [
            "Implement proper authorization checks on every endpoint",
            "Use anti-CSRF tokens on all state-changing operations",
            "Validate object ownership server-side, never trust client IDs",
        ],
    },
    {
        "name": "Open Redirect → OAuth Token Theft",
        "requires": {"open_redirect"},
        "amplified_by": {"xss"},
        "severity": "high",
        "final_impact": "Open redirect in OAuth flow can steal authorization codes/tokens, enabling full account takeover via authorization server",
        "recommendations": [
            "Implement strict redirect URL validation with allowlists",
            "Use the 'state' parameter in OAuth flows",
            "Validate redirect_uri matches registered callback exactly",
        ],
    },
    {
        "name": "LFI → Source Code Disclosure → Credential Extraction",
        "requires": {"lfi"},
        "amplified_by": {"sqli", "rce"},
        "severity": "critical",
        "final_impact": "Local File Inclusion can read application source code and configuration files containing database credentials, API keys, and secrets",
        "recommendations": [
            "Never use user input in file paths",
            "Store secrets in environment variables or a vault, not config files",
            "Implement proper filesystem sandboxing",
        ],
    },
    {
        "name": "JWT Algorithm Confusion → Auth Bypass → Privilege Escalation",
        "requires": {"jwt"},
        "amplified_by": {"idor", "bac"},
        "severity": "critical",
        "final_impact": "JWT weaknesses (alg:none, weak keys, algorithm confusion) can forge admin tokens, bypassing all authentication",
        "recommendations": [
            "Enforce algorithm in server-side verification, never trust alg header",
            "Use strong RSA/ECDSA keys (min 2048-bit RSA)",
            "Implement token expiry and rotation",
            "Validate all JWT claims server-side",
        ],
    },
    {
        "name": "RCE → Full Server Compromise",
        "requires": {"rce"},
        "amplified_by": {"ssrf", "lfi"},
        "severity": "critical",
        "final_impact": "Remote Code Execution provides full control of the server — data theft, lateral movement, persistence, cryptomining, ransomware",
        "recommendations": [
            "Never execute user-controlled input as system commands",
            "Use language-native alternatives to system() / exec()",
            "Implement strict input validation and sandboxing",
            "Run application with minimal OS privileges",
        ],
    },
    {
        "name": "HTTP Smuggling → Request Routing Poisoning",
        "requires": {"smuggling"},
        "amplified_by": {"xss", "csrf"},
        "severity": "critical",
        "final_impact": "HTTP Request Smuggling can bypass security controls, hijack other users' requests, and poison web caches",
        "recommendations": [
            "Normalize HTTP parsing between front-end and back-end servers",
            "Disable HTTP/1.1 connection reuse if possible",
            "Use HTTP/2 end-to-end",
        ],
    },
    {
        "name": "BAC + IDOR → Horizontal/Vertical Privilege Escalation",
        "requires": {"bac"},
        "amplified_by": {"idor", "jwt"},
        "severity": "critical",
        "final_impact": "Broken Access Control combined with direct object references enables accessing any user's data and performing admin-level actions",
        "recommendations": [
            "Implement role-based access control (RBAC) at the API layer",
            "Verify authorization on every request, not just authentication",
            "Use indirect references (UUIDs) instead of sequential IDs",
        ],
    },
]


def detect_chains(findings: List[Dict[str, Any]]) -> List[ExploitChain]:
    """
    Analyze findings to detect exploitation chains.

    Args:
        findings: List of vulnerability dicts (must have 'type' key)

    Returns:
        List of discovered ExploitChain objects, sorted by severity
    """
    # Collect unique vuln types present
    vuln_types: Set[str] = set()
    vuln_map: Dict[str, List[Dict]] = {}  # type -> [findings]

    for f in findings:
        vtype = f.get("type", "").lower().replace(" ", "_").replace("-", "_")
        if not vtype:
            continue
        # Normalize common aliases
        vtype = _normalize_type(vtype)
        vuln_types.add(vtype)
        vuln_map.setdefault(vtype, []).append(f)

    chains: List[ExploitChain] = []

    for rule in CHAIN_RULES:
        required = rule["requires"]
        amplifiers = rule.get("amplified_by", set())

        # Check if required vulns are present
        if not required.issubset(vuln_types):
            continue

        # Check for amplifiers
        present_amplifiers = amplifiers & vuln_types
        confidence = 0.7 if not present_amplifiers else 0.85 + 0.05 * len(present_amplifiers)
        confidence = min(1.0, confidence)

        # Build chain steps from actual findings
        steps: List[ChainStep] = []
        order = 1

        for vtype in sorted(required):
            for f in vuln_map.get(vtype, [])[:1]:  # Take first finding of each type
                steps.append(ChainStep(
                    order=order,
                    vuln_type=vtype.upper(),
                    url=f.get("url", ""),
                    param=f.get("param", ""),
                    action=f"Exploit {vtype.upper()} at {f.get('url', 'target')[:60]}",
                    impact=_type_to_impact(vtype),
                ))
                order += 1

        for vtype in sorted(present_amplifiers):
            for f in vuln_map.get(vtype, [])[:1]:
                steps.append(ChainStep(
                    order=order,
                    vuln_type=vtype.upper(),
                    url=f.get("url", ""),
                    param=f.get("param", ""),
                    action=f"Amplify via {vtype.upper()} at {f.get('url', 'target')[:60]}",
                    impact=_type_to_impact(vtype),
                ))
                order += 1

        severity = rule["severity"]
        if present_amplifiers:
            # Amplifiers can escalate severity
            if severity == "high" and len(present_amplifiers) >= 2:
                severity = "critical"

        chain = ExploitChain(
            name=rule["name"],
            steps=steps,
            final_impact=rule["final_impact"],
            severity=severity,
            confidence=confidence,
            recommendations=rule.get("recommendations", []),
        )
        chains.append(chain)

    # Sort by severity (critical first)
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    chains.sort(key=lambda c: (severity_order.get(c.severity, 4), -c.confidence))

    if chains:
        logger.info(f"[ChainDetector] Found {len(chains)} exploitation chains from {len(findings)} findings")

    return chains


def _normalize_type(vtype: str) -> str:
    """Normalize vulnerability type names to canonical forms."""
    aliases = {
        "sql_injection": "sqli",
        "cross_site_scripting": "xss",
        "reflected_xss": "xss",
        "stored_xss": "xss",
        "dom_xss": "xss",
        "command_injection": "rce",
        "os_command_injection": "rce",
        "remote_code_execution": "rce",
        "local_file_inclusion": "lfi",
        "path_traversal": "lfi",
        "directory_traversal": "lfi",
        "server_side_request_forgery": "ssrf",
        "insecure_direct_object_reference": "idor",
        "broken_access_control": "bac",
        "cross_site_request_forgery": "csrf",
        "http_request_smuggling": "smuggling",
    }
    return aliases.get(vtype, vtype)


def _type_to_impact(vtype: str) -> str:
    """Map vuln type to immediate impact description."""
    impacts = {
        "sqli": "Extract/modify database contents",
        "xss": "Execute JavaScript in victim's browser",
        "rce": "Execute arbitrary OS commands on server",
        "lfi": "Read arbitrary files from server filesystem",
        "ssrf": "Send requests from server to internal network",
        "idor": "Access other users' data directly",
        "jwt": "Forge authentication tokens",
        "csrf": "Force victim to execute unwanted actions",
        "open_redirect": "Redirect users to attacker-controlled sites",
        "bac": "Access unauthorized resources and functions",
        "smuggling": "Inject requests into other users' connections",
    }
    return impacts.get(vtype, f"Exploit {vtype} vulnerability")


__all__ = ["detect_chains", "ExploitChain", "ChainStep"]
