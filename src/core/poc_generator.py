"""
V-8 PoC Generator — Produces reproduction steps and curl commands for every finding.

For each vulnerability finding, generates:
- A ready-to-run curl command
- Step-by-step reproduction instructions
- Expected vs actual behavior description
- Impact explanation

This runs as part of the post-scan enrichment pipeline.
"""

import logging
import shlex
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode, urlparse, parse_qs, urljoin

logger = logging.getLogger(__name__)


def generate_poc(finding: Dict[str, Any]) -> Dict[str, Any]:
    """
    Generate proof-of-concept reproduction data for a finding.

    Adds 'poc' key to the finding dict with:
    - curl_command: ready-to-run curl
    - reproduction_steps: numbered steps
    - expected_behavior: what a secure app would do
    - actual_behavior: what the vulnerable app does
    - impact: what an attacker gains

    Returns the enriched finding.
    """
    vuln_type = finding.get("type", "").lower().replace(" ", "_")
    url = finding.get("url", "")
    param = finding.get("param", "")
    payload = finding.get("payload", "")
    method = finding.get("method", "GET").upper()
    evidence = finding.get("evidence", "")

    if not url or vuln_type in ("exploitation_chains", "target_fingerprint", "ai_chain_analysis"):
        return finding

    # Generate the curl command
    curl = _build_curl(url, param, payload, method)

    # Generate type-specific PoC
    poc_data = _POC_GENERATORS.get(vuln_type, _generic_poc)(url, param, payload, method, evidence, finding)
    poc_data["curl_command"] = curl

    finding["poc"] = poc_data
    return finding


def enrich_findings_with_poc(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Add PoC data to all findings in-place."""
    for f in findings:
        try:
            generate_poc(f)
        except Exception:
            pass
    return findings


# ============================================================================
# Curl Command Builder
# ============================================================================

def _build_curl(url: str, param: str, payload: str, method: str = "GET") -> str:
    """Build a curl command to reproduce the finding."""
    parts = ["curl -v"]

    if method == "GET":
        if param and payload:
            sep = "&" if "?" in url else "?"
            target_url = f"{url}{sep}{param}={payload}"
        else:
            target_url = url
        parts.append(shlex.quote(target_url))
    elif method == "POST":
        parts.append("-X POST")
        if param and payload:
            parts.append(f"-d {shlex.quote(f'{param}={payload}')}")
        parts.append(shlex.quote(url))
    else:
        parts.append(f"-X {method}")
        if param and payload:
            sep = "&" if "?" in url else "?"
            target_url = f"{url}{sep}{param}={payload}"
        else:
            target_url = url
        parts.append(shlex.quote(target_url))

    return " \\\n  ".join(parts)


# ============================================================================
# Per-Vulnerability-Type PoC Generators
# ============================================================================

def _sqli_poc(url, param, payload, method, evidence, finding):
    return {
        "reproduction_steps": [
            f"1. Open a terminal",
            f"2. Run the curl command below to send the SQLi payload to parameter '{param}'",
            f"3. Observe the response — look for database errors, unexpected data, or different behavior",
            f"4. Compare with a normal request (use a benign value like 'test') to confirm the injection",
            f"5. If error-based: the response will contain database error messages (MySQL, PostgreSQL, etc.)",
            f"6. If blind: compare response time or content length between true/false conditions",
        ],
        "expected_behavior": f"The application should reject or sanitize the input '{payload}' in parameter '{param}'. No database errors should be visible.",
        "actual_behavior": f"The application processed the SQL payload without sanitization, indicating injection is possible. Evidence: {_trim_evidence(evidence)}",
        "impact": "An attacker can read, modify, or delete database contents. May escalate to OS command execution or full data exfiltration.",
        "verification": f"Send a benign request to {url} with {param}=1, then send {param}={payload}. Compare responses — different behavior confirms SQLi.",
    }


def _xss_poc(url, param, payload, method, evidence, finding):
    return {
        "reproduction_steps": [
            f"1. Open a browser and navigate to the URL in the curl command",
            f"2. The XSS payload '{payload}' should execute in the browser",
            f"3. If reflected: check that the payload appears unescaped in the HTML source",
            f"4. Open browser DevTools (F12) → Console to see if JavaScript executed",
            f"5. For manual verification: use a simple payload like <script>alert(document.domain)</script>",
        ],
        "expected_behavior": f"The application should HTML-encode or strip the payload from parameter '{param}'. No script execution should occur.",
        "actual_behavior": f"The payload was reflected in the response without proper encoding, allowing JavaScript execution. Evidence: {_trim_evidence(evidence)}",
        "impact": "An attacker can steal session cookies, redirect users, deface pages, or perform actions as the victim.",
        "verification": f"Open the curl URL in a browser. If an alert box or console message appears, XSS is confirmed.",
    }


def _rce_poc(url, param, payload, method, evidence, finding):
    return {
        "reproduction_steps": [
            f"1. Run the curl command below",
            f"2. The payload injects an OS command via parameter '{param}'",
            f"3. Look for command output in the response (e.g., file listings, user info, DNS lookups)",
            f"4. For blind RCE: use a time-based payload (e.g., 'sleep 5') and measure response delay",
            f"5. For OOB RCE: use a DNS callback payload and monitor for incoming requests",
        ],
        "expected_behavior": f"The application should never execute user input as system commands. Parameter '{param}' should be validated.",
        "actual_behavior": f"The application executed the injected command, indicating remote code execution. Evidence: {_trim_evidence(evidence)}",
        "impact": "CRITICAL — Full server compromise. The attacker can execute arbitrary commands, install backdoors, exfiltrate data, or pivot to internal networks.",
        "verification": f"Use a benign command like 'id' or 'whoami' in the payload. If the output appears in the response, RCE is confirmed.",
    }


def _lfi_poc(url, param, payload, method, evidence, finding):
    return {
        "reproduction_steps": [
            f"1. Run the curl command below",
            f"2. The payload attempts to read a system file via path traversal in parameter '{param}'",
            f"3. Look for file contents in the response (e.g., /etc/passwd entries, config files)",
            f"4. Common proof: if you see 'root:x:0:0:' in the response, /etc/passwd was read",
            f"5. Try other sensitive files: /etc/shadow, application config files, .env files",
        ],
        "expected_behavior": f"The application should restrict file access to the intended directory. Path traversal sequences (../) should be blocked.",
        "actual_behavior": f"The application followed the traversal path and returned file contents from outside the web root. Evidence: {_trim_evidence(evidence)}",
        "impact": "Read sensitive files: source code, credentials, private keys, database configs. May escalate to RCE via log poisoning.",
        "verification": f"Send {param}=../../../../etc/passwd — if the response contains 'root:', LFI is confirmed.",
    }


def _ssrf_poc(url, param, payload, method, evidence, finding):
    return {
        "reproduction_steps": [
            f"1. Run the curl command below",
            f"2. The payload makes the server fetch an internal/external URL via parameter '{param}'",
            f"3. For internal access: try http://127.0.0.1, http://169.254.169.254 (cloud metadata)",
            f"4. For confirmation: use a Burp Collaborator or webhook.site URL as the payload and check for incoming requests",
            f"5. If the server fetches your URL, SSRF is confirmed",
        ],
        "expected_behavior": f"The application should validate and restrict outbound URLs. Internal/private IPs should be blocked.",
        "actual_behavior": f"The server made a request to the attacker-controlled URL, confirming server-side request forgery. Evidence: {_trim_evidence(evidence)}",
        "impact": "Access internal services (databases, admin panels, cloud metadata). May read AWS/GCP credentials from metadata endpoints.",
        "verification": f"Use payload http://127.0.0.1:80 — if the response contains the internal service's page, SSRF to localhost is confirmed.",
    }


def _idor_poc(url, param, payload, method, evidence, finding):
    return {
        "reproduction_steps": [
            f"1. Authenticate as User A (low-privilege account)",
            f"2. Run the curl command below — it accesses a resource using parameter '{param}={payload}'",
            f"3. Change the value to another user's ID (e.g., {param}=2, {param}=3)",
            f"4. If you can see other users' data without authorization, IDOR is confirmed",
            f"5. Compare responses between your own ID and another user's ID",
        ],
        "expected_behavior": f"The application should verify that the authenticated user has permission to access the resource identified by '{param}={payload}'. Unauthorized access should return 403 Forbidden.",
        "actual_behavior": f"The application returned data for the requested object without verifying ownership. Evidence: {_trim_evidence(evidence)}",
        "impact": "Access or modify any user's data by iterating through object IDs. May lead to mass data exfiltration.",
        "verification": f"Log in as user A, request {param}=1. Then request {param}=2. If both return data and user A shouldn't see user 2's data, IDOR is confirmed.",
    }


def _jwt_poc(url, param, payload, method, evidence, finding):
    return {
        "reproduction_steps": [
            f"1. Capture a valid JWT token from the application (check cookies or Authorization header)",
            f"2. Decode it at jwt.io to see the header and payload",
            f"3. Modify the algorithm to 'none' and remove the signature, OR",
            f"4. If RS256→HS256 confusion: sign with the public key using HMAC",
            f"5. Send the forged token in the curl command below",
            f"6. If the server accepts it, the JWT implementation is vulnerable",
        ],
        "expected_behavior": "The application should enforce a specific algorithm server-side and reject tokens with 'none' algorithm or mismatched signing.",
        "actual_behavior": f"The JWT validation accepted a forged or weakly-signed token. Evidence: {_trim_evidence(evidence)}",
        "impact": "Forge authentication tokens to impersonate any user including admins. Full account takeover.",
        "verification": "Decode the JWT, change 'alg' to 'none', remove signature, re-encode. If the server accepts it, JWT is broken.",
    }


def _csrf_poc(url, param, payload, method, evidence, finding):
    html_poc = (
        f'<html>\n'
        f'<body>\n'
        f'  <h1>CSRF PoC</h1>\n'
        f'  <form action="{url}" method="POST" id="csrfForm">\n'
        f'    <!-- Add form fields that trigger a state change -->\n'
        f'    <input type="hidden" name="action" value="malicious_value" />\n'
        f'  </form>\n'
        f'  <script>document.getElementById("csrfForm").submit();</script>\n'
        f'</body>\n'
        f'</html>'
    )
    return {
        "reproduction_steps": [
            f"1. Log into the application as a victim user",
            f"2. Save the HTML PoC below as 'csrf_poc.html'",
            f"3. Open csrf_poc.html in the same browser where the victim is logged in",
            f"4. The form auto-submits to {url} — check if the action was performed",
            f"5. If the state changed (e.g., password changed, data modified), CSRF is confirmed",
        ],
        "expected_behavior": "The application should require a CSRF token on all state-changing forms. Requests without valid tokens should be rejected.",
        "actual_behavior": f"The form at {url} has no CSRF token protection. A cross-origin form submission will be accepted. Evidence: {_trim_evidence(evidence)}",
        "impact": "An attacker can trick authenticated users into performing unwanted actions (password change, fund transfer, account deletion).",
        "verification": "Check the HTML source of the form — if there's no hidden csrf_token field and the response lacks SameSite cookie flags, it's vulnerable.",
        "html_poc": html_poc,
    }


def _open_redirect_poc(url, param, payload, method, evidence, finding):
    return {
        "reproduction_steps": [
            f"1. Run the curl command below (note the -v flag to see redirect headers)",
            f"2. Look for a 'Location:' header pointing to the attacker-controlled domain",
            f"3. Open the URL in a browser — you should be redirected to the external site",
            f"4. In a real attack, the redirect URL would be a phishing page that mimics the login",
        ],
        "expected_behavior": f"The application should validate redirect destinations against an allowlist. External domains should be rejected.",
        "actual_behavior": f"The application redirected to an attacker-controlled URL via parameter '{param}'. Evidence: {_trim_evidence(evidence)}",
        "impact": "Phishing attacks using the trusted domain. Can steal OAuth tokens when used in authorization flows.",
        "verification": f"Set {param}=https://evil.com — if the response is a 302 redirect to evil.com, open redirect is confirmed.",
    }


def _smuggling_poc(url, param, payload, method, evidence, finding):
    return {
        "reproduction_steps": [
            f"1. This vulnerability requires a raw HTTP client (not curl) — use a tool like Burp Suite or a custom Python script",
            f"2. Send a request with conflicting Content-Length and Transfer-Encoding headers",
            f"3. The front-end and back-end servers will interpret the request boundary differently",
            f"4. This allows injecting a second request into the connection",
            f"5. Use Burp Suite's HTTP Request Smuggler extension for automated testing",
        ],
        "expected_behavior": "The front-end and back-end should agree on request boundaries. Ambiguous requests should be rejected.",
        "actual_behavior": f"The server pair desynchronized on request parsing, allowing request smuggling. Evidence: {_trim_evidence(evidence)}",
        "impact": "Bypass security controls, hijack other users' requests, poison web caches, perform actions as other users.",
        "verification": "Use Burp Suite's HTTP Request Smuggler extension to confirm the desync.",
    }


def _bac_poc(url, param, payload, method, evidence, finding):
    return {
        "reproduction_steps": [
            f"1. Authenticate as a low-privilege user",
            f"2. Run the curl command below to access a restricted endpoint",
            f"3. If you can access admin functions or other users' resources, BAC is confirmed",
            f"4. Try accessing /admin, /api/users, or other privileged endpoints with a regular user token",
        ],
        "expected_behavior": "The application should enforce role-based access control. Low-privilege users should receive 403 Forbidden on admin endpoints.",
        "actual_behavior": f"The application allowed access to a restricted resource without proper authorization. Evidence: {_trim_evidence(evidence)}",
        "impact": "Access admin functionality, view/modify any user's data, escalate privileges from regular user to admin.",
        "verification": "Compare responses when accessing the endpoint as admin vs regular user. If both succeed, access control is broken.",
    }


def _generic_poc(url, param, payload, method, evidence, finding):
    vuln_type = finding.get("type", "unknown")
    return {
        "reproduction_steps": [
            f"1. Run the curl command below",
            f"2. Observe the response for signs of the vulnerability ({vuln_type})",
            f"3. Compare with a normal request (without the payload) to confirm the behavior difference",
        ],
        "expected_behavior": f"The application should properly handle the input in parameter '{param}'. No unexpected behavior should occur.",
        "actual_behavior": f"The application exhibited vulnerable behavior. Evidence: {_trim_evidence(evidence)}",
        "impact": finding.get("risk_description", f"Exploitation of {vuln_type} vulnerability."),
        "verification": "Send the payload and compare with a benign request. Different behavior confirms the vulnerability.",
    }


# ============================================================================
# Helpers
# ============================================================================

def _trim_evidence(evidence: str, max_len: int = 200) -> str:
    """Trim evidence string and clean up for display."""
    if not evidence:
        return "(no evidence captured)"
    clean = evidence.replace("\n", " ").strip()
    if len(clean) > max_len:
        return clean[:max_len] + "..."
    return clean


# Registry
_POC_GENERATORS = {
    "sqli": _sqli_poc,
    "sql_injection": _sqli_poc,
    "xss": _xss_poc,
    "cross_site_scripting": _xss_poc,
    "rce": _rce_poc,
    "command_injection": _rce_poc,
    "lfi": _lfi_poc,
    "local_file_inclusion": _lfi_poc,
    "path_traversal": _lfi_poc,
    "ssrf": _ssrf_poc,
    "idor": _idor_poc,
    "jwt": _jwt_poc,
    "csrf": _csrf_poc,
    "open_redirect": _open_redirect_poc,
    "smuggling": _smuggling_poc,
    "http_smuggling": _smuggling_poc,
    "bac": _bac_poc,
    "broken_access_control": _bac_poc,
}


__all__ = ["generate_poc", "enrich_findings_with_poc"]
