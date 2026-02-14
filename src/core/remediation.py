"""
V-8 Remediation Knowledge Base — Auto-attaches fix recommendations to findings.

Each vulnerability type has:
- A concise description
- CWE ID mapping
- OWASP Top 10 mapping
- Prioritized remediation steps
- Code example showing the fix
- References
"""

import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# ============================================================================
# Knowledge Base
# ============================================================================

REMEDIATION_DB: Dict[str, Dict[str, Any]] = {
    "sqli": {
        "title": "SQL Injection",
        "cwe": "CWE-89",
        "owasp": "A03:2021 — Injection",
        "risk": "Attackers can read, modify, or delete the entire database. May escalate to OS command execution via xp_cmdshell (MSSQL) or LOAD_FILE (MySQL).",
        "remediation": [
            "Use parameterized queries (prepared statements) for ALL database interactions",
            "Use an ORM (SQLAlchemy, Hibernate, ActiveRecord) — avoid raw SQL",
            "Implement least-privilege database accounts (read-only where possible)",
            "Validate and sanitize input on the server side (type, length, format)",
            "Deploy a Web Application Firewall as defense-in-depth",
        ],
        "code_example": {
            "language": "python",
            "bad": 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',
            "good": 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
        },
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/89.html",
        ],
    },

    "xss": {
        "title": "Cross-Site Scripting (XSS)",
        "cwe": "CWE-79",
        "owasp": "A03:2021 — Injection",
        "risk": "Attackers can steal session tokens, deface pages, redirect users, or execute actions as the victim. Stored XSS affects all users who view the poisoned content.",
        "remediation": [
            "Encode output in the correct context (HTML, JavaScript, URL, CSS)",
            "Implement Content-Security-Policy headers (nonce-based or strict-dynamic)",
            "Set HttpOnly and Secure flags on session cookies",
            "Use a templating engine with auto-escaping (Jinja2, React JSX)",
            "Sanitize rich-text input with a library like DOMPurify",
        ],
        "code_example": {
            "language": "javascript",
            "bad": 'element.innerHTML = userInput;',
            "good": 'element.textContent = userInput; // or use DOMPurify.sanitize()',
        },
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/79.html",
        ],
    },

    "rce": {
        "title": "Remote Code Execution",
        "cwe": "CWE-78",
        "owasp": "A03:2021 — Injection",
        "risk": "Full server compromise. Attacker can execute arbitrary OS commands — install backdoors, exfiltrate data, pivot to internal network, deploy ransomware.",
        "remediation": [
            "NEVER pass user input to system commands (os.system, subprocess, exec)",
            "Use language-native APIs instead of shell commands",
            "If shell execution is unavoidable, use strict allowlists for allowed commands",
            "Run application with minimum OS privileges (non-root, sandboxed)",
            "Implement network egress filtering to limit post-exploitation impact",
        ],
        "code_example": {
            "language": "python",
            "bad": 'os.system(f"ping {user_input}")',
            "good": 'subprocess.run(["ping", "-c", "1", validated_ip], capture_output=True)',
        },
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/78.html",
        ],
    },

    "lfi": {
        "title": "Local File Inclusion / Path Traversal",
        "cwe": "CWE-22",
        "owasp": "A01:2021 — Broken Access Control",
        "risk": "Read arbitrary files from the server: source code, /etc/passwd, database configs, private keys. May escalate to RCE via log poisoning or PHP wrappers.",
        "remediation": [
            "Never use user input directly in file paths",
            "Use an allowlist of permitted file names/IDs (map input to files server-side)",
            "Canonicalize paths and verify they stay within the intended directory",
            "Run the application in a chroot/container to limit filesystem access",
            "Remove unnecessary sensitive files from the web server",
        ],
        "code_example": {
            "language": "python",
            "bad": 'open(f"/app/templates/{user_input}")',
            "good": 'allowed = {"home": "home.html", "about": "about.html"}\nopen(f"/app/templates/{allowed[user_input]}")',
        },
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/File_Inclusion_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/22.html",
        ],
    },

    "ssrf": {
        "title": "Server-Side Request Forgery (SSRF)",
        "cwe": "CWE-918",
        "owasp": "A10:2021 — Server-Side Request Forgery",
        "risk": "Attacker uses the server to access internal services (metadata endpoints, admin panels, databases), bypass firewalls, and scan the internal network.",
        "remediation": [
            "Implement a strict allowlist of permitted domains/IPs for outbound requests",
            "Block requests to private/internal IP ranges (10.x, 172.16-31.x, 169.254.x)",
            "Disable HTTP redirects in server-side HTTP clients",
            "Use network segmentation to limit what the application server can reach",
            "Block access to cloud metadata endpoints (169.254.169.254)",
        ],
        "code_example": {
            "language": "python",
            "bad": 'requests.get(user_provided_url)',
            "good": 'if is_allowed_domain(parsed_url.hostname):\n    requests.get(url, allow_redirects=False)',
        },
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/918.html",
        ],
    },

    "idor": {
        "title": "Insecure Direct Object Reference (IDOR)",
        "cwe": "CWE-639",
        "owasp": "A01:2021 — Broken Access Control",
        "risk": "Attacker accesses or modifies other users' data by manipulating object identifiers (user IDs, file names, order numbers).",
        "remediation": [
            "Implement server-side authorization checks on EVERY data access",
            "Use indirect references (UUIDs, random tokens) instead of sequential IDs",
            "Verify the requesting user owns/has access to the requested resource",
            "Log and alert on authorization failures for anomaly detection",
            "Use framework-level authorization middleware (e.g., Django permissions)",
        ],
        "code_example": {
            "language": "python",
            "bad": 'order = Order.objects.get(id=request.GET["order_id"])',
            "good": 'order = Order.objects.get(id=request.GET["order_id"], user=request.user)',
        },
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/639.html",
        ],
    },

    "jwt": {
        "title": "JWT Security Weakness",
        "cwe": "CWE-347",
        "owasp": "A07:2021 — Identification and Authentication Failures",
        "risk": "Weak JWT implementation (alg:none, weak secret, algorithm confusion) allows forging tokens to impersonate any user including admins.",
        "remediation": [
            "Enforce the expected algorithm server-side — NEVER trust the token's alg header",
            "Use asymmetric algorithms (RS256, ES256) for production",
            "Use strong, random secrets (min 256 bits for HMAC)",
            "Implement short token expiry (15-30 min) with refresh token rotation",
            "Validate all claims: iss, aud, exp, nbf, iat",
        ],
        "code_example": {
            "language": "python",
            "bad": 'jwt.decode(token, key, algorithms=jwt.get_unverified_header(token)["alg"])',
            "good": 'jwt.decode(token, key, algorithms=["RS256"])',
        },
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/347.html",
        ],
    },

    "csrf": {
        "title": "Cross-Site Request Forgery (CSRF)",
        "cwe": "CWE-352",
        "owasp": "A01:2021 — Broken Access Control",
        "risk": "Attacker tricks authenticated user into executing unwanted actions (password change, fund transfer, data deletion) via crafted requests.",
        "remediation": [
            "Implement anti-CSRF tokens (synchronizer token pattern)",
            "Set SameSite=Strict or SameSite=Lax on session cookies",
            "Verify the Origin/Referer header on state-changing requests",
            "Use framework-built-in CSRF protection (Django, Rails, Spring)",
            "Require re-authentication for sensitive operations",
        ],
        "code_example": {
            "language": "html",
            "bad": '<form action="/transfer" method="POST">\n  <input name="amount" value="1000">\n</form>',
            "good": '<form action="/transfer" method="POST">\n  <input type="hidden" name="csrf_token" value="{{ csrf_token }}">\n  <input name="amount" value="1000">\n</form>',
        },
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/352.html",
        ],
    },

    "open_redirect": {
        "title": "Open Redirect",
        "cwe": "CWE-601",
        "owasp": "A01:2021 — Broken Access Control",
        "risk": "Used in phishing attacks to steal credentials via trusted domain redirects. Can steal OAuth tokens when in auth flows.",
        "remediation": [
            "Maintain a server-side allowlist of permitted redirect destinations",
            "Use relative URLs instead of absolute redirects",
            "Never pass full URLs as redirect parameters",
            "Validate redirect targets against the same origin",
            "Show a warning page before redirecting to external domains",
        ],
        "code_example": {
            "language": "python",
            "bad": 'return redirect(request.args["next"])',
            "good": 'target = request.args["next"]\nif url_is_safe(target, allowed_hosts):\n    return redirect(target)',
        },
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/601.html",
        ],
    },

    "bac": {
        "title": "Broken Access Control",
        "cwe": "CWE-284",
        "owasp": "A01:2021 — Broken Access Control",
        "risk": "Unauthorized access to admin functions, other users' data, or restricted API endpoints. The #1 most common web vulnerability class.",
        "remediation": [
            "Implement RBAC or ABAC at the middleware/decorator level",
            "Deny by default — explicitly grant access rather than restrict",
            "Enforce authorization on every endpoint, not just the UI",
            "Log all authorization failures for monitoring",
            "Conduct regular access control reviews and penetration tests",
        ],
        "code_example": {
            "language": "python",
            "bad": '@app.route("/admin/users")\ndef admin_users():\n    return get_all_users()',
            "good": '@app.route("/admin/users")\n@require_role("admin")\ndef admin_users():\n    return get_all_users()',
        },
        "references": [
            "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
            "https://cwe.mitre.org/data/definitions/284.html",
        ],
    },

    "smuggling": {
        "title": "HTTP Request Smuggling",
        "cwe": "CWE-444",
        "owasp": "A05:2021 — Security Misconfiguration",
        "risk": "Bypass security controls, hijack other users' requests, poison web caches, and perform unauthorized actions via desynchronized HTTP parsing.",
        "remediation": [
            "Use HTTP/2 end-to-end (eliminates CL/TE ambiguity)",
            "Normalize HTTP parsing between front-end and back-end servers",
            "Reject ambiguous requests (both Content-Length and Transfer-Encoding)",
            "Disable HTTP connection reuse in reverse proxy if possible",
            "Keep all proxy/server software up to date",
        ],
        "code_example": {
            "language": "nginx",
            "bad": 'proxy_http_version 1.1;  # allows connection reuse',
            "good": 'proxy_http_version 1.1;\nproxy_set_header Connection "";  # disable keep-alive to backend',
        },
        "references": [
            "https://portswigger.net/web-security/request-smuggling",
            "https://cwe.mitre.org/data/definitions/444.html",
        ],
    },
}

# Type aliases for normalization
_TYPE_ALIASES = {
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


def get_remediation(vuln_type: str) -> Optional[Dict[str, Any]]:
    """
    Look up remediation info for a vulnerability type.

    Args:
        vuln_type: Vulnerability type string (e.g. 'sqli', 'xss', 'SQL_INJECTION')

    Returns:
        Dict with title, cwe, owasp, risk, remediation, code_example, references
    """
    normalized = vuln_type.lower().replace(" ", "_").replace("-", "_")
    normalized = _TYPE_ALIASES.get(normalized, normalized)
    return REMEDIATION_DB.get(normalized)


def enrich_finding_with_remediation(finding: Dict[str, Any]) -> Dict[str, Any]:
    """
    Add remediation data to a finding dict in-place.

    Adds 'cwe', 'owasp', 'risk_description', 'remediation_steps',
    'code_example', and 'references' keys.
    """
    info = get_remediation(finding.get("type", ""))
    if info:
        finding["cwe"] = info["cwe"]
        finding["owasp"] = info["owasp"]
        finding["risk_description"] = info["risk"]
        finding["remediation_steps"] = info["remediation"]
        finding["code_example"] = info.get("code_example")
        finding["references"] = info.get("references", [])
    return finding


def enrich_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Enrich all findings with remediation data."""
    for f in findings:
        enrich_finding_with_remediation(f)
    return findings


__all__ = ["get_remediation", "enrich_finding_with_remediation", "enrich_findings", "REMEDIATION_DB"]
