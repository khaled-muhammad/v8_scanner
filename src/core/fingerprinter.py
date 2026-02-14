"""
V-8 Target Fingerprinter — Technology stack detection before scanning.

Probes the target to identify:
- Web server (nginx, Apache, IIS, etc.)
- Backend framework (Django, Rails, Express, Spring, Laravel, etc.)
- Frontend framework (React, Angular, Vue, etc.)
- CMS (WordPress, Drupal, Joomla, etc.)
- WAF presence and type
- Security headers posture
- API type (REST, GraphQL, gRPC)

Results are used to prioritize scanners and select context-aware payloads.
"""

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


@dataclass
class FingerprintResult:
    """Target technology fingerprint."""
    web_server: Optional[str] = None
    backend_frameworks: List[str] = field(default_factory=list)
    frontend_frameworks: List[str] = field(default_factory=list)
    cms: Optional[str] = None
    programming_language: Optional[str] = None
    waf_detected: bool = False
    waf_name: Optional[str] = None
    api_type: Optional[str] = None  # rest, graphql, soap
    security_headers: Dict[str, str] = field(default_factory=dict)
    missing_security_headers: List[str] = field(default_factory=list)
    cookies_info: List[Dict[str, Any]] = field(default_factory=list)
    technologies: Set[str] = field(default_factory=set)
    confidence: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "web_server": self.web_server,
            "backend_frameworks": self.backend_frameworks,
            "frontend_frameworks": self.frontend_frameworks,
            "cms": self.cms,
            "programming_language": self.programming_language,
            "waf_detected": self.waf_detected,
            "waf_name": self.waf_name,
            "api_type": self.api_type,
            "security_headers": self.security_headers,
            "missing_security_headers": self.missing_security_headers,
            "cookies_info": self.cookies_info,
            "technologies": list(self.technologies),
            "confidence": self.confidence,
        }

    def get_priority_scanners(self) -> List[str]:
        """Suggest scanner priority based on fingerprint."""
        priority = []

        # Always include these
        priority.extend(["sqli", "xss", "rce"])

        # Framework-specific priorities
        if self.programming_language in ("php", "python", "ruby"):
            priority.insert(0, "lfi")  # Path traversal more common
        if self.api_type in ("rest", "graphql"):
            priority.insert(0, "idor")
            priority.insert(1, "jwt")
        if self.cms == "wordpress":
            priority.insert(0, "sqli")
            priority.insert(1, "lfi")
        if any("express" in f.lower() or "node" in f.lower() for f in self.backend_frameworks):
            priority.insert(0, "ssrf")
        if any("spring" in f.lower() or "java" in f.lower() for f in self.backend_frameworks):
            priority.insert(0, "rce")  # Deserialization attacks

        # Deduplicate while preserving order
        seen = set()
        result = []
        for s in priority:
            if s not in seen:
                seen.add(s)
                result.append(s)
        return result


# ============================================================================
# Detection Signatures
# ============================================================================

SERVER_SIGNATURES = {
    "nginx": "nginx",
    "apache": "apache",
    "iis": "microsoft-iis",
    "lighttpd": "lighttpd",
    "caddy": "caddy",
    "litespeed": "litespeed",
    "cloudflare": "cloudflare",
    "gunicorn": "gunicorn",
    "uvicorn": "uvicorn",
}

WAF_SIGNATURES = {
    "cloudflare": ["cf-ray", "cf-cache-status", "__cfduid", "cloudflare"],
    "akamai": ["akamai", "x-akamai"],
    "aws_waf": ["x-amzn-requestid", "x-amz-cf-id", "awselb"],
    "imperva": ["x-cdn", "incap_ses", "visid_incap"],
    "sucuri": ["x-sucuri", "sucuri"],
    "f5_bigip": ["bigip", "f5", "x-wa-info"],
    "barracuda": ["barra_counter_session"],
    "fortinet": ["fortigate", "fortiwafs"],
    "modsecurity": ["mod_security", "modsecurity"],
    "wordfence": ["wordfence"],
}

FRAMEWORK_SIGNATURES = {
    # Backend
    "django": {"headers": ["x-frame-options"], "cookies": ["csrftoken", "sessionid"], "body": ["csrfmiddlewaretoken"]},
    "rails": {"headers": ["x-powered-by: phusion"], "cookies": ["_session_id"], "body": ["authenticity_token", "rails"]},
    "laravel": {"headers": ["x-powered-by: php"], "cookies": ["laravel_session", "XSRF-TOKEN"], "body": ["laravel"]},
    "express": {"headers": ["x-powered-by: express"], "cookies": ["connect.sid"], "body": []},
    "spring": {"headers": ["x-application-context"], "cookies": ["JSESSIONID"], "body": ["whitelabel error"]},
    "flask": {"headers": [], "cookies": ["session"], "body": ["werkzeug"]},
    "fastapi": {"headers": [], "cookies": [], "body": ["fastapi", '"detail"']},
    "asp.net": {"headers": ["x-aspnet-version", "x-powered-by: asp.net"], "cookies": ["asp.net_sessionid", ".aspxauth"], "body": ["__viewstate"]},
    "wordpress": {"headers": [], "cookies": ["wordpress_logged_in"], "body": ["wp-content", "wp-includes", "wp-json"]},
    "drupal": {"headers": ["x-drupal-cache", "x-generator: drupal"], "cookies": [], "body": ["drupal", "sites/default"]},
    "joomla": {"headers": [], "cookies": [], "body": ["/components/", "/modules/", "joomla"]},
    "nextjs": {"headers": ["x-powered-by: next.js"], "cookies": ["__next"], "body": ["_next/static", "__NEXT_DATA__"]},
}

FRONTEND_SIGNATURES = {
    "react": ["react", "reactdom", "_reactRootContainer", "__REACT_DEVTOOLS"],
    "angular": ["ng-version", "ng-app", "angular", "[ngIf]", "[(ngModel)]"],
    "vue": ["vue", "__vue__", "v-if", "v-for", "v-bind", "vue.js"],
    "svelte": ["svelte", "__svelte"],
    "jquery": ["jquery"],
}

LANGUAGE_INDICATORS = {
    "php": [".php", "x-powered-by: php", "phpsessid"],
    "python": ["x-powered-by: python", "werkzeug", "gunicorn", "uvicorn", "django", "flask"],
    "java": ["jsessionid", "x-powered-by: servlet", "spring", "tomcat"],
    "ruby": ["x-powered-by: phusion", "rack", "_session_id"],
    "node": ["x-powered-by: express", "connect.sid", "node"],
    "asp": ["x-aspnet-version", "x-powered-by: asp.net", "asp.net_sessionid"],
}

SECURITY_HEADERS_CHECKLIST = [
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "strict-transport-security",
    "x-xss-protection",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
]


async def fingerprint_target(client, target_url: str) -> FingerprintResult:
    """
    Probe the target and build a technology fingerprint.

    Args:
        client: HTTP client (httpx.AsyncClient or SmartClient)
        target_url: Target URL to fingerprint

    Returns:
        FingerprintResult with detected technologies
    """
    result = FingerprintResult()
    signals = 0
    total_checks = 0

    try:
        resp = await client.get(target_url)
        if not resp:
            return result

        headers = {k.lower(): v.lower() for k, v in resp.headers.items()}
        body = resp.text[:50000].lower() if resp.text else ""
        cookies_raw = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else [resp.headers.get("set-cookie", "")]
        cookie_names = set()
        for c in cookies_raw:
            if c:
                name = c.split("=")[0].strip().lower()
                if name:
                    cookie_names.add(name)

                # Check cookie security
                c_lower = c.lower()
                result.cookies_info.append({
                    "name": name,
                    "httponly": "httponly" in c_lower,
                    "secure": "secure" in c_lower,
                    "samesite": "samesite" in c_lower,
                })

        combined = " ".join(headers.values()) + " " + " ".join(cookie_names)

        # --- Web Server ---
        server = headers.get("server", "")
        for name, sig in SERVER_SIGNATURES.items():
            total_checks += 1
            if sig in server or sig in combined:
                result.web_server = name
                result.technologies.add(name)
                signals += 1
                break

        # --- WAF Detection ---
        for waf_name, sigs in WAF_SIGNATURES.items():
            total_checks += 1
            if any(s in combined or s in body for s in sigs):
                result.waf_detected = True
                result.waf_name = waf_name
                result.technologies.add(f"waf:{waf_name}")
                signals += 1
                break

        # --- Backend Frameworks ---
        for fw_name, fw_sigs in FRAMEWORK_SIGNATURES.items():
            total_checks += 1
            matched = False
            for h in fw_sigs.get("headers", []):
                if h.lower() in combined:
                    matched = True
                    break
            if not matched:
                for c in fw_sigs.get("cookies", []):
                    if c.lower() in cookie_names:
                        matched = True
                        break
            if not matched:
                for b in fw_sigs.get("body", []):
                    if b.lower() in body:
                        matched = True
                        break
            if matched:
                # Categorize as CMS or framework
                if fw_name in ("wordpress", "drupal", "joomla"):
                    result.cms = fw_name
                else:
                    result.backend_frameworks.append(fw_name)
                result.technologies.add(fw_name)
                signals += 1

        # --- Frontend Frameworks ---
        for fw_name, sigs in FRONTEND_SIGNATURES.items():
            total_checks += 1
            if any(s.lower() in body for s in sigs):
                result.frontend_frameworks.append(fw_name)
                result.technologies.add(fw_name)
                signals += 1

        # --- Programming Language ---
        for lang, indicators in LANGUAGE_INDICATORS.items():
            total_checks += 1
            if any(ind.lower() in combined or ind.lower() in body for ind in indicators):
                result.programming_language = lang
                result.technologies.add(lang)
                signals += 1
                break

        # --- API Type Detection ---
        total_checks += 1
        if "/graphql" in body or "graphql" in str(resp.url):
            result.api_type = "graphql"
            result.technologies.add("graphql")
            signals += 1
        elif "application/json" in headers.get("content-type", ""):
            result.api_type = "rest"
            result.technologies.add("rest_api")
            signals += 1
        elif "text/xml" in headers.get("content-type", "") or "soap" in body:
            result.api_type = "soap"
            result.technologies.add("soap")
            signals += 1

        # --- Security Headers Audit ---
        for sh in SECURITY_HEADERS_CHECKLIST:
            if sh in headers:
                result.security_headers[sh] = headers[sh]
            else:
                result.missing_security_headers.append(sh)

        # --- Confidence Score ---
        result.confidence = min(1.0, signals / max(1, total_checks) * 5)

    except Exception as e:
        logger.warning(f"[Fingerprinter] Error probing {target_url}: {e}")

    logger.info(
        f"[Fingerprinter] {target_url} -> "
        f"server={result.web_server}, "
        f"backend={result.backend_frameworks}, "
        f"cms={result.cms}, "
        f"lang={result.programming_language}, "
        f"waf={result.waf_name}, "
        f"techs={len(result.technologies)}"
    )
    return result


__all__ = ["fingerprint_target", "FingerprintResult"]
