"""
V-8 Information Disclosure Scanner.

Detects:
- Debug/status endpoints leaking sensitive data
- Environment variable exposure
- Stack trace / error message leaks
- API key / secret exposure in responses
- Server configuration leaks
- Source code exposure
"""

import logging
import re
from typing import List

from src.core.scanner_base import BaseScanner, Vulnerability, Severity

logger = logging.getLogger(__name__)


class InfoDisclosureScanner(BaseScanner):
    """Scans for information disclosure vulnerabilities."""

    # Endpoints commonly leaking info
    PROBE_PATHS = [
        "/api/debug", "/debug", "/api/env", "/env",
        "/api/config", "/config", "/api/status", "/status",
        "/api/info", "/info", "/api/health", "/health",
        "/api/version", "/version", "/actuator", "/actuator/env",
        "/actuator/health", "/actuator/info", "/actuator/configprops",
        "/trace", "/api/trace", "/.env", "/phpinfo.php",
        "/server-status", "/server-info",
        "/api/v1/debug", "/api/v2/debug",
        "/api/test", "/test",
    ]

    # Patterns indicating sensitive data in responses
    SENSITIVE_PATTERNS = [
        # Environment variables
        (r'"(?:PATH|HOME|USER|SHELL|LANG|PWD|HOSTNAME|LOGNAME)"', "ENV_VARIABLES_EXPOSED", Severity.HIGH),
        (r'"(?:AWS_SECRET|AWS_ACCESS|AZURE_|GCP_|GOOGLE_)[^"]*"', "CLOUD_CREDENTIALS_EXPOSED", Severity.CRITICAL),
        (r'"(?:DATABASE_URL|DB_PASSWORD|DB_HOST|REDIS_URL)"', "DATABASE_CREDENTIALS_EXPOSED", Severity.CRITICAL),
        (r'"(?:SECRET_KEY|JWT_SECRET|API_KEY|PRIVATE_KEY)"', "SECRET_KEYS_EXPOSED", Severity.CRITICAL),

        # API keys and tokens
        (r'(?:sk_live_|sk_test_|pk_live_|pk_test_)[a-zA-Z0-9]{10,}', "STRIPE_KEY_EXPOSED", Severity.CRITICAL),
        (r'(?:AKIA|ASIA)[A-Z0-9]{16}', "AWS_ACCESS_KEY_EXPOSED", Severity.CRITICAL),
        (r'(?:ghp_|gho_|ghu_|ghs_|ghr_)[a-zA-Z0-9]{36}', "GITHUB_TOKEN_EXPOSED", Severity.CRITICAL),

        # Debug/config data
        (r'"debug_mode"\s*:\s*true', "DEBUG_MODE_ENABLED", Severity.MEDIUM),
        (r'"secret_key"\s*:', "SECRET_KEY_IN_RESPONSE", Severity.HIGH),
        (r'"environment"\s*:\s*\{', "FULL_ENV_DUMP", Severity.CRITICAL),
        (r'"database"\s*:', "DATABASE_CONFIG_EXPOSED", Severity.HIGH),

        # Stack traces
        (r'Traceback \(most recent call last\)', "PYTHON_STACK_TRACE", Severity.MEDIUM),
        (r'at\s+\w+\.\w+\([\w.]+:\d+\)', "JAVA_STACK_TRACE", Severity.MEDIUM),
        (r'Fatal error:.*in\s+/\w+', "PHP_FATAL_ERROR", Severity.MEDIUM),
        (r'<b>Warning</b>:.*in <b>/\w+', "PHP_WARNING", Severity.MEDIUM),

        # Source code exposure
        (r'(?:app\.secret_key|SECRET_KEY)\s*=\s*["\']', "SOURCE_CODE_SECRET", Severity.CRITICAL),
        (r'(?:password|passwd)\s*=\s*["\'][^"\']{3,}', "HARDCODED_PASSWORD", Severity.HIGH),

        # Server internals
        (r'(?:DocumentRoot|ServerRoot|ErrorLog)\s+/', "APACHE_CONFIG_EXPOSED", Severity.MEDIUM),
        (r'"(?:version|app_version)"\s*:\s*"[^"]+"', "VERSION_INFO_EXPOSED", Severity.LOW),
    ]

    async def scan(self, target: str) -> List[Vulnerability]:
        vulnerabilities = []

        # Strategy 1: Check the target URL itself for info leaks
        vulns = await self._check_url(target)
        vulnerabilities.extend(vulns)

        # Strategy 2: Probe common debug/info endpoints ONCE per origin
        from urllib.parse import urlparse
        parsed = urlparse(target)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        if not hasattr(self, "_probed_origins"):
            self._probed_origins = set()
        if base_url not in self._probed_origins:
            self._probed_origins.add(base_url)
            for path in self.PROBE_PATHS:
                probe_url = f"{base_url}{path}"
                vulns = await self._check_url(probe_url)
                vulnerabilities.extend(vulns)

        return vulnerabilities

    async def _check_url(self, url: str) -> List[Vulnerability]:
        """Check a URL for information disclosure patterns."""
        vulns = []

        try:
            resp = await self.client.get(url, vuln_type="generic")
            if not resp or resp.status_code == 404 or not resp.text:
                return vulns

            body = resp.text
            content_type = resp.headers.get("content-type", "").lower() if resp.headers else ""

            found_issues = []

            for pattern, label, severity in self.SENSITIVE_PATTERNS:
                matches = re.findall(pattern, body, re.I)
                if matches:
                    found_issues.append((label, severity, matches[:3]))

            if not found_issues:
                return vulns

            # Determine overall severity (highest found)
            max_severity = max(found_issues, key=lambda x: self._severity_rank(x[1]))[1]

            labels = [f[0] for f in found_issues]
            match_samples = []
            for label, sev, matches in found_issues:
                for m in matches[:2]:
                    sample = m[:80] if isinstance(m, str) else str(m)[:80]
                    match_samples.append(f"  [{label}] {sample}")

            evidence = (
                f"Information disclosure at {url}\n"
                f"Issues found: {', '.join(labels)}\n"
                f"Samples:\n" + "\n".join(match_samples[:10])
            )

            vuln = Vulnerability(
                vuln_type="Information Disclosure",
                url=url,
                severity=max_severity,
                confidence=0.9,
                description=f"Sensitive data exposed: {', '.join(labels[:5])}",
                evidence=evidence,
                param="",
                payload="",
                extra_data={
                    "issues": labels,
                    "content_type": content_type,
                    "response_length": len(body),
                }
            )
            vulns.append(vuln)
            self.report_finding(vuln)

        except Exception as e:
            logger.debug(f"[InfoDisclosure] Check failed for {url}: {e}")

        return vulns

    @staticmethod
    def _severity_rank(severity: Severity) -> int:
        return {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1, Severity.INFO: 0}.get(severity, 0)
