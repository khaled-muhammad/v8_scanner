"""
Polyglot Payload Registry

Aggregates payloads from all vulnerability-specific folders.

Author: V-8 Security Research Team
"""

from typing import List, Dict

# Import from each vulnerability module
from . import sqli, xss, rce, lfi, ssrf, idor, csrf, jwt, open_redirect, header_injection, bac


# Registry mapping vuln types to their modules
VULN_MODULES = {
    "sqli": sqli,
    "sql_injection": sqli,
    "sql": sqli,
    "xss": xss,
    "cross_site_scripting": xss,
    "rce": rce,
    "command_injection": rce,
    "cmd": rce,
    "lfi": lfi,
    "local_file_inclusion": lfi,
    "path_traversal": lfi,
    "ssrf": ssrf,
    "server_side_request_forgery": ssrf,
    "idor": idor,
    "insecure_direct_object_reference": idor,
    "csrf": csrf,
    "cross_site_request_forgery": csrf,
    "jwt": jwt,
    "json_web_token": jwt,
    "open_redirect": open_redirect,
    "redirect": open_redirect,
    "url_redirect": open_redirect,
    "header_injection": header_injection,
    "http_header_injection": header_injection,
    "crlf": header_injection,
    "bac": bac,
    "broken_access_control": bac,
    "authorization": bac,
}


def get_payloads_for_type(vuln_type: str) -> List[str]:
    """Get all payloads for a vulnerability type."""
    vuln_type = vuln_type.lower()
    module = VULN_MODULES.get(vuln_type)
    
    if module:
        return module.get_all_payloads()
    
    # Generic fallback - mix of SQLi and XSS
    result = sqli.get_all_payloads()[:10]
    result.extend(xss.get_all_payloads()[:10])
    return result


def get_category_payloads(vuln_type: str, category: str) -> List[str]:
    """Get payloads for a specific category within a vulnerability type."""
    vuln_type = vuln_type.lower()
    module = VULN_MODULES.get(vuln_type)
    
    if module:
        return module.get_category(category)
    return []


# Re-export individual modules' PAYLOADS for direct access
SQLI_PAYLOADS = sqli.PAYLOADS
XSS_PAYLOADS = xss.PAYLOADS
RCE_PAYLOADS = rce.PAYLOADS
LFI_PAYLOADS = lfi.PAYLOADS
SSRF_PAYLOADS = ssrf.PAYLOADS
IDOR_PAYLOADS = idor.PAYLOADS
CSRF_PAYLOADS = csrf.PAYLOADS
JWT_PAYLOADS = jwt.PAYLOADS
OPEN_REDIRECT_PAYLOADS = open_redirect.PAYLOADS
HEADER_INJECTION_PAYLOADS = header_injection.PAYLOADS
BAC_PAYLOADS = bac.PAYLOADS


__all__ = [
    'get_payloads_for_type',
    'get_category_payloads',
    'VULN_MODULES',
    'SQLI_PAYLOADS', 'XSS_PAYLOADS', 'RCE_PAYLOADS', 'LFI_PAYLOADS',
    'SSRF_PAYLOADS', 'IDOR_PAYLOADS', 'CSRF_PAYLOADS', 'JWT_PAYLOADS',
    'OPEN_REDIRECT_PAYLOADS', 'HEADER_INJECTION_PAYLOADS', 'BAC_PAYLOADS',
]
