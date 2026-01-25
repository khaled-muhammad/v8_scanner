"""
XSS context analyzer module.
Contains functions to analyze where and how user input is reflected in HTML responses.
"""

import re

from src.utils.context_analyzer import ReflectionContext, detect_reflection_context


def analyze_reflection(response_text, probe_string):
    """
    Analyze where and how a probe string is reflected in an HTTP response.

    Args:
        response_text: The HTTP response body text
        probe_string: The unique probe string to look for

    Returns:
        tuple: (ReflectionContext enum, additional context information)
    """
    # Use the utility function to detect the reflection context
    context = detect_reflection_context(response_text, probe_string)

    # Additional context information
    context_info = {
        "count": response_text.count(probe_string),
        "positions": [
            m.start() for m in re.finditer(re.escape(probe_string), response_text)
        ],
        "encoded": False,
    }

    # Check if input might be encoded
    if probe_string not in response_text:
        # Check common encodings
        html_encoded = probe_string.replace("<", "&lt;").replace(">", "&gt;")
        url_encoded = probe_string.replace(" ", "%20")

        if html_encoded in response_text:
            context_info["encoded"] = "html"
        elif url_encoded in response_text:
            context_info["encoded"] = "url"

    return context, context_info


def analyze_csp_header(csp_header):
    """
    Analyze Content-Security-Policy header to identify potential bypass opportunities.

    Args:
        csp_header: The Content-Security-Policy header value

    Returns:
        dict: Information about CSP weaknesses and bypass opportunities
    """
    csp_info = {
        "has_csp": bool(csp_header),
        "weaknesses": [],
        "bypass_opportunities": [],
    }

    if not csp_header:
        csp_info["weaknesses"].append("No CSP header")
        return csp_info

    csp_low = csp_header.lower()

    # Check for unsafe-inline in script-src
    if "script-src" in csp_low and "unsafe-inline" in csp_low:
        csp_info["weaknesses"].append("unsafe-inline in script-src")
        csp_info["bypass_opportunities"].append("Direct inline script injection")

    # Check for unsafe-eval
    if "unsafe-eval" in csp_low:
        csp_info["weaknesses"].append("unsafe-eval allowed")
        csp_info["bypass_opportunities"].append("eval() based payloads")

    # Check for wildcards
    if "script-src *" in csp_low or "script-src http: https:" in csp_low:
        csp_info["weaknesses"].append("Wildcard sources in script-src")
        csp_info["bypass_opportunities"].append("Script loading from arbitrary domains")

    # Check for data: URLs
    if "data:" in csp_low:
        csp_info["weaknesses"].append("data: URLs allowed")
        csp_info["bypass_opportunities"].append("Data URL based injection")

    return csp_info
