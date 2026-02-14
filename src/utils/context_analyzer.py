"""
Context Analyzer Utilities.

Provides reflection context detection for XSS and other injection scanners.
Detects where user input is reflected in HTML responses and analyzes CSP headers.
"""

import re
import logging
from enum import Enum
from typing import Dict, List, Any

logger = logging.getLogger(__name__)


class ReflectionContext(Enum):
    """Where user input is reflected in the response."""
    HTML_BODY = "html_body"
    HTML_ATTRIBUTE_DOUBLE = "html_attr_double"
    HTML_ATTRIBUTE_SINGLE = "html_attr_single"
    HTML_ATTRIBUTE_UNQUOTED = "html_attr_unquoted"
    JAVASCRIPT_STRING = "js_string"
    JAVASCRIPT_BLOCK = "js_block"
    JAVASCRIPT_TEMPLATE = "js_template"
    URL_CONTEXT = "url"
    CSS_CONTEXT = "css"
    SVG_CONTEXT = "svg"
    HTML_COMMENT = "html_comment"
    NOT_REFLECTED = "not_reflected"
    UNKNOWN = "unknown"


def detect_reflection_context(response_text: str, probe_string: str) -> ReflectionContext:
    """
    Detect where and how a probe string is reflected in an HTTP response.

    Analyzes the surrounding HTML/JS context to determine the injection point type.

    Args:
        response_text: The HTTP response body
        probe_string: The unique probe/canary string to search for

    Returns:
        ReflectionContext indicating the type of context
    """
    if not response_text or not probe_string:
        return ReflectionContext.NOT_REFLECTED

    if probe_string not in response_text:
        return ReflectionContext.NOT_REFLECTED

    idx = response_text.find(probe_string)
    # Look at surrounding context (up to 200 chars before)
    before = response_text[max(0, idx - 200):idx].lower()
    after = response_text[idx + len(probe_string):idx + len(probe_string) + 100].lower()

    # Check if inside HTML comment
    last_comment_open = before.rfind("<!--")
    last_comment_close = before.rfind("-->")
    if last_comment_open > last_comment_close:
        return ReflectionContext.HTML_COMMENT

    # Check if inside <script> block
    last_script_open = before.rfind("<script")
    last_script_close = before.rfind("</script")
    if last_script_open > last_script_close:
        # Inside a <script> tag — determine JS sub-context
        immediate_before = response_text[max(0, idx - 30):idx]

        # Check for template literals
        if '`' in immediate_before and '`' not in immediate_before.split('`')[-1]:
            return ReflectionContext.JAVASCRIPT_TEMPLATE

        # Check for string context
        for quote in ['"', "'"]:
            # Count unescaped quotes before probe
            segment = immediate_before
            escaped = segment.replace(f"\\{quote}", "")
            if escaped.count(quote) % 2 == 1:
                return ReflectionContext.JAVASCRIPT_STRING

        return ReflectionContext.JAVASCRIPT_BLOCK

    # Check if inside <style> block
    last_style_open = before.rfind("<style")
    last_style_close = before.rfind("</style")
    if last_style_open > last_style_close:
        return ReflectionContext.CSS_CONTEXT

    # Check if inside <svg> block
    last_svg_open = before.rfind("<svg")
    last_svg_close = before.rfind("</svg")
    if last_svg_open > last_svg_close:
        return ReflectionContext.SVG_CONTEXT

    # Check if inside an HTML attribute
    # Look for pattern like: attribute="...PROBE or attribute='...PROBE
    attr_double = re.search(r'=\s*"[^"]*$', before)
    attr_single = re.search(r"=\s*'[^']*$", before)
    attr_unquoted = re.search(r'=\s*[^\s"\'>]*$', before)

    if attr_double:
        return ReflectionContext.HTML_ATTRIBUTE_DOUBLE
    if attr_single:
        return ReflectionContext.HTML_ATTRIBUTE_SINGLE
    if attr_unquoted and not before.rstrip().endswith(">"):
        return ReflectionContext.HTML_ATTRIBUTE_UNQUOTED

    # Check if inside a URL context (href, src, action attributes)
    url_attr = re.search(r'(?:href|src|action|formaction|data)\s*=\s*["\']?[^"\']*$', before)
    if url_attr:
        return ReflectionContext.URL_CONTEXT

    # Default: HTML body
    return ReflectionContext.HTML_BODY


def analyze_csp(csp_header: str) -> Dict[str, Any]:
    """
    Analyze Content-Security-Policy header to identify potential bypass opportunities.

    Args:
        csp_header: The Content-Security-Policy header value

    Returns:
        dict with keys: has_csp, weaknesses, bypass_opportunities, directives
    """
    result: Dict[str, Any] = {
        "has_csp": bool(csp_header),
        "weaknesses": [],
        "bypass_opportunities": [],
        "directives": {},
    }

    if not csp_header:
        result["weaknesses"].append("No CSP header present")
        return result

    # Parse directives
    for directive in csp_header.split(";"):
        directive = directive.strip()
        if not directive:
            continue
        parts = directive.split()
        if parts:
            name = parts[0].lower()
            values = [v.lower() for v in parts[1:]]
            result["directives"][name] = values

    csp_low = csp_header.lower()

    # Check for unsafe-inline
    if "'unsafe-inline'" in csp_low:
        if "script-src" in csp_low:
            result["weaknesses"].append("unsafe-inline in script-src")
            result["bypass_opportunities"].append("Direct inline script injection")
        if "style-src" in csp_low:
            result["weaknesses"].append("unsafe-inline in style-src")

    # Check for unsafe-eval
    if "'unsafe-eval'" in csp_low:
        result["weaknesses"].append("unsafe-eval allowed")
        result["bypass_opportunities"].append("eval()-based payloads")

    # Check for wildcards in script-src
    script_src = result["directives"].get("script-src", [])
    if "*" in script_src:
        result["weaknesses"].append("Wildcard in script-src")
        result["bypass_opportunities"].append("Load scripts from any domain")
    if "http:" in script_src or "https:" in script_src:
        result["weaknesses"].append("Broad scheme source in script-src")
        result["bypass_opportunities"].append("Load scripts from any HTTPS domain")

    # Check for data: URIs
    if "data:" in csp_low:
        result["weaknesses"].append("data: URIs allowed")
        result["bypass_opportunities"].append("Data URI-based injection")

    # Check for blob: URIs
    if "blob:" in csp_low:
        result["weaknesses"].append("blob: URIs allowed")
        result["bypass_opportunities"].append("Blob URL-based injection")

    # Check for missing directives
    if "default-src" not in result["directives"] and "script-src" not in result["directives"]:
        result["weaknesses"].append("No script-src or default-src directive")
        result["bypass_opportunities"].append("No script restrictions")

    if "object-src" not in result["directives"] and "default-src" not in result["directives"]:
        result["weaknesses"].append("No object-src restriction")
        result["bypass_opportunities"].append("Plugin-based injection (Flash, Java)")

    if "base-uri" not in result["directives"]:
        result["weaknesses"].append("No base-uri restriction")
        result["bypass_opportunities"].append("Base tag injection for relative URL hijacking")

    return result


__all__ = ["ReflectionContext", "detect_reflection_context", "analyze_csp"]
