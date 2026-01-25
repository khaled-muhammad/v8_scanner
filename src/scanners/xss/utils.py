"""
XSS utility functions module.
Contains helper functions for XSS scanning and analysis.
"""

import logging
import random
import re
import string
import urllib.parse

logger = logging.getLogger(__name__)


def generate_unique_probe_string():
    """
    Generate a unique string for probing reflections.

    Returns:
        str: A unique string with a recognizable prefix and random suffix
    """
    prefix = "v7scan_"
    suffix = "".join(random.choices(string.ascii_letters + string.digits, k=10))
    return prefix + suffix


def encode_payload(payload, encoding_type):
    """
    Encode a payload using various encoding methods.

    Args:
        payload: The payload string to encode
        encoding_type: The type of encoding to apply

    Returns:
        str: The encoded payload
    """
    if encoding_type == "url":
        return urllib.parse.quote(payload)
    elif encoding_type == "double_url":
        return urllib.parse.quote(urllib.parse.quote(payload))
    elif encoding_type == "html":
        return payload.replace("<", "&lt;").replace(">", "&gt;")
    elif encoding_type == "js_escape":
        return payload.replace("'", "\\'").replace('"', '\\"')
    elif encoding_type == "hex":
        return "".join(f"%{ord(c):02x}" for c in payload)
    elif encoding_type == "unicode":
        return "".join(f"\\u{ord(c):04x}" for c in payload)
    else:
        # No encoding
        return payload


def get_all_encodings(payload):
    """
    Get a payload encoded using all supported encoding methods.

    Args:
        payload: The original payload

    Returns:
        dict: Dictionary mapping encoding names to encoded payloads
    """
    encodings = {
        "none": payload,
        "url": encode_payload(payload, "url"),
        "double_url": encode_payload(payload, "double_url"),
        "html": encode_payload(payload, "html"),
        "js_escape": encode_payload(payload, "js_escape"),
        "hex": encode_payload(payload, "hex"),
        "unicode": encode_payload(payload, "unicode"),
    }
    return encodings


def find_reflection_points(response_text, probe_string):
    """
    Find reflection points of a probe string in an HTTP response.

    Args:
        response_text: The HTTP response body text
        probe_string: The string to look for in the response

    Returns:
        list: List of dictionaries with details about each reflection point
    """
    reflection_points = []

    # Find all occurrences of the probe string
    for match in re.finditer(re.escape(probe_string), response_text):
        start_pos = match.start()
        end_pos = match.end()

        # Extract context around the reflection point
        context_before = response_text[max(0, start_pos - 50) : start_pos]
        context_after = response_text[end_pos : end_pos + 50]

        # Determine HTML context
        if re.search(r"<script[^>]*>.*$", context_before, re.DOTALL):
            context_type = "js"
        elif re.search(r"<style[^>]*>.*$", context_before, re.DOTALL):
            context_type = "css"
        elif re.search(r'<[^>]*\s+[a-zA-Z-]+=([\'"]?)$', context_before):
            # Check if inside attribute value
            if context_before[-1] in ['"', "'"]:
                context_type = "attr_quoted"
            else:
                context_type = "attr_unquoted"
        elif re.search(r"<!--.*$", context_before, re.DOTALL):
            context_type = "comment"
        else:
            context_type = "html"

        reflection_points.append(
            {
                "position": start_pos,
                "context_type": context_type,
                "context_before": context_before,
                "context_after": context_after,
            }
        )

    return reflection_points


def evaluate_payload_effectiveness(payload, context_type):
    """
    Evaluate how effective a payload is likely to be in a given context.

    Args:
        payload: The XSS payload to evaluate
        context_type: The context where the payload would be injected

    Returns:
        float: Score between 0-1 indicating effectiveness
    """
    score = 0.0

    # Basic scoring based on payload characteristics
    if "<script>" in payload.lower() and context_type == "html":
        score += 0.8
    elif "onerror=" in payload.lower() and context_type == "html":
        score += 0.7
    elif "javascript:" in payload.lower() and context_type == "attr_quoted":
        score += 0.6
    elif (
        payload.startswith('"')
        and payload.endswith('"')
        and context_type == "attr_unquoted"
    ):
        score += 0.9
    elif "-->" in payload and context_type == "comment":
        score += 0.9
    elif ";" in payload and context_type == "js":
        score += 0.8
    else:
        # Default score for other cases
        score += 0.3

    return min(score, 1.0)  # Cap at 1.0
