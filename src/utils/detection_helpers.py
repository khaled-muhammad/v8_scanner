import html
from typing import Any, Dict, Optional
from urllib.parse import quote, quote_plus

import httpx


async def capture_baseline(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    params: Optional[Dict[str, Any]] = None,
    data: Optional[Dict[str, Any]] = None,
    json_data: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Captures a baseline response for a given request."""
    try:
        if method.upper() == "GET":
            resp = await client.get(url, params=params, headers=headers)
        elif method.upper() == "POST":
            resp = await client.post(
                url, params=params, data=data, json=json_data, headers=headers
            )
        else:
            return {"error": f"Unsupported method: {method}"}

        return {
            "status": resp.status_code,
            "len": len(resp.text),
            "body_hash": hash(resp.text),
            "headers": dict(resp.headers),
        }
    except httpx.RequestError as e:
        return {"error": f"Request failed: {e}"}
    except Exception as e:
        return {"error": f"An unexpected error occurred: {e}"}


def is_significant_change(
    baseline: Dict[str, Any],
    new_response: Dict[str, Any],
    len_threshold: int = 20,
    check_headers: bool = False,
) -> bool:
    """
    Compares a new response against a baseline to see if a significant change occurred.
    A significant change can be a different status code, a notable change in content length,
    or a different response body hash.
    """
    if "error" in baseline or "error" in new_response:
        return False  # Cannot compare if one of the requests failed

    # 1. Different status code is always significant
    if new_response["status"] != baseline["status"]:
        return True

    # 2. Different body hash is significant
    if new_response["body_hash"] != baseline["body_hash"]:
        # But check if the length difference is also above the threshold to avoid minor changes (e.g., timestamps)
        if abs(new_response["len"] - baseline["len"]) > len_threshold:
            return True

    # 3. Optional: Check for new headers (e.g., 'Set-Cookie')
    if check_headers:
        new_keys = set(new_response["headers"].keys()) - set(baseline["headers"].keys())
        if new_keys:
            return True

    return False


def get_encoded_payloads(payload: str) -> dict:
    """
    Returns a dictionary of encoded variations of the payload.
    Keys are encoding type, values are the encoded payloads.
    """

    encoded_payloads = {
        "original": payload,
        "url_encoded": quote(payload),
        "url_encoded_plus": quote_plus(payload),
        "html_encoded": html.escape(payload),
        "double_url_encoded": quote(quote(payload)),
    }

    return encoded_payloads


def is_waf_response(response: httpx.Response) -> bool:
    """
    Checks if a response indicates the presence of a Web Application Firewall (WAF).
    This is a basic check and can be expanded.
    """
    # 1. Check for common WAF status codes
    if response.status_code in [403, 429, 503]:
        return True

    # 2. Check for common WAF-related headers
    waf_headers = ["x-amz-waf", "x-cloudflare-waf", "x-sucuri-id", "x-waf-event-info"]
    for header in waf_headers:
        if header in response.headers:
            return True

    # 3. Check for common WAF signatures in the response body
    waf_signatures = ["cloudflare", "incapsula", "sucuri", "akamai", "blocked by"]
    response_text = response.text.lower()
    for sig in waf_signatures:
        if sig in response_text:
            return True

    return False
