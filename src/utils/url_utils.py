"""
URL utilities for V8 Scanner.
This module contains URL manipulation and normalization functions.
"""

import re
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

__all__ = [
    "ensure_url_protocol",
    "normalize_url",
    "strip_url_fragment",
    "is_static_file",  # Centralized static file check
    "is_valid_url",
    "STATIC_EXTENSIONS",
]


# =============================================================================
# CENTRALIZED STATIC FILE DETECTION
# Previously duplicated in: BaseScanner, AsyncScannerEngine, Crawler
# Now all components import this single source of truth.
# =============================================================================
STATIC_EXTENSIONS = frozenset({
    # Scripts & Styles
    '.js', '.css', '.map',
    # Images
    '.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico', '.bmp', '.tiff',
    # Fonts
    '.woff', '.woff2', '.ttf', '.eot', '.otf',
    # Documents
    '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
    # Media
    '.mp3', '.mp4', '.webm', '.wav', '.ogg', '.avi', '.mov', '.flv',
    # Archives
    '.zip', '.rar', '.tar', '.gz', '.7z', '.bz2',
    # Data
    '.xml', '.rss', '.txt', '.md', '.json', '.csv',
    # Other
    '.manifest', '.appcache'
})


def is_static_file(url: str) -> bool:
    """
    Check if a URL points to a static file that should not be scanned.
    
    Static files (JS, CSS, images, fonts, etc.) cannot contain vulnerabilities
    like SQLi or XSS in the traditional sense, so scanning them wastes resources.
    
    Args:
        url: The URL to check.
        
    Returns:
        True if the URL appears to be a static file, False otherwise.
        
    Example:
        >>> is_static_file("https://example.com/app.js")
        True
        >>> is_static_file("https://example.com/api/users?id=1")
        False
    """
    try:
        parsed = urlparse(url)
        path = parsed.path.lower()
        return any(path.endswith(ext) for ext in STATIC_EXTENSIONS)
    except Exception:
        return False


def ensure_url_protocol(url):
    """
    Ensure the URL has a protocol (http/https).

    Args:
        url (str): URL to check

    Returns:
        str: URL with protocol
    """
    if not url.lower().startswith(("http://", "https://")):
        return "http://" + url
    return url


def strip_url_fragment(url: str) -> str:
    """Remove any client-side fragment (`#...`) so the request hits the server path."""

    try:
        parsed = urlparse(url)
        if not parsed.fragment:
            return url
        return urlunparse(
            (parsed.scheme, parsed.netloc, parsed.path, parsed.params, parsed.query, "")
        )
    except Exception:
        # Fall back to naive split if parsing fails
        return url.split("#", 1)[0]


def normalize_url(url: str) -> str:
    """
    Normalizes a URL by:
    - Converting scheme and netloc to lowercase.
    - Removing default ports (80 for http, 443 for https).
    - Removing trailing slashes from the path.
    - Sorting query parameters alphabetically.

    Args:
        url (str): URL to normalize

    Returns:
        str: Normalized URL
    """
    try:
        parsed = urlparse(url)

        # Lowercase scheme and netloc
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()

        # Remove default ports
        if (scheme == "http" and netloc.endswith(":80")) or (
            scheme == "https" and netloc.endswith(":443")
        ):
            netloc = netloc.rsplit(":", 1)[0]

        # Normalize path: collapse multiple slashes and remove trailing slash
        path = re.sub(r"/{2,}", "/", parsed.path or "")
        path = path.rstrip("/")
        if not path:
            path = "/"  # Ensure path is at least '/'

        # Sort query parameters
        query_params = parse_qs(parsed.query)
        sorted_query = urlencode(sorted(query_params.items()), doseq=True)

        # Reconstruct the URL
        normalized = urlunparse(
            (scheme, netloc, path, parsed.params, sorted_query, parsed.fragment)
        )
        return normalized
    except Exception:
        return url  # Return original URL if parsing fails


def is_valid_url(url: str) -> bool:
    """
    Check if a URL is valid.
    
    Args:
        url: The URL to check.
        
    Returns:
        True if the URL is valid, False otherwise.
    """
    try:
        result = urlparse(url)
        return all([result.scheme, result.netloc])
    except Exception:
        return False


