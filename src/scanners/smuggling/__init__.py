"""
HTTP Request Smuggling Scanner Package.

Detects desynchronization vulnerabilities between front-end and back-end servers.

Supported techniques:
- CL.TE: Content-Length vs Transfer-Encoding
- TE.CL: Transfer-Encoding vs Content-Length
- H2.CL: HTTP/2 to HTTP/1.1 smuggling

Author: V-8 Security Research Team
"""

from .scanner import SmugglingScanner
from .payloads import SMUGGLING_PAYLOADS, SmugglingTechnique

__all__ = [
    'SmugglingScanner',
    'SMUGGLING_PAYLOADS',
    'SmugglingTechnique',
]
