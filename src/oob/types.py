"""
OOB Types - Enums and Dataclasses.
"""
from enum import Enum
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, Any, Optional

class OOBProtocol(Enum):
    """Supported OOB protocols"""
    DNS = "dns"
    HTTP = "http"
    HTTPS = "https"
    SMTP = "smtp"
    FTP = "ftp"
    SMB = "smb"
    LDAP = "ldap"
    # Standard
    ICMP = "icmp"  # Ping-based
    DNS_TXT = "dns_txt"  # Data in TXT records


class VulnCategory(Enum):
    """Vulnerability categories for OOB"""
    BLIND_SQLI = "blind_sqli"
    BLIND_SSRF = "blind_ssrf"
    BLIND_RCE = "blind_rce"
    BLIND_XXE = "blind_xxe"
    BLIND_LDAP = "blind_ldap"
    BLIND_TEMPLATE = "blind_template_injection"
    BLIND_XPATH = "blind_xpath"
    DESERIALIZATION = "deserialization"
    LOG4SHELL = "log4shell"


@dataclass
class OOBCallback:
    """
    Represents a received OOB callback.
    """
    callback_id: str
    protocol: OOBProtocol
    timestamp: datetime
    source_ip: str
    raw_data: str
    extracted_data: Dict[str, Any] = field(default_factory=dict)
    vulnerability_confirmed: bool = False
    severity: str = "high"
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return {
            'callback_id': self.callback_id,
            'protocol': self.protocol.value,
            'timestamp': self.timestamp.isoformat(),
            'source_ip': self.source_ip,
            'raw_data': self.raw_data,
            'extracted_data': self.extracted_data,
            'vulnerability_confirmed': self.vulnerability_confirmed,
            'severity': self.severity
        }


@dataclass
class OOBPayload:
    """
    An OOB payload with tracking information.
    """
    payload_id: str
    payload: str
    protocol: OOBProtocol
    vuln_category: VulnCategory
    callback_url: str
    created_at: datetime
    timeout: int = 30  # seconds
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def is_expired(self) -> bool:
        """Check if payload has expired"""
        expiry = self.created_at + timedelta(seconds=self.timeout)
        return datetime.now() > expiry
