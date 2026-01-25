
from typing import Dict, Any, List, Optional
import httpx

def record_finding(
    findings_list: List[object],
    db_handle: Any,
    section: str,
    url: str,
    param: Optional[str],
    payload: Optional[str],
    evidence: str,
    method: str = "GET",
    severity: str = "Medium",
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Standardizes finding recording for scanners.
    Compatible with BaseScanner architecture.
    """
    finding = {
        "section": section,
        "url": url,
        "param": param,
        "payload": payload,
        "evidence": evidence,
        "method": method,
        "severity": severity,
        "confirmed": False,
        "description": f"Potential {section.upper()} vulnerability found at {url}",
        "raw_response": "",  # Placeholder
        **(extra or {})
    }
    
    # Add to in-memory list if provided
    if isinstance(findings_list, list):
        # We store as dict for simplicity in legacy scanners, 
        # but in BaseScanner it effectively converts to Vulnerability objects later
        findings_list.append(finding)
        
    return finding
