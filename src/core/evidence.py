"""
V-8 Evidence Collector — Captures and stores request/response pairs with findings.

For each vulnerability finding, this module stores the full HTTP exchange
(request + response) as forensic evidence. This is critical for:
- Proof-of-concept reproduction
- Report quality (auditors need to see the actual traffic)
- False positive elimination
- Compliance documentation
"""

import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass
class HTTPExchange:
    """A captured HTTP request/response pair."""
    request_method: str
    request_url: str
    request_headers: Dict[str, str]
    request_body: Optional[str]
    response_status: int
    response_headers: Dict[str, str]
    response_body: str
    response_time_ms: float
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "request": {
                "method": self.request_method,
                "url": self.request_url,
                "headers": self.request_headers,
                "body": self.request_body,
            },
            "response": {
                "status": self.response_status,
                "headers": self.response_headers,
                "body": self.response_body[:5000],  # Cap response body for storage
                "time_ms": self.response_time_ms,
            },
            "timestamp": self.timestamp,
        }

    def to_curl(self) -> str:
        """Generate a curl command to reproduce this request."""
        parts = [f"curl -X {self.request_method}"]
        for k, v in self.request_headers.items():
            if k.lower() not in ("host", "content-length", "accept-encoding"):
                parts.append(f"-H '{k}: {v}'")
        if self.request_body:
            parts.append(f"-d '{self.request_body}'")
        parts.append(f"'{self.request_url}'")
        return " \\\n  ".join(parts)


@dataclass
class EvidenceRecord:
    """Evidence for a single vulnerability finding."""
    finding_hash: str
    vuln_type: str
    url: str
    param: str
    payload: str
    exchanges: List[HTTPExchange] = field(default_factory=list)
    screenshots: List[str] = field(default_factory=list)  # File paths
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_hash": self.finding_hash,
            "vuln_type": self.vuln_type,
            "url": self.url,
            "param": self.param,
            "payload": self.payload,
            "http_exchanges": [e.to_dict() for e in self.exchanges],
            "curl_commands": [e.to_curl() for e in self.exchanges],
            "screenshots": self.screenshots,
            "notes": self.notes,
        }


class EvidenceCollector:
    """
    Collects and manages forensic evidence for vulnerability findings.
    
    Usage:
        collector = EvidenceCollector()
        collector.capture(finding, response, request_info)
        ...
        collector.save("evidence/")
    """

    def __init__(self, max_exchanges_per_finding: int = 5):
        self._records: Dict[str, EvidenceRecord] = {}
        self._max_exchanges = max_exchanges_per_finding

    def capture(
        self,
        finding: Dict[str, Any],
        response=None,
        request_method: str = "GET",
        request_url: str = "",
        request_headers: Optional[Dict[str, str]] = None,
        request_body: Optional[str] = None,
        response_time_ms: float = 0.0,
        note: Optional[str] = None,
    ) -> str:
        """
        Capture evidence for a finding.

        Args:
            finding: Vulnerability finding dict
            response: httpx Response object (optional)
            request_method: HTTP method used
            request_url: URL that was tested
            request_headers: Request headers sent
            request_body: Request body sent
            response_time_ms: Response time in milliseconds
            note: Optional analyst note

        Returns:
            Evidence record hash
        """
        fhash = self._hash_finding(finding)
        url = finding.get("url", request_url or "")
        param = finding.get("param", "")
        payload = finding.get("payload", "")
        vuln_type = finding.get("type", "unknown")

        if fhash not in self._records:
            self._records[fhash] = EvidenceRecord(
                finding_hash=fhash,
                vuln_type=vuln_type,
                url=url,
                param=param,
                payload=payload,
            )

        record = self._records[fhash]

        # Capture HTTP exchange if response is available
        if response is not None and len(record.exchanges) < self._max_exchanges:
            try:
                exchange = HTTPExchange(
                    request_method=request_method,
                    request_url=request_url or url,
                    request_headers=request_headers or {},
                    request_body=request_body,
                    response_status=getattr(response, "status_code", 0),
                    response_headers=dict(getattr(response, "headers", {})),
                    response_body=getattr(response, "text", "")[:5000],
                    response_time_ms=response_time_ms,
                )
                record.exchanges.append(exchange)
            except Exception as e:
                logger.debug(f"[Evidence] Failed to capture exchange: {e}")

        if note:
            record.notes.append(note)

        return fhash

    def get_evidence(self, finding: Dict[str, Any]) -> Optional[EvidenceRecord]:
        """Get evidence record for a finding."""
        fhash = self._hash_finding(finding)
        return self._records.get(fhash)

    def get_all_records(self) -> List[EvidenceRecord]:
        """Get all evidence records."""
        return list(self._records.values())

    def enrich_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Attach evidence data to findings in-place.
        Adds 'evidence_data' key with exchange details and curl commands.
        """
        for finding in findings:
            record = self.get_evidence(finding)
            if record:
                finding["evidence_data"] = {
                    "http_exchanges": len(record.exchanges),
                    "curl_commands": [e.to_curl() for e in record.exchanges[:2]],
                    "response_codes": [e.response_status for e in record.exchanges],
                }
        return findings

    def save(self, output_dir: str = "evidence") -> str:
        """
        Save all evidence to disk.

        Returns:
            Path to the evidence directory
        """
        os.makedirs(output_dir, exist_ok=True)
        evidence_file = os.path.join(output_dir, f"evidence_{int(time.time())}.json")

        data = {
            "total_records": len(self._records),
            "total_exchanges": sum(len(r.exchanges) for r in self._records.values()),
            "records": [r.to_dict() for r in self._records.values()],
        }

        try:
            with open(evidence_file, "w") as f:
                json.dump(data, f, indent=2, default=str)
            logger.info(f"[Evidence] Saved {len(self._records)} evidence records to {evidence_file}")
            return evidence_file
        except Exception as e:
            logger.error(f"[Evidence] Failed to save: {e}")
            return ""

    def summary(self) -> Dict[str, Any]:
        """Generate evidence collection summary."""
        total_exchanges = sum(len(r.exchanges) for r in self._records.values())
        types = {}
        for r in self._records.values():
            types[r.vuln_type] = types.get(r.vuln_type, 0) + 1

        return {
            "total_findings_with_evidence": len(self._records),
            "total_http_exchanges": total_exchanges,
            "vuln_types": types,
        }

    @staticmethod
    def _hash_finding(finding: Dict[str, Any]) -> str:
        """Create a stable hash for a finding."""
        key = f"{finding.get('url', '')}:{finding.get('param', '')}:{finding.get('type', '')}:{finding.get('payload', '')}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]


__all__ = ["EvidenceCollector", "EvidenceRecord", "HTTPExchange"]
