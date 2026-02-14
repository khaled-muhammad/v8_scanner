"""
AI Response Analyzer.

Feeds HTTP responses to the LLM for:
- Anomaly detection (unusual behavior indicating vulns)
- WAF identification and bypass suggestions
- Finding interpretation and severity assessment
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from src.ai.providers.router import ProviderRouter

logger = logging.getLogger(__name__)

ANALYZER_SYSTEM = """You are V-8's response analysis engine.
You analyze HTTP responses from vulnerability scanning to identify:
1. Signs of vulnerabilities (error messages, timing anomalies, reflection)
2. WAF blocks and bypass opportunities
3. Technology fingerprints
4. Security misconfigurations

Respond in JSON:
{
  "anomalies": [{"type": "string", "description": "string", "severity": "critical/high/medium/low/info"}],
  "waf_indicators": {"detected": true/false, "type": "string or null", "bypass_suggestions": ["list"]},
  "vuln_indicators": [{"type": "sqli/xss/ssrf/lfi/rce/other", "confidence": 0.0-1.0, "evidence": "string"}],
  "tech_fingerprints": ["list of technologies detected from this response"],
  "recommendations": ["what to try next"]
}"""

WAF_SYSTEM = """You are V-8's WAF analysis engine.
Given a set of HTTP responses that appear to be WAF blocks, identify:
1. The WAF product (Cloudflare, Akamai, AWS WAF, ModSecurity, etc.)
2. What rule triggered the block
3. Specific bypass techniques for this WAF

Respond in JSON:
{
  "waf_product": "string",
  "confidence": 0.0-1.0,
  "blocked_rule": "string or null",
  "bypass_techniques": [
    {"technique": "string", "description": "string", "encoding_chain": ["list of encodings"]}
  ],
  "recommended_evasion_level": 1-10,
  "payload_mutations": ["specific payload transformations to try"]
}"""


@dataclass
class AnalysisResult:
    """Result of AI response analysis."""
    anomalies: List[Dict[str, str]] = field(default_factory=list)
    waf_indicators: Dict[str, Any] = field(default_factory=dict)
    vuln_indicators: List[Dict[str, Any]] = field(default_factory=list)
    tech_fingerprints: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


@dataclass
class WAFAnalysis:
    """Result of AI WAF analysis."""
    waf_product: str = "unknown"
    confidence: float = 0.0
    blocked_rule: Optional[str] = None
    bypass_techniques: List[Dict[str, Any]] = field(default_factory=list)
    recommended_evasion_level: int = 5
    payload_mutations: List[str] = field(default_factory=list)


class ResponseAnalyzer:
    """
    AI-powered HTTP response analyzer.

    Interprets scan responses to detect anomalies, identify WAFs,
    and suggest next steps.
    """

    def __init__(self, router: ProviderRouter):
        self.router = router
        self._analysis_cache: Dict[int, AnalysisResult] = {}

    async def analyze_response(
        self,
        url: str,
        status_code: int,
        headers: Dict[str, str],
        body: str,
        payload_sent: str = "",
        param_tested: str = "",
        response_time_ms: float = 0,
    ) -> AnalysisResult:
        """Analyze a single HTTP response for anomalies and vuln indicators."""
        if not self.router.is_available:
            return AnalysisResult()

        # Cache key to avoid re-analyzing identical responses
        cache_key = hash(f"{url}:{status_code}:{body[:500]}")
        if cache_key in self._analysis_cache:
            return self._analysis_cache[cache_key]

        prompt = (
            f"Analyze this HTTP response from vulnerability scanning:\n\n"
            f"URL: {url}\n"
            f"Payload sent: {payload_sent}\n"
            f"Parameter: {param_tested}\n"
            f"Status: {status_code}\n"
            f"Response time: {response_time_ms:.0f}ms\n"
            f"Headers:\n" + "\n".join(f"  {k}: {v}" for k, v in headers.items()) + "\n"
            f"Body (first 3000 chars):\n{body[:3000]}"
        )

        response = await self.router.ask(
            prompt=prompt,
            system_prompt=ANALYZER_SYSTEM,
            temperature=0.1,
            json_mode=True,
        )

        if not response.success:
            return AnalysisResult()

        data = response.get_json()
        result = AnalysisResult(
            anomalies=data.get("anomalies", []),
            waf_indicators=data.get("waf_indicators", {}),
            vuln_indicators=data.get("vuln_indicators", []),
            tech_fingerprints=data.get("tech_fingerprints", []),
            recommendations=data.get("recommendations", []),
        )
        self._analysis_cache[cache_key] = result
        return result

    async def analyze_waf(
        self,
        blocked_responses: List[Dict[str, Any]],
    ) -> WAFAnalysis:
        """
        Analyze WAF-blocked responses to identify the WAF and suggest bypasses.

        Args:
            blocked_responses: List of dicts with keys: url, status_code, headers, body, payload
        """
        if not self.router.is_available:
            return WAFAnalysis()

        summaries = []
        for r in blocked_responses[:5]:  # Limit to 5 to stay within token limits
            s = (
                f"- Status {r.get('status_code')}: "
                f"payload='{r.get('payload', '')[:100]}' "
                f"body='{r.get('body', '')[:500]}'"
            )
            summaries.append(s)

        prompt = (
            f"These HTTP responses appear to be WAF blocks. "
            f"Identify the WAF and suggest bypass techniques:\n\n"
            + "\n".join(summaries)
        )

        response = await self.router.ask(
            prompt=prompt,
            system_prompt=WAF_SYSTEM,
            temperature=0.2,
            json_mode=True,
        )

        if not response.success:
            return WAFAnalysis()

        data = response.get_json()
        return WAFAnalysis(
            waf_product=data.get("waf_product", "unknown"),
            confidence=data.get("confidence", 0.0),
            blocked_rule=data.get("blocked_rule"),
            bypass_techniques=data.get("bypass_techniques", []),
            recommended_evasion_level=data.get("recommended_evasion_level", 5),
            payload_mutations=data.get("payload_mutations", []),
        )
