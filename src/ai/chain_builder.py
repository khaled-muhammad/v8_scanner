"""
AI Vulnerability Chain Builder.

Takes scan findings and uses LLM to identify exploitation chains:
  SSRF -> cloud metadata -> credentials -> RCE
  XSS -> session hijack -> admin access -> data exfil
  SQLi -> data dump -> credential reuse -> lateral movement
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from src.ai.providers.router import ProviderRouter

logger = logging.getLogger(__name__)

CHAIN_SYSTEM = """You are V-8's exploitation chain analysis engine.
Given a list of discovered vulnerabilities, identify how they can be CHAINED
together for maximum impact.

Respond in JSON:
{
  "chains": [
    {
      "name": "descriptive chain name",
      "severity": "critical/high/medium/low",
      "confidence": 0.0-1.0,
      "steps": [
        {
          "step": 1,
          "vuln_type": "ssrf",
          "action": "what the attacker does",
          "url": "affected URL",
          "payload": "example payload",
          "result": "what the attacker gains"
        }
      ],
      "impact": "business impact description",
      "prerequisites": ["what's needed for this chain to work"]
    }
  ],
  "highest_impact_chain": "name of the most dangerous chain",
  "overall_risk": "critical/high/medium/low",
  "recommendations": ["prioritized remediation steps"]
}

Rules:
- Only chain vulnerabilities that ACTUALLY CONNECT (don't fabricate chains)
- Assess real-world exploitability, not theoretical
- Consider authentication requirements
- Include specific payloads where possible
- Chains can combine different vuln types (SSRF+RCE, XSS+CSRF, SQLi+LFI, etc.)"""


@dataclass
class ExploitStep:
    """Single step in an exploitation chain."""
    step: int
    vuln_type: str
    action: str
    url: str = ""
    payload: str = ""
    result: str = ""


@dataclass
class ExploitChain:
    """A complete exploitation chain."""
    name: str
    severity: str = "medium"
    confidence: float = 0.5
    steps: List[ExploitStep] = field(default_factory=list)
    impact: str = ""
    prerequisites: List[str] = field(default_factory=list)


@dataclass
class ChainAnalysis:
    """Result of vulnerability chain analysis."""
    chains: List[ExploitChain] = field(default_factory=list)
    highest_impact_chain: str = ""
    overall_risk: str = "unknown"
    recommendations: List[str] = field(default_factory=list)


class ChainBuilder:
    """
    AI-powered vulnerability chain builder.

    Analyzes scan findings to discover multi-step exploitation paths
    that combine individual vulnerabilities into high-impact attacks.
    """

    def __init__(self, router: ProviderRouter):
        self.router = router

    async def analyze_chains(
        self,
        findings: List[Dict[str, Any]],
        target_url: str,
        tech_stack: Optional[Dict[str, Any]] = None,
    ) -> ChainAnalysis:
        """
        Analyze findings for exploitation chains.

        Args:
            findings: List of vulnerability findings from scan
            target_url: The target URL
            tech_stack: Detected technology stack

        Returns:
            ChainAnalysis with discovered exploitation chains
        """
        if not self.router.is_available:
            return ChainAnalysis()

        if not findings:
            return ChainAnalysis(overall_risk="none", recommendations=["No vulnerabilities found"])

        # Summarize findings for the LLM
        finding_summaries = []
        for f in findings[:50]:  # Limit to 50 to stay in token budget
            summary = (
                f"- [{f.get('type', 'unknown')}] {f.get('url', '')[:80]} "
                f"param={f.get('param', 'N/A')} "
                f"severity={f.get('severity', 'unknown')} "
                f"payload={f.get('payload', '')[:60]}"
            )
            finding_summaries.append(summary)

        context_parts = [
            f"Target: {target_url}",
            f"Total findings: {len(findings)}",
        ]
        if tech_stack:
            context_parts.append(f"Tech stack: {tech_stack}")

        prompt = (
            "Analyze these vulnerability findings and identify exploitation chains:\n\n"
            + "\n".join(context_parts) + "\n\n"
            "Findings:\n" + "\n".join(finding_summaries)
        )

        response = await self.router.ask(
            prompt=prompt,
            system_prompt=CHAIN_SYSTEM,
            temperature=0.3,
            max_tokens=4096,
            json_mode=True,
        )

        if not response.success:
            logger.warning(f"Chain analysis failed: {response.error}")
            return ChainAnalysis()

        data = response.get_json()

        chains = []
        for c in data.get("chains", []):
            steps = []
            for s in c.get("steps", []):
                steps.append(ExploitStep(
                    step=s.get("step", 0),
                    vuln_type=s.get("vuln_type", ""),
                    action=s.get("action", ""),
                    url=s.get("url", ""),
                    payload=s.get("payload", ""),
                    result=s.get("result", ""),
                ))
            chains.append(ExploitChain(
                name=c.get("name", "unnamed"),
                severity=c.get("severity", "medium"),
                confidence=c.get("confidence", 0.5),
                steps=steps,
                impact=c.get("impact", ""),
                prerequisites=c.get("prerequisites", []),
            ))

        result = ChainAnalysis(
            chains=chains,
            highest_impact_chain=data.get("highest_impact_chain", ""),
            overall_risk=data.get("overall_risk", "unknown"),
            recommendations=data.get("recommendations", []),
        )

        logger.info(
            f"AI Chain Builder: found {len(chains)} chains, "
            f"overall risk: {result.overall_risk}"
        )
        return result
