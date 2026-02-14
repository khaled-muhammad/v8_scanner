"""
AI Payload Crafter.

Uses LLM intelligence to generate context-aware payloads that are
specifically tailored to the target's tech stack, WAF, and parameter context.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from src.ai.providers.router import ProviderRouter

logger = logging.getLogger(__name__)

CRAFTER_SYSTEM = """You are V-8's payload generation engine.
You create highly targeted vulnerability payloads based on specific context.

Given information about the target (tech stack, WAF, parameter name, injection context),
generate payloads that are likely to succeed.

Respond in JSON:
{
  "payloads": [
    {
      "payload": "the actual payload string",
      "technique": "error_based/time_blind/boolean_blind/reflected/stored/dom/etc",
      "encoding": "none/url/double_url/unicode/html_entity/base64/mixed",
      "evasion_notes": "why this payload might bypass the WAF",
      "confidence": 0.0-1.0
    }
  ],
  "strategy_notes": "overall strategy explanation"
}

Rules:
- Generate 5-15 payloads per request
- Start with high-confidence payloads, descend to creative/novel ones
- Consider the WAF type and use appropriate evasion
- Use encoding chains when the WAF is known
- For blind detection, include time-based and boolean-based variants
- Include polyglot payloads that test multiple vuln types at once"""


@dataclass
class CraftedPayload:
    """A single AI-crafted payload."""
    payload: str
    technique: str = "generic"
    encoding: str = "none"
    evasion_notes: str = ""
    confidence: float = 0.5


@dataclass
class CraftedPayloadSet:
    """Set of AI-crafted payloads for a specific context."""
    payloads: List[CraftedPayload] = field(default_factory=list)
    strategy_notes: str = ""
    vuln_type: str = ""
    param: str = ""


class PayloadCrafter:
    """
    AI-powered payload generation.

    Creates targeted payloads based on:
    - Vulnerability type being tested
    - Detected technology stack
    - WAF type and known bypass techniques
    - Parameter name and injection context
    - Previous successful/failed payloads
    """

    def __init__(self, router: ProviderRouter):
        self.router = router
        self._success_history: List[Dict[str, Any]] = []

    def record_success(self, payload: str, vuln_type: str, context: Dict[str, Any]) -> None:
        """Record a successful payload for learning."""
        self._success_history.append({
            "payload": payload,
            "vuln_type": vuln_type,
            "context": context,
        })
        # Keep last 50 successes
        self._success_history = self._success_history[-50:]

    async def craft(
        self,
        vuln_type: str,
        target_url: str,
        param_name: str = "",
        param_context: str = "",
        tech_stack: Optional[Dict[str, Any]] = None,
        waf_type: Optional[str] = None,
        failed_payloads: Optional[List[str]] = None,
        count: int = 10,
    ) -> CraftedPayloadSet:
        """
        Generate targeted payloads for a specific vulnerability test.

        Args:
            vuln_type: Type of vulnerability (sqli, xss, ssrf, lfi, rce, etc.)
            target_url: Target URL
            param_name: Parameter being tested
            param_context: Where the param appears (query, body, header, cookie)
            tech_stack: Detected technology stack
            waf_type: Detected WAF type
            failed_payloads: Payloads that already failed (to avoid repeating)
            count: Number of payloads to generate

        Returns:
            CraftedPayloadSet with targeted payloads
        """
        if not self.router.is_available:
            return CraftedPayloadSet(vuln_type=vuln_type, param=param_name)

        context_parts = [
            f"Vulnerability type: {vuln_type}",
            f"Target URL: {target_url}",
            f"Parameter name: {param_name or 'unknown'}",
            f"Parameter context: {param_context or 'query string'}",
            f"Generate {count} payloads",
        ]

        if tech_stack:
            context_parts.append(f"Technology stack: {tech_stack}")
        if waf_type:
            context_parts.append(f"WAF detected: {waf_type}")
        if failed_payloads:
            context_parts.append(
                f"These payloads ALREADY FAILED (do not repeat):\n"
                + "\n".join(f"  - {p[:100]}" for p in failed_payloads[:20])
            )
        if self._success_history:
            recent = [h["payload"] for h in self._success_history[-5:]]
            context_parts.append(
                f"Recently successful payloads (for inspiration):\n"
                + "\n".join(f"  - {p[:100]}" for p in recent)
            )

        prompt = "Generate targeted vulnerability payloads:\n\n" + "\n".join(context_parts)

        response = await self.router.ask(
            prompt=prompt,
            system_prompt=CRAFTER_SYSTEM,
            temperature=0.5,  # Higher creativity for payloads
            max_tokens=4096,
            json_mode=True,
        )

        if not response.success:
            return CraftedPayloadSet(vuln_type=vuln_type, param=param_name)

        data = response.get_json()
        payloads = []
        for p in data.get("payloads", []):
            if isinstance(p, dict) and p.get("payload"):
                payloads.append(CraftedPayload(
                    payload=p["payload"],
                    technique=p.get("technique", "generic"),
                    encoding=p.get("encoding", "none"),
                    evasion_notes=p.get("evasion_notes", ""),
                    confidence=p.get("confidence", 0.5),
                ))

        logger.info(f"AI Crafter: generated {len(payloads)} payloads for {vuln_type}:{param_name}")

        return CraftedPayloadSet(
            payloads=payloads,
            strategy_notes=data.get("strategy_notes", ""),
            vuln_type=vuln_type,
            param=param_name,
        )
