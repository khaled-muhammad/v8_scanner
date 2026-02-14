"""
V-8 AI Brain -- Central Nervous System.

Orchestrates all AI-powered decisions:
- Scan planning (before scan)
- Response analysis (during scan)
- Payload crafting (during scan)
- Vulnerability chaining (after scan)

The Brain is OPTIONAL -- if no LLM provider is available,
V-8 runs exactly as before with zero degradation.
"""

import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from src.ai.providers.router import ProviderRouter
from src.ai.planner import ScanPlanner, ScanPlan
from src.ai.analyzer import ResponseAnalyzer, AnalysisResult, WAFAnalysis
from src.ai.payload_crafter import PayloadCrafter, CraftedPayloadSet
from src.ai.chain_builder import ChainBuilder, ChainAnalysis
from src.ai.cortex import V8Cortex, CortexResult

logger = logging.getLogger(__name__)


class V8Brain:
    """
    The AI Brain of V-8 Scanner.

    Usage:
        brain = V8Brain(gemini_api_key="...", openai_api_key="...")
        await brain.initialize()

        if brain.is_active:
            plan = await brain.plan_scan("https://target.com", headers, body)
            payloads = await brain.craft_payloads("sqli", url, "id")
            chains = await brain.analyze_chains(findings, url)
    """

    def __init__(
        self,
        gemini_api_key: Optional[str] = None,
        openai_api_key: Optional[str] = None,
        hackclub_api_key: Optional[str] = None,
        ollama_model: str = "llama3.1",
        preferred_provider: Optional[str] = None,
    ):
        self.router = ProviderRouter(
            gemini_api_key=gemini_api_key,
            openai_api_key=openai_api_key,
            hackclub_api_key=hackclub_api_key,
            ollama_model=ollama_model,
            preferred_provider=preferred_provider,
        )
        self.planner = ScanPlanner(self.router)
        self.analyzer = ResponseAnalyzer(self.router)
        self.crafter = PayloadCrafter(self.router)
        self.chain_builder = ChainBuilder(self.router)
        self.cortex = V8Cortex(self.router)

        self._active = False
        self._scan_plan: Optional[ScanPlan] = None
        self._tech_stack: Dict[str, Any] = {}
        self._waf_type: Optional[str] = None

    async def initialize(self) -> bool:
        """
        Initialize the brain by probing available providers.
        Returns True if at least one provider is available.
        """
        provider = await self.router.initialize()
        self._active = provider is not None
        if self._active:
            logger.info(f"V-8 AI Brain ACTIVE (provider: {provider})")
        else:
            logger.info("V-8 AI Brain inactive (no providers available) -- running in classic mode")
        return self._active

    @property
    def is_active(self) -> bool:
        return self._active

    @property
    def provider(self) -> Optional[str]:
        return self.router.active_provider

    @property
    def scan_plan(self) -> Optional[ScanPlan]:
        return self._scan_plan

    # ── Pre-scan: Planning ──────────────────────────────────────────────

    async def plan_scan(
        self,
        target_url: str,
        initial_headers: Optional[Dict[str, str]] = None,
        initial_body: Optional[str] = None,
        status_code: Optional[int] = None,
    ) -> ScanPlan:
        """Create an AI-powered scan plan for a target."""
        if not self._active:
            return ScanPlan()

        plan = await self.planner.plan(
            target_url=target_url,
            initial_response_headers=initial_headers,
            initial_response_body=initial_body,
            status_code=status_code,
        )

        self._scan_plan = plan
        self._tech_stack = plan.tech_stack
        self._waf_type = plan.tech_stack.get("waf")

        return plan

    # ── During scan: Analysis ───────────────────────────────────────────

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
        """Analyze a scan response for anomalies and vuln indicators."""
        if not self._active:
            return AnalysisResult()
        return await self.analyzer.analyze_response(
            url=url,
            status_code=status_code,
            headers=headers,
            body=body,
            payload_sent=payload_sent,
            param_tested=param_tested,
            response_time_ms=response_time_ms,
        )

    async def analyze_waf_blocks(
        self,
        blocked_responses: List[Dict[str, Any]],
    ) -> WAFAnalysis:
        """Analyze WAF blocks and suggest bypass techniques."""
        if not self._active:
            return WAFAnalysis()
        analysis = await self.analyzer.analyze_waf(blocked_responses)
        if analysis.waf_product != "unknown":
            self._waf_type = analysis.waf_product
        return analysis

    # ── During scan: Payload crafting ───────────────────────────────────

    async def craft_payloads(
        self,
        vuln_type: str,
        target_url: str,
        param_name: str = "",
        param_context: str = "",
        failed_payloads: Optional[List[str]] = None,
        count: int = 10,
    ) -> CraftedPayloadSet:
        """Generate AI-crafted payloads for a specific test."""
        if not self._active:
            return CraftedPayloadSet(vuln_type=vuln_type, param=param_name)
        return await self.crafter.craft(
            vuln_type=vuln_type,
            target_url=target_url,
            param_name=param_name,
            param_context=param_context,
            tech_stack=self._tech_stack,
            waf_type=self._waf_type,
            failed_payloads=failed_payloads,
            count=count,
        )

    def record_payload_success(self, payload: str, vuln_type: str, context: Dict[str, Any]) -> None:
        """Record a successful payload for the crafter's learning history."""
        self.crafter.record_success(payload, vuln_type, context)

    # ── Post-scan: Chain building ───────────────────────────────────────

    async def analyze_chains(
        self,
        findings: List[Dict[str, Any]],
        target_url: str,
    ) -> ChainAnalysis:
        """Analyze findings for multi-step exploitation chains."""
        if not self._active:
            return ChainAnalysis()
        return await self.chain_builder.analyze_chains(
            findings=findings,
            target_url=target_url,
            tech_stack=self._tech_stack,
        )

    # ── Cleanup ─────────────────────────────────────────────────────────

    async def close(self) -> None:
        """Cleanup resources."""
        await self.router.close()

    async def run_cortex(
        self,
        findings: List[Dict[str, Any]],
        target_url: str,
        client: Optional[Any] = None,
        max_agent_steps: int = 30,
        stream_reasoning: bool = True,
    ) -> CortexResult:
        """Run the full V-8 Cortex phase over findings."""
        return await self.cortex.run(
            findings=findings,
            target_url=target_url,
            client=client,
            max_agent_steps=max_agent_steps,
            stream_reasoning=stream_reasoning,
        )

    def get_status(self) -> Dict[str, Any]:
        """Get brain status for reporting."""
        return {
            "active": self._active,
            "provider": self.router.active_provider,
            "tech_stack": self._tech_stack,
            "waf_detected": self._waf_type,
            "has_plan": self._scan_plan is not None,
            "payload_successes": len(self.crafter._success_history),
        }
