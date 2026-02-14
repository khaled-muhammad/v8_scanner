"""
V-8 Cortex master orchestrator.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from src.ai.providers.router import ProviderRouter
from src.ai.reasoning import ReasoningTrace
from src.ai.validator import AIValidator, ValidationResult
from src.ai.narrator import AINarrator, NarrativeResult
from src.ai.agent import AIAgent, AgentResult


@dataclass
class CortexResult:
    findings: List[Dict[str, Any]] = field(default_factory=list)
    dismissed: List[Dict[str, Any]] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)
    narrative: Dict[str, Any] = field(default_factory=dict)
    traces: Dict[str, Any] = field(default_factory=dict)
    agent_steps: int = 0

    def to_summary_finding(self, target_url: str) -> Dict[str, Any]:
        return {
            "type": "ai_cortex_summary",
            "url": target_url,
            "severity": "info",
            "cortex": {
                "metrics": self.metrics,
                "narrative": self.narrative,
                "traces": self.traces,
                "dismissed_count": len(self.dismissed),
                "agent_steps": self.agent_steps,
            },
        }


class V8Cortex:
    def __init__(self, router: ProviderRouter):
        self.router = router
        self.validator = AIValidator(router)
        self.narrator = AINarrator(router)
        self.agent = AIAgent(router)

    async def run(
        self,
        findings: List[Dict[str, Any]],
        target_url: str,
        client: Optional[Any] = None,
        max_agent_steps: int = 30,
        stream_reasoning: bool = True,
    ) -> CortexResult:
        trace = ReasoningTrace(enabled=True, stream_to_console=stream_reasoning)

        validation: ValidationResult = await self.validator.validate(findings, trace)
        validated = list(validation.validated_findings)
        dismissed = list(validation.dismissed_findings)

        agent_result = AgentResult()
        if max_agent_steps > 0 and client is not None:
            trace.add("agent", "Starting autonomous probing loop...", "conclusion")
            agent_result = await self.agent.run(
                client=client,
                target_url=target_url,
                max_steps=max_agent_steps,
                trace=trace,
            )
            if agent_result.findings:
                validated.extend(agent_result.findings)
                trace.add("agent", f"Added {len(agent_result.findings)} agent findings.", "confirmed")

        chains = []
        for f in validated:
            if f.get("type") in ("exploitation_chains", "ai_chain_analysis"):
                chains.extend(f.get("chains", []))

        narrative: NarrativeResult = await self.narrator.narrate(
            target_url=target_url,
            findings=validated,
            chains=chains,
            trace=trace,
        )

        metrics = {
            "raw_findings": validation.metrics.raw_findings,
            "validated_findings": len(validated),
            "false_positives": validation.metrics.false_positives,
            "duplicates_removed": validation.metrics.duplicates_removed,
            "true_positives": validation.metrics.true_positives,
            "noise_reduction_percent": (
                round(
                    (
                        (validation.metrics.raw_findings - len(validated))
                        / max(1, validation.metrics.raw_findings)
                    ) * 100.0,
                    1,
                )
            ),
        }

        return CortexResult(
            findings=validated,
            dismissed=dismissed,
            metrics=metrics,
            narrative=narrative.to_dict(),
            traces=trace.to_dict(),
            agent_steps=agent_result.steps_taken,
        )

