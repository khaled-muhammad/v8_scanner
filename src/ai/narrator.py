"""
AI narrative generator for executive-level reporting.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List

from src.ai.providers.router import ProviderRouter
from src.ai.reasoning import ReasoningTrace

NARRATOR_SYSTEM = """You are V-8 Cortex Narrative Engine.
Create concise, professional security reporting content.

Respond with JSON:
{
  "executive_summary": "2-3 short paragraphs",
  "risk_matrix": [
    {"category": "string", "likelihood": "low|medium|high", "impact": "low|medium|high|critical", "rationale": "string"}
  ],
  "attack_narratives": [
    {"title": "string", "story": "Attacker narrative", "business_impact": "string"}
  ],
  "remediation_roadmap": ["ordered fixes"]
}
"""


@dataclass
class NarrativeResult:
    executive_summary: str = ""
    risk_matrix: List[Dict[str, Any]] = field(default_factory=list)
    attack_narratives: List[Dict[str, Any]] = field(default_factory=list)
    remediation_roadmap: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "executive_summary": self.executive_summary,
            "risk_matrix": self.risk_matrix,
            "attack_narratives": self.attack_narratives,
            "remediation_roadmap": self.remediation_roadmap,
        }


class AINarrator:
    def __init__(self, router: ProviderRouter):
        self.router = router

    async def narrate(
        self,
        target_url: str,
        findings: List[Dict[str, Any]],
        chains: List[Dict[str, Any]],
        trace: ReasoningTrace,
    ) -> NarrativeResult:
        # Fallback summary when no provider is active.
        if not self.router.is_available:
            critical = sum(1 for f in findings if str(f.get("severity", "")).lower() == "critical")
            high = sum(1 for f in findings if str(f.get("severity", "")).lower() == "high")
            return NarrativeResult(
                executive_summary=(
                    f"V-8 Cortex analyzed {len(findings)} validated findings on {target_url}. "
                    f"The target currently shows {critical} critical and {high} high-risk issues "
                    "that may enable account takeover, data exposure, or remote execution."
                ),
                remediation_roadmap=[
                    "Patch critical input validation and command execution paths first.",
                    "Enforce strict authz checks to stop IDOR and privilege escalation.",
                    "Add centralized logging, monitoring, and regression security tests.",
                ],
            )

        finding_summaries = [
            f"- type={f.get('type')} severity={f.get('severity')} url={str(f.get('url', ''))[:100]}"
            for f in findings[:40]
        ]
        chain_summaries = [
            f"- {c.get('name', c.get('chain_name', 'chain'))}: {c.get('impact', c.get('final_impact', ''))}"
            for c in chains[:10]
        ]
        prompt = (
            f"Target: {target_url}\n"
            f"Validated findings: {len(findings)}\n\n"
            f"Findings:\n" + "\n".join(finding_summaries) + "\n\n"
            f"Chains:\n" + ("\n".join(chain_summaries) if chain_summaries else "- none")
        )

        trace.add("narrator", "Generating executive narrative...", "conclusion")
        response = await self.router.ask(
            prompt=prompt,
            system_prompt=NARRATOR_SYSTEM,
            temperature=0.2,
            max_tokens=2500,
            json_mode=True,
        )
        if not response.success:
            trace.add("narrator", f"Narrative generation failed: {response.error}", "dismissed")
            return NarrativeResult()

        data = response.get_json()
        trace.add("narrator", "Narrative generated successfully.", "confirmed")
        return NarrativeResult(
            executive_summary=data.get("executive_summary", ""),
            risk_matrix=data.get("risk_matrix", []),
            attack_narratives=data.get("attack_narratives", []),
            remediation_roadmap=data.get("remediation_roadmap", []),
        )

