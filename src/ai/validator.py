"""
AI validator for finding deduplication and false-positive reduction.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

from src.ai.providers.router import ProviderRouter
from src.ai.reasoning import ReasoningTrace

VALIDATOR_SYSTEM = """You are V-8 Cortex Validation Engine.
You receive grouped vulnerability findings from a scanner.
Classify each group as one of:
- true_positive
- false_positive
- duplicate

Respond with JSON:
{
  "groups": [
    {
      "group_id": "string",
      "verdict": "true_positive|false_positive|duplicate",
      "confidence": 0.0,
      "reasoning": "short explanation"
    }
  ]
}

Rules:
- Be strict: duplicates and noisy repetitions should not stay as separate findings.
- Use endpoint semantics (for example command injection endpoints can emit messages that look like SQL errors).
- Keep reasoning concise and concrete.
"""


@dataclass
class ValidationMetrics:
    raw_findings: int = 0
    validated_findings: int = 0
    false_positives: int = 0
    duplicates_removed: int = 0
    true_positives: int = 0


@dataclass
class ValidationResult:
    validated_findings: List[Dict[str, Any]] = field(default_factory=list)
    dismissed_findings: List[Dict[str, Any]] = field(default_factory=list)
    metrics: ValidationMetrics = field(default_factory=ValidationMetrics)
    reasoning: List[Dict[str, Any]] = field(default_factory=list)


class AIValidator:
    def __init__(self, router: ProviderRouter):
        self.router = router

    @staticmethod
    def _group_key(f: Dict[str, Any]) -> str:
        url = f.get("url", "")
        ftype = f.get("type", "unknown")
        param = f.get("param", "")
        endpoint = url.split("?")[0]
        return f"{ftype}|{endpoint}|{param}"

    def _group_findings(self, findings: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
        grouped: Dict[str, List[Dict[str, Any]]] = {}
        for finding in findings:
            key = self._group_key(finding)
            grouped.setdefault(key, []).append(finding)
        return grouped

    async def _ai_classify_groups(
        self,
        grouped: Dict[str, List[Dict[str, Any]]],
        trace: ReasoningTrace,
    ) -> Dict[str, Dict[str, Any]]:
        if not self.router.is_available:
            return {}

        summaries = []
        for idx, (group_id, items) in enumerate(grouped.items(), start=1):
            sample = items[0]
            summaries.append(
                f"{idx}. group_id={group_id}\n"
                f"   count={len(items)} type={sample.get('type')} severity={sample.get('severity')}\n"
                f"   sample_url={sample.get('url')}\n"
                f"   sample_payload={str(sample.get('payload', ''))[:80]}\n"
                f"   sample_evidence={str(sample.get('evidence', ''))[:120]}"
            )

        prompt = (
            "Classify these finding groups:\n\n"
            + "\n\n".join(summaries[:80])
        )

        trace.add("validator", "Requesting AI validation for grouped findings...", "conclusion")
        response = await self.router.ask(
            prompt=prompt,
            system_prompt=VALIDATOR_SYSTEM,
            temperature=0.1,
            max_tokens=4096,
            json_mode=True,
        )
        if not response.success:
            trace.add("validator", f"AI validation failed: {response.error}", "dismissed")
            return {}

        data = response.get_json()
        verdicts: Dict[str, Dict[str, Any]] = {}
        for entry in data.get("groups", []):
            group_id = entry.get("group_id")
            if not group_id:
                continue
            verdicts[group_id] = entry
        return verdicts

    async def validate(
        self,
        findings: List[Dict[str, Any]],
        trace: ReasoningTrace,
    ) -> ValidationResult:
        result = ValidationResult()
        result.metrics.raw_findings = len(findings)
        grouped = self._group_findings(findings)
        ai_verdicts = await self._ai_classify_groups(grouped, trace)

        for group_id, items in grouped.items():
            primary = dict(items[0])
            duplicate_count = max(0, len(items) - 1)
            verdict_info = ai_verdicts.get(group_id, {})
            verdict = verdict_info.get("verdict")
            confidence = float(verdict_info.get("confidence", primary.get("confidence", 0.75)))
            reasoning = verdict_info.get("reasoning", "")

            # Deterministic fallback when AI does not classify this group.
            if not verdict:
                # Heuristic: mass repetition of same key likely duplicates.
                verdict = "duplicate" if len(items) >= 4 else "true_positive"
                if "sql injection" in str(primary.get("type", "")).lower() and "/api/ping" in str(primary.get("url", "")):
                    verdict = "false_positive"
                    reasoning = "Endpoint appears command-injection oriented; SQL-like errors are likely misleading."

            primary["ai_validation"] = {
                "group_id": group_id,
                "verdict": verdict,
                "confidence": confidence,
                "reasoning": reasoning,
                "group_size": len(items),
            }

            result.reasoning.append(
                {
                    "group_id": group_id,
                    "verdict": verdict,
                    "confidence": confidence,
                    "reasoning": reasoning,
                    "group_size": len(items),
                }
            )

            if verdict == "false_positive":
                result.metrics.false_positives += len(items)
                result.dismissed_findings.extend(items)
                trace.add("validator", f"Dismissed {len(items)} findings in group {group_id}", "dismissed")
                continue

            # Keep one representative for duplicates, keep representative for true_positive.
            primary["ai_validated"] = True
            result.validated_findings.append(primary)
            result.metrics.duplicates_removed += duplicate_count
            result.metrics.true_positives += 1
            if duplicate_count > 0:
                trace.add("validator", f"Merged {duplicate_count} duplicates in {group_id}", "conclusion")
            else:
                trace.add("validator", f"Validated group {group_id} as {verdict}", "confirmed")

        result.metrics.validated_findings = len(result.validated_findings)
        return result

