"""
Autonomous AI probing agent (bounded ReAct loop).
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List
from urllib.parse import urlencode

from src.ai.providers.router import ProviderRouter
from src.ai.reasoning import ReasoningTrace

AGENT_SYSTEM = """You are V-8 Cortex Autonomous Agent.
You operate in a bounded loop and must propose exactly one next HTTP action each step.

Respond with JSON:
{
  "action": "get|post|stop",
  "url": "absolute url",
  "params": {"k":"v"},
  "data": {"k":"v"},
  "reasoning": "why this next step matters",
  "suspected_type": "sqli|xss|rce|idor|ssrf|csrf|lfi|jwt|other"
}
"""


@dataclass
class AgentResult:
    findings: List[Dict[str, Any]] = field(default_factory=list)
    steps_taken: int = 0


class AIAgent:
    def __init__(self, router: ProviderRouter):
        self.router = router

    async def run(
        self,
        client: Any,
        target_url: str,
        max_steps: int,
        trace: ReasoningTrace,
    ) -> AgentResult:
        result = AgentResult()
        if not self.router.is_available or not client:
            return result

        last_observation = f"Starting from target: {target_url}"

        for step in range(1, max_steps + 1):
            prompt = (
                f"Step {step}/{max_steps}\n"
                f"Last observation:\n{last_observation}\n\n"
                "Choose one next action."
            )
            response = await self.router.ask(
                prompt=prompt,
                system_prompt=AGENT_SYSTEM,
                temperature=0.2,
                max_tokens=900,
                json_mode=True,
            )
            if not response.success:
                trace.add("agent", f"Step {step}: AI action failed: {response.error}", "dismissed")
                break

            action = response.get_json()
            op = str(action.get("action", "stop")).lower()
            url = str(action.get("url", target_url))
            params = action.get("params", {}) if isinstance(action.get("params"), dict) else {}
            data = action.get("data", {}) if isinstance(action.get("data"), dict) else {}
            suspected = str(action.get("suspected_type", "other"))
            reason = str(action.get("reasoning", ""))

            trace.add("agent", f"Step {step}: {op.upper()} {url} ({reason})", "thinking")
            if op == "stop":
                trace.add("agent", f"Stopped at step {step}", "conclusion")
                result.steps_taken = step
                break

            try:
                if op == "post":
                    resp = await client.post(url, data=data)
                else:
                    resp = await client.get(url, params=params)
            except Exception as e:
                last_observation = f"Request failed: {e}"
                continue

            if not resp:
                last_observation = "No response object received."
                continue

            body = resp.text if hasattr(resp, "text") and resp.text else ""
            status = getattr(resp, "status_code", 0)
            observed_reflection = any(v and str(v) in body for v in list(params.values())[:3] + list(data.values())[:3])

            # Lightweight finding extraction heuristic from autonomous probing.
            if status >= 500 or observed_reflection:
                finding = {
                    "type": f"ai_agent_{suspected}",
                    "url": str(resp.url) if getattr(resp, "url", None) else url,
                    "severity": "medium" if status < 500 else "high",
                    "param": ",".join((list(params.keys()) + list(data.keys()))[:3]),
                    "payload": urlencode(params or data)[:200],
                    "description": f"AI agent observed suspicious response while testing {suspected}.",
                    "evidence": body[:800],
                    "scanner": "ai_agent",
                    "confidence": 0.6,
                }
                result.findings.append(finding)
                trace.add("agent", f"Potential finding generated ({suspected})", "confirmed")

            last_observation = (
                f"HTTP {status} from {url}. "
                f"Body preview: {body[:500]}"
            )
            result.steps_taken = step

        return result

