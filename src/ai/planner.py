"""
AI Scan Planner.

Analyzes a target URL using LLM intelligence to:
- Identify technology stack
- Map the attack surface
- Prioritize scanners
- Create an optimized scan plan
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from src.ai.providers.router import ProviderRouter

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are V-8, an elite AI-powered vulnerability scanner brain.
You analyze web targets and create surgical scan plans.

You MUST respond in valid JSON with this exact schema:
{
  "tech_stack": {
    "web_server": "string or null",
    "framework": "string or null",
    "language": "string or null",
    "cms": "string or null",
    "waf": "string or null",
    "cdn": "string or null",
    "database": "string or null",
    "js_frameworks": ["list of frontend frameworks"],
    "other": ["other technologies detected"]
  },
  "attack_surface": {
    "has_query_params": true/false,
    "has_forms": true/false,
    "has_api": true/false,
    "has_auth": true/false,
    "has_file_upload": true/false,
    "has_redirects": true/false,
    "has_websockets": true/false,
    "interesting_headers": ["list"],
    "interesting_cookies": ["list"],
    "notes": "free text observations"
  },
  "scanner_priority": ["ordered list of scanner names: sqli, xss, ssrf, lfi, rce, csrf, idor, jwt, bac, open_redirect"],
  "evasion_strategy": {
    "recommended_level": 1-10,
    "recommended_tls_fingerprint": "chrome120 or firefox120 or safari17",
    "waf_bypass_notes": "specific bypass strategy for detected WAF",
    "encoding_chain": ["list of encoding techniques to chain"]
  },
  "crawl_strategy": {
    "recommended_depth": 1-5,
    "needs_js_rendering": true/false,
    "needs_auth": true/false,
    "spa_detected": true/false
  },
  "risk_assessment": "brief assessment of overall risk level and why"
}"""


@dataclass
class ScanPlan:
    """AI-generated scan plan."""
    tech_stack: Dict[str, Any] = field(default_factory=dict)
    attack_surface: Dict[str, Any] = field(default_factory=dict)
    scanner_priority: List[str] = field(default_factory=list)
    evasion_strategy: Dict[str, Any] = field(default_factory=dict)
    crawl_strategy: Dict[str, Any] = field(default_factory=dict)
    risk_assessment: str = ""
    raw_response: Dict[str, Any] = field(default_factory=dict)

    def get_enabled_scanners(self) -> List[str]:
        """Return scanner priority list, or default if empty."""
        if self.scanner_priority:
            return self.scanner_priority
        return ["sqli", "xss", "ssrf", "lfi", "rce", "csrf", "idor", "jwt"]

    def get_evasion_level(self) -> int:
        return self.evasion_strategy.get("recommended_level", 3)

    def get_crawl_depth(self) -> int:
        return self.crawl_strategy.get("recommended_depth", 3)

    def needs_js_crawler(self) -> bool:
        return self.crawl_strategy.get("needs_js_rendering", False)


class ScanPlanner:
    """
    AI-powered scan planner.

    Given a target URL and initial recon data, uses an LLM to create
    an intelligent scan plan that prioritizes the right scanners and
    evasion techniques for the target.
    """

    def __init__(self, router: ProviderRouter):
        self.router = router

    async def plan(
        self,
        target_url: str,
        initial_response_headers: Optional[Dict[str, str]] = None,
        initial_response_body: Optional[str] = None,
        status_code: Optional[int] = None,
    ) -> ScanPlan:
        """
        Create an AI-powered scan plan for a target.

        Args:
            target_url: The target URL
            initial_response_headers: HTTP response headers from initial probe
            initial_response_body: First 5000 chars of response body
            status_code: HTTP status code from initial probe

        Returns:
            ScanPlan with prioritized scanners, evasion strategy, etc.
        """
        if not self.router.is_available:
            logger.info("AI Brain not available, using default scan plan")
            return ScanPlan()

        # Build context for the LLM
        context_parts = [f"Target URL: {target_url}"]

        if status_code:
            context_parts.append(f"HTTP Status: {status_code}")

        if initial_response_headers:
            header_str = "\n".join(f"  {k}: {v}" for k, v in initial_response_headers.items())
            context_parts.append(f"Response Headers:\n{header_str}")

        if initial_response_body:
            # Truncate body to avoid token limits
            body = initial_response_body[:5000]
            context_parts.append(f"Response Body (first 5000 chars):\n{body}")

        prompt = (
            "Analyze this web target and create a scan plan.\n\n"
            + "\n\n".join(context_parts)
        )

        response = await self.router.ask(
            prompt=prompt,
            system_prompt=SYSTEM_PROMPT,
            temperature=0.2,
            max_tokens=4096,
            json_mode=True,
        )

        if not response.success:
            logger.warning(f"AI Planner failed: {response.error}")
            return ScanPlan()

        data = response.get_json()
        logger.info(f"AI Planner: generated scan plan for {target_url}")

        return ScanPlan(
            tech_stack=data.get("tech_stack", {}),
            attack_surface=data.get("attack_surface", {}),
            scanner_priority=data.get("scanner_priority", []),
            evasion_strategy=data.get("evasion_strategy", {}),
            crawl_strategy=data.get("crawl_strategy", {}),
            risk_assessment=data.get("risk_assessment", ""),
            raw_response=data,
        )
