"""
V-8 AI Brain MCP Tools.

Exposes AI-powered capabilities via MCP:
- v8_ai_plan_scan: Generate an AI scan plan
- v8_ai_analyze_response: Analyze HTTP responses
- v8_ai_craft_payload: Generate targeted payloads
- v8_ai_chain_vulns: Find exploitation chains
- v8_ai_smart_scan: Full AI-driven scan
"""

import asyncio
import json
import logging
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


def _async_run(coro):
    """Run async code from sync MCP context."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor() as pool:
                future = pool.submit(asyncio.run, coro)
                return future.result(timeout=120)
        return loop.run_until_complete(coro)
    except RuntimeError:
        return asyncio.run(coro)


async def _get_brain(
    provider: Optional[str] = None,
    api_key: Optional[str] = None,
):
    """Get or create a V8Brain instance."""
    from src.ai.brain import V8Brain
    import os

    brain = V8Brain(
        gemini_api_key=api_key or os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"),
        openai_api_key=api_key or os.getenv("OPENAI_API_KEY"),
        preferred_provider=provider,
    )
    await brain.initialize()
    return brain


def register_v8_ai_tools(mcp):
    """Register AI Brain MCP tools."""

    @mcp.tool()
    def v8_ai_plan_scan(
        target_url: str,
        provider: str = "",
        api_key: str = "",
    ) -> str:
        """
        [V-8 AI] Generate an intelligent scan plan for a target URL.

        Uses LLM to analyze the target and create a prioritized scan strategy:
        - Technology stack detection
        - Attack surface mapping
        - Scanner prioritization
        - Evasion strategy recommendations
        - Crawl strategy

        Args:
            target_url: The target URL to plan a scan for
            provider: LLM provider (gemini/openai/ollama) or empty for auto
            api_key: API key for the provider (or use env vars)

        Returns:
            JSON scan plan with tech stack, scanner priority, evasion strategy
        """
        async def _plan():
            brain = await _get_brain(provider or None, api_key or None)
            if not brain.is_active:
                return json.dumps({"error": "No LLM provider available. Set GEMINI_API_KEY, OPENAI_API_KEY, or run Ollama."})

            import httpx
            async with httpx.AsyncClient(verify=False, timeout=15.0) as client:
                try:
                    resp = await client.get(target_url)
                    headers = dict(resp.headers)
                    body = resp.text[:5000]
                    status = resp.status_code
                except Exception:
                    headers, body, status = None, None, None

            plan = await brain.plan_scan(target_url, headers, body, status)
            await brain.close()

            return json.dumps({
                "target": target_url,
                "provider": brain.provider,
                "tech_stack": plan.tech_stack,
                "attack_surface": plan.attack_surface,
                "scanner_priority": plan.scanner_priority,
                "evasion_strategy": plan.evasion_strategy,
                "crawl_strategy": plan.crawl_strategy,
                "risk_assessment": plan.risk_assessment,
            }, indent=2)

        return _async_run(_plan())

    @mcp.tool()
    def v8_ai_analyze_response(
        url: str,
        status_code: int,
        headers_json: str = "{}",
        body: str = "",
        payload_sent: str = "",
        param_tested: str = "",
        provider: str = "",
        api_key: str = "",
    ) -> str:
        """
        [V-8 AI] Analyze an HTTP response for vulnerabilities and anomalies.

        Feed an HTTP response to the AI for:
        - Anomaly detection
        - WAF identification
        - Vulnerability indicators
        - Technology fingerprinting

        Args:
            url: The URL that was requested
            status_code: HTTP status code
            headers_json: Response headers as JSON string
            body: Response body (first 3000 chars recommended)
            payload_sent: The payload that was sent
            param_tested: The parameter that was tested
            provider: LLM provider
            api_key: API key

        Returns:
            JSON analysis with anomalies, WAF info, vuln indicators
        """
        async def _analyze():
            brain = await _get_brain(provider or None, api_key or None)
            if not brain.is_active:
                return json.dumps({"error": "No LLM provider available"})

            try:
                headers = json.loads(headers_json)
            except json.JSONDecodeError:
                headers = {}

            result = await brain.analyze_response(
                url=url,
                status_code=status_code,
                headers=headers,
                body=body[:3000],
                payload_sent=payload_sent,
                param_tested=param_tested,
            )
            await brain.close()

            return json.dumps({
                "anomalies": result.anomalies,
                "waf_indicators": result.waf_indicators,
                "vuln_indicators": result.vuln_indicators,
                "tech_fingerprints": result.tech_fingerprints,
                "recommendations": result.recommendations,
            }, indent=2)

        return _async_run(_analyze())

    @mcp.tool()
    def v8_ai_craft_payload(
        vuln_type: str,
        target_url: str,
        param_name: str = "",
        waf_type: str = "",
        count: int = 10,
        provider: str = "",
        api_key: str = "",
    ) -> str:
        """
        [V-8 AI] Generate targeted vulnerability payloads using AI.

        Creates context-aware payloads tailored to the target's:
        - Technology stack
        - WAF type
        - Parameter context
        - Vulnerability type

        Args:
            vuln_type: Type of vulnerability (sqli, xss, ssrf, lfi, rce, csrf, etc.)
            target_url: Target URL
            param_name: Parameter name being tested
            waf_type: Detected WAF type (cloudflare, akamai, etc.)
            count: Number of payloads to generate
            provider: LLM provider
            api_key: API key

        Returns:
            JSON with generated payloads, techniques, and strategy notes
        """
        async def _craft():
            brain = await _get_brain(provider or None, api_key or None)
            if not brain.is_active:
                return json.dumps({"error": "No LLM provider available"})

            if waf_type:
                brain._waf_type = waf_type

            result = await brain.craft_payloads(
                vuln_type=vuln_type,
                target_url=target_url,
                param_name=param_name,
                count=count,
            )
            await brain.close()

            return json.dumps({
                "vuln_type": vuln_type,
                "param": param_name,
                "count": len(result.payloads),
                "strategy_notes": result.strategy_notes,
                "payloads": [
                    {
                        "payload": p.payload,
                        "technique": p.technique,
                        "encoding": p.encoding,
                        "evasion_notes": p.evasion_notes,
                        "confidence": p.confidence,
                    }
                    for p in result.payloads
                ],
            }, indent=2)

        return _async_run(_craft())

    @mcp.tool()
    def v8_ai_chain_vulns(
        findings_json: str,
        target_url: str,
        provider: str = "",
        api_key: str = "",
    ) -> str:
        """
        [V-8 AI] Analyze vulnerability findings for exploitation chains.

        Takes scan findings and identifies multi-step exploitation paths:
        - SSRF -> metadata -> credentials -> RCE
        - XSS -> session hijack -> admin access
        - SQLi -> data dump -> credential reuse

        Args:
            findings_json: JSON array of vulnerability findings
            target_url: Target URL
            provider: LLM provider
            api_key: API key

        Returns:
            JSON with exploitation chains, impact analysis, recommendations
        """
        async def _chain():
            brain = await _get_brain(provider or None, api_key or None)
            if not brain.is_active:
                return json.dumps({"error": "No LLM provider available"})

            try:
                findings = json.loads(findings_json)
            except json.JSONDecodeError:
                return json.dumps({"error": "Invalid findings JSON"})

            result = await brain.analyze_chains(findings, target_url)
            await brain.close()

            return json.dumps({
                "target": target_url,
                "total_findings": len(findings),
                "chains_found": len(result.chains),
                "highest_impact_chain": result.highest_impact_chain,
                "overall_risk": result.overall_risk,
                "chains": [
                    {
                        "name": c.name,
                        "severity": c.severity,
                        "confidence": c.confidence,
                        "steps": [
                            {"step": s.step, "vuln_type": s.vuln_type, "action": s.action, "result": s.result}
                            for s in c.steps
                        ],
                        "impact": c.impact,
                        "prerequisites": c.prerequisites,
                    }
                    for c in result.chains
                ],
                "recommendations": result.recommendations,
            }, indent=2)

        return _async_run(_chain())

    @mcp.tool()
    def v8_ai_smart_scan(
        target_url: str,
        provider: str = "",
        api_key: str = "",
    ) -> str:
        """
        [V-8 AI] Full AI-driven vulnerability scan.

        Orchestrates the complete scan lifecycle with AI:
        1. AI-powered scan planning (tech stack, attack surface)
        2. Automated scanning with V-8 engines
        3. AI analysis of results
        4. Exploitation chain discovery

        Args:
            target_url: Target URL to scan
            provider: LLM provider
            api_key: API key

        Returns:
            JSON with complete scan results including AI analysis
        """
        async def _smart_scan():
            from src.core.config import ScannerConfig

            config = ScannerConfig(
                target_url=target_url,
                enable_ai_brain=True,
                ai_provider=provider or None,
                ai_api_key=api_key or None,
            )

            try:
                from src.orchestration.orchestrator import ScanOrchestrator
                orchestrator = ScanOrchestrator(config)
                result = await orchestrator.run()

                return json.dumps({
                    "target": target_url,
                    "status": "completed",
                    "ai_powered": True,
                    "findings_count": len(result.findings) if hasattr(result, 'findings') else 0,
                    "findings": result.findings[:50] if hasattr(result, 'findings') else [],
                    "duration": result.duration_seconds if hasattr(result, 'duration_seconds') else 0,
                }, indent=2, default=str)
            except Exception as e:
                return json.dumps({"error": str(e), "target": target_url})

        return _async_run(_smart_scan())
