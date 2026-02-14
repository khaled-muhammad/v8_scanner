"""
V-8 AI Brain Flask API Routes.

POST /api/v8/ai/plan       -- Generate AI scan plan
POST /api/v8/ai/analyze    -- Analyze HTTP response
POST /api/v8/ai/craft-payload -- Generate targeted payloads
POST /api/v8/ai/chain      -- Find exploitation chains
POST /api/v8/ai/smart-scan -- Full AI-driven scan
"""

import asyncio
import json
import logging
import os
from typing import Any

from flask import Blueprint, jsonify, request

logger = logging.getLogger(__name__)

v8_ai_bp = Blueprint("v8_ai", __name__)


def _run_async(coro):
    """Run async coroutine from Flask sync context."""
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


async def _get_brain(data: dict):
    """Create and initialize a V8Brain from request data."""
    from src.ai.brain import V8Brain

    brain = V8Brain(
        gemini_api_key=data.get("api_key") or os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"),
        openai_api_key=data.get("api_key") or os.getenv("OPENAI_API_KEY"),
        preferred_provider=data.get("provider"),
    )
    await brain.initialize()
    return brain


@v8_ai_bp.route("/api/v8/ai/plan", methods=["POST"])
def ai_plan_scan():
    """Generate an AI-powered scan plan for a target URL."""
    try:
        data = request.json or {}
        target_url = data.get("target_url", "")
        if not target_url:
            return jsonify({"error": "target_url is required"}), 400

        async def _plan():
            brain = await _get_brain(data)
            if not brain.is_active:
                return {"error": "No LLM provider available. Set GEMINI_API_KEY, OPENAI_API_KEY, or run Ollama."}

            # Quick probe
            import httpx
            headers, body, status = None, None, None
            try:
                async with httpx.AsyncClient(verify=False, timeout=15.0) as client:
                    resp = await client.get(target_url)
                    headers = dict(resp.headers)
                    body = resp.text[:5000]
                    status = resp.status_code
            except Exception:
                pass

            plan = await brain.plan_scan(target_url, headers, body, status)
            await brain.close()

            return {
                "target": target_url,
                "provider": brain.provider,
                "tech_stack": plan.tech_stack,
                "attack_surface": plan.attack_surface,
                "scanner_priority": plan.scanner_priority,
                "evasion_strategy": plan.evasion_strategy,
                "crawl_strategy": plan.crawl_strategy,
                "risk_assessment": plan.risk_assessment,
            }

        result = _run_async(_plan())
        return jsonify(result)

    except Exception as e:
        logger.error(f"AI plan error: {e}")
        return jsonify({"error": str(e)}), 500


@v8_ai_bp.route("/api/v8/ai/analyze", methods=["POST"])
def ai_analyze_response():
    """Analyze an HTTP response for vulnerabilities."""
    try:
        data = request.json or {}
        url = data.get("url", "")
        status_code = data.get("status_code", 200)
        if not url:
            return jsonify({"error": "url is required"}), 400

        async def _analyze():
            brain = await _get_brain(data)
            if not brain.is_active:
                return {"error": "No LLM provider available"}

            result = await brain.analyze_response(
                url=url,
                status_code=status_code,
                headers=data.get("headers", {}),
                body=data.get("body", "")[:3000],
                payload_sent=data.get("payload_sent", ""),
                param_tested=data.get("param_tested", ""),
            )
            await brain.close()

            return {
                "anomalies": result.anomalies,
                "waf_indicators": result.waf_indicators,
                "vuln_indicators": result.vuln_indicators,
                "tech_fingerprints": result.tech_fingerprints,
                "recommendations": result.recommendations,
            }

        result = _run_async(_analyze())
        return jsonify(result)

    except Exception as e:
        logger.error(f"AI analyze error: {e}")
        return jsonify({"error": str(e)}), 500


@v8_ai_bp.route("/api/v8/ai/craft-payload", methods=["POST"])
def ai_craft_payload():
    """Generate targeted vulnerability payloads."""
    try:
        data = request.json or {}
        vuln_type = data.get("vuln_type", "")
        target_url = data.get("target_url", "")
        if not vuln_type:
            return jsonify({"error": "vuln_type is required"}), 400

        async def _craft():
            brain = await _get_brain(data)
            if not brain.is_active:
                return {"error": "No LLM provider available"}

            if data.get("waf_type"):
                brain._waf_type = data["waf_type"]

            result = await brain.craft_payloads(
                vuln_type=vuln_type,
                target_url=target_url,
                param_name=data.get("param_name", ""),
                count=data.get("count", 10),
            )
            await brain.close()

            return {
                "vuln_type": vuln_type,
                "param": data.get("param_name", ""),
                "count": len(result.payloads),
                "strategy_notes": result.strategy_notes,
                "payloads": [
                    {
                        "payload": p.payload,
                        "technique": p.technique,
                        "encoding": p.encoding,
                        "confidence": p.confidence,
                    }
                    for p in result.payloads
                ],
            }

        result = _run_async(_craft())
        return jsonify(result)

    except Exception as e:
        logger.error(f"AI craft-payload error: {e}")
        return jsonify({"error": str(e)}), 500


@v8_ai_bp.route("/api/v8/ai/chain", methods=["POST"])
def ai_chain_vulns():
    """Analyze findings for exploitation chains."""
    try:
        data = request.json or {}
        findings = data.get("findings", [])
        target_url = data.get("target_url", "")
        if not findings:
            return jsonify({"error": "findings array is required"}), 400

        async def _chain():
            brain = await _get_brain(data)
            if not brain.is_active:
                return {"error": "No LLM provider available"}

            result = await brain.analyze_chains(findings, target_url)
            await brain.close()

            return {
                "target": target_url,
                "chains_found": len(result.chains),
                "highest_impact_chain": result.highest_impact_chain,
                "overall_risk": result.overall_risk,
                "chains": [
                    {
                        "name": c.name,
                        "severity": c.severity,
                        "confidence": c.confidence,
                        "steps": [
                            {"step": s.step, "vuln_type": s.vuln_type, "action": s.action}
                            for s in c.steps
                        ],
                        "impact": c.impact,
                    }
                    for c in result.chains
                ],
                "recommendations": result.recommendations,
            }

        result = _run_async(_chain())
        return jsonify(result)

    except Exception as e:
        logger.error(f"AI chain error: {e}")
        return jsonify({"error": str(e)}), 500


@v8_ai_bp.route("/api/v8/ai/smart-scan", methods=["POST"])
def ai_smart_scan():
    """Full AI-driven vulnerability scan."""
    try:
        data = request.json or {}
        target_url = data.get("target_url", "")
        if not target_url:
            return jsonify({"error": "target_url is required"}), 400

        async def _scan():
            from src.core.config import ScannerConfig

            config = ScannerConfig(
                target_url=target_url,
                enable_ai_brain=True,
                ai_provider=data.get("provider"),
                ai_api_key=data.get("api_key"),
            )

            try:
                from src.orchestration.orchestrator import ScanOrchestrator
                orchestrator = ScanOrchestrator(config)
                result = await orchestrator.run()
                return {
                    "target": target_url,
                    "status": "completed",
                    "ai_powered": True,
                    "findings_count": len(result.findings) if hasattr(result, 'findings') else 0,
                    "findings": result.findings[:50] if hasattr(result, 'findings') else [],
                    "duration": result.duration_seconds if hasattr(result, 'duration_seconds') else 0,
                }
            except Exception as e:
                return {"error": str(e), "target": target_url}

        result = _run_async(_scan())
        return jsonify(result, default=str)

    except Exception as e:
        logger.error(f"AI smart-scan error: {e}")
        return jsonify({"error": str(e)}), 500
