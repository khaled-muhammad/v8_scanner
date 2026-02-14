"""
V-8 Native Scanner Routes

Flask API routes that invoke V-8's custom-built scanning engines directly.
These bypass external CLI tools and use V-8's SmartClient, EvasionPipeline,
and OOB detection natively.
"""

import asyncio
import logging
from flask import Blueprint, request, jsonify

logger = logging.getLogger(__name__)

v8_native_bp = Blueprint("v8_native", __name__, url_prefix="/api/v8")

# ── V-8 engine imports ─────────────────────────────────────────────────────

try:
    from src.core.config import ScannerConfig
    from src.http.smart_client import create_smart_client
    from src.orchestration.scanner_loader import create_scanner, SCANNER_MAP
    from src.orchestration.orchestrator import ScanOrchestrator
    from src.evasion.pipeline import EvasionPipeline
    from src.evasion.waf_prober import WAFProber
    V8_AVAILABLE = True
except ImportError as e:
    V8_AVAILABLE = False
    logger.warning(f"V-8 native engine not available for API routes: {e}")


def _run_async(coro):
    """Run async coroutine from Flask's sync context."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    if loop and loop.is_running():
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor() as pool:
            return pool.submit(asyncio.run, coro).result()
    else:
        return asyncio.run(coro)


def _build_config(data: dict) -> "ScannerConfig":
    """Build ScannerConfig from request JSON."""
    return ScannerConfig(
        target_url=data.get("target_url", ""),
        enable_evasion=data.get("enable_evasion", True),
        evasion_level=data.get("evasion_level", 3),
        concurrency=data.get("concurrency", 10),
        timeout=data.get("timeout", 30.0),
        auth_header=data.get("auth_header") or None,
        auth_cookie=data.get("auth_cookie") or None,
        proxy=data.get("proxy") or None,
        enable_crawl=data.get("enable_crawl", False),
        crawl_depth=data.get("crawl_depth", 3),
        crawl_max_urls=data.get("crawl_max_urls", 200),
        tls_fingerprint=data.get("tls_fingerprint", "chrome120"),
        adaptive_mode=data.get("adaptive_mode", False),
    )


# ── Individual scanner endpoints ───────────────────────────────────────────

@v8_native_bp.route("/scan/<scanner_name>", methods=["POST"])
def run_scanner(scanner_name):
    """
    Run a single V-8 scanner against a target.
    
    POST /api/v8/scan/<scanner_name>
    Body: { "target_url": "...", "enable_evasion": true, ... }
    
    Valid scanner names: sqli, xss, rce, lfi, ssrf, idor, jwt, csrf, bac, open_redirect
    """
    if not V8_AVAILABLE:
        return jsonify({"success": False, "error": "V-8 engine not available"}), 503

    if scanner_name not in SCANNER_MAP:
        return jsonify({
            "success": False,
            "error": f"Unknown scanner: {scanner_name}",
            "available": list(SCANNER_MAP.keys()),
        }), 400

    data = request.get_json(force=True, silent=True) or {}
    target_url = data.get("target_url", "")
    if not target_url:
        return jsonify({"success": False, "error": "target_url is required"}), 400

    config = _build_config(data)

    async def _run():
        client = await create_smart_client(config)
        try:
            scanner = await create_scanner(scanner_name, config, client)
            if not scanner:
                return {"success": False, "error": f"Failed to load scanner: {scanner_name}"}
            findings = await scanner.execute(target_url) or []
            return {
                "success": True,
                "scanner": scanner_name,
                "target": target_url,
                "evasion_enabled": config.enable_evasion,
                "findings_count": len(findings),
                "findings": findings[:200],
            }
        finally:
            await client.close()

    try:
        result = _run_async(_run())
        return jsonify(result)
    except Exception as e:
        logger.error(f"V-8 scan error ({scanner_name}): {e}")
        return jsonify({"success": False, "error": str(e)}), 500


# ── Full orchestrated scan ─────────────────────────────────────────────────

@v8_native_bp.route("/scan", methods=["POST"])
def run_full_scan():
    """
    Run the full V-8 scan orchestrator (all enabled scanners + crawling).
    
    POST /api/v8/scan
    Body: {
        "target_url": "...",
        "enable_sqli": true, "enable_xss": true, ...
        "enable_crawl": true, "crawl_depth": 3,
        "enable_evasion": true, "evasion_level": 3,
        "concurrency": 10
    }
    """
    if not V8_AVAILABLE:
        return jsonify({"success": False, "error": "V-8 engine not available"}), 503

    data = request.get_json(force=True, silent=True) or {}
    target_url = data.get("target_url", "")
    if not target_url:
        return jsonify({"success": False, "error": "target_url is required"}), 400

    config = ScannerConfig(
        target_url=target_url,
        enable_sqli=data.get("enable_sqli", True),
        enable_xss=data.get("enable_xss", True),
        enable_rce=data.get("enable_rce", True),
        enable_lfi=data.get("enable_lfi", True),
        enable_ssrf=data.get("enable_ssrf", True),
        enable_idor=data.get("enable_idor", True),
        enable_jwt=data.get("enable_jwt", True),
        enable_csrf=data.get("enable_csrf", True),
        enable_evasion=data.get("enable_evasion", True),
        evasion_level=data.get("evasion_level", 3),
        enable_crawl=data.get("enable_crawl", True),
        crawl_depth=data.get("crawl_depth", 3),
        crawl_max_urls=data.get("crawl_max_urls", 500),
        concurrency=data.get("concurrency", 10),
        timeout=data.get("timeout", 30.0),
        auth_header=data.get("auth_header") or None,
        auth_cookie=data.get("auth_cookie") or None,
        proxy=data.get("proxy") or None,
        tls_fingerprint=data.get("tls_fingerprint", "chrome120"),
        adaptive_mode=data.get("adaptive_mode", False),
    )

    findings_live = []

    def on_finding(f):
        findings_live.append(f)

    async def _run():
        orchestrator = ScanOrchestrator(config, on_finding=on_finding)
        return await orchestrator.run()

    try:
        result = _run_async(_run())
        return jsonify({
            "success": True,
            "target": target_url,
            "modules_used": config.get_enabled_modules(),
            "urls_crawled": result.urls_crawled,
            "urls_scanned": result.urls_scanned,
            "duration_seconds": round(result.duration_seconds, 2),
            "findings_count": result.findings_count,
            "findings": result.findings[:500],
            "aborted": result.aborted,
            "error": result.error,
        })
    except Exception as e:
        logger.error(f"V-8 full scan error: {e}")
        return jsonify({"success": False, "error": str(e)}), 500


# ── WAF detection ──────────────────────────────────────────────────────────

@v8_native_bp.route("/waf-detect", methods=["POST"])
def detect_waf():
    """
    Detect WAF protecting a target using V-8's WAFProber.
    
    POST /api/v8/waf-detect
    Body: { "target_url": "..." }
    """
    if not V8_AVAILABLE:
        return jsonify({"success": False, "error": "V-8 engine not available"}), 503

    data = request.get_json(force=True, silent=True) or {}
    target_url = data.get("target_url", "")
    if not target_url:
        return jsonify({"success": False, "error": "target_url is required"}), 400

    async def _detect():
        config = ScannerConfig(target_url=target_url, enable_evasion=True)
        client = await create_smart_client(config)
        try:
            prober = WAFProber(client)
            result = await prober.probe(target_url)
            return {
                "success": True,
                "target": target_url,
                "waf_detected": getattr(result, "waf_detected", bool(result)),
                "waf_type": getattr(result, "waf_type", str(result)),
                "confidence": getattr(result, "confidence", 0.0),
                "details": getattr(result, "details", {}),
            }
        finally:
            await client.close()

    try:
        result = _run_async(_detect())
        return jsonify(result)
    except Exception as e:
        logger.error(f"WAF detection error: {e}")
        return jsonify({"success": False, "error": str(e)}), 500


# ── Payload evasion ────────────────────────────────────────────────────────

@v8_native_bp.route("/evade", methods=["POST"])
def evade_payload():
    """
    Transform a payload to bypass WAF using V-8's EvasionPipeline.
    
    POST /api/v8/evade
    Body: { "target_url": "...", "payload": "...", "vuln_type": "sqli", "param": "id" }
    """
    if not V8_AVAILABLE:
        return jsonify({"success": False, "error": "V-8 engine not available"}), 503

    data = request.get_json(force=True, silent=True) or {}
    target_url = data.get("target_url", "")
    payload = data.get("payload", "")
    if not target_url or not payload:
        return jsonify({"success": False, "error": "target_url and payload are required"}), 400

    vuln_type = data.get("vuln_type", "sqli")
    param = data.get("param", "id")

    async def _evade():
        config = ScannerConfig(target_url=target_url, enable_evasion=True)
        client = await create_smart_client(config)
        try:
            pipeline = EvasionPipeline(client)
            await pipeline.initialize()
            result = await pipeline.execute_scan(target_url, payload, vuln_type, param)
            return {
                "success": result.success,
                "original_payload": payload,
                "mutated_payload": result.payload,
                "strategy": result.strategy,
                "waf_type": result.waf_type,
                "confidence": result.confidence,
            }
        finally:
            await client.close()

    try:
        result = _run_async(_evade())
        return jsonify(result)
    except Exception as e:
        logger.error(f"Evasion error: {e}")
        return jsonify({"success": False, "error": str(e)}), 500


# ── Available scanners listing ─────────────────────────────────────────────

@v8_native_bp.route("/scanners", methods=["GET"])
def list_scanners():
    """List available V-8 native scanners."""
    if not V8_AVAILABLE:
        return jsonify({"success": False, "error": "V-8 engine not available"}), 503

    return jsonify({
        "success": True,
        "scanners": list(SCANNER_MAP.keys()),
        "count": len(SCANNER_MAP),
        "evasion_available": True,
        "oob_available": True,
    })
