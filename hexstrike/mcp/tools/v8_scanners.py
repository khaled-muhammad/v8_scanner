"""
V-8 Scanner MCP Tools - Native Scanning Engines

Individual MCP tools wrapping each of V-8's custom-built vulnerability scanners.
These use V-8's own detection engines with WAF evasion, polyglot payloads,
TLS fingerprinting, and OOB detection -- NOT external CLI tools.
"""

from typing import Dict, Any, List, Optional
from mcp.server.fastmcp import FastMCP
from hexstrike.mcp.client import logger, HexStrikeClient

# ── V-8 engine availability check ──────────────────────────────────────────

try:
    from src.core.config import ScannerConfig
    from src.core.scanner_base import Vulnerability, Severity
    from src.http.smart_client import create_smart_client
    from src.orchestration.scanner_loader import create_scanner, SCANNER_MAP
    V8_AVAILABLE = True
except ImportError as _e:
    V8_AVAILABLE = False
    logger.warning(f"V-8 native engine not available: {_e}")

# ── Helpers ─────────────────────────────────────────────────────────────────

async def _run_single_scanner(
    scanner_name: str,
    target_url: str,
    enable_evasion: bool = True,
    evasion_level: int = 3,
    concurrency: int = 10,
    timeout: float = 30.0,
    auth_header: Optional[str] = None,
    auth_cookie: Optional[str] = None,
    proxy: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Shared helper: create a ScannerConfig, SmartClient, scanner instance,
    run it against the target, and return structured results.
    """
    if not V8_AVAILABLE:
        return {"success": False, "error": "V-8 native engine not available"}

    import asyncio

    config = ScannerConfig(
        target_url=target_url,
        enable_evasion=enable_evasion,
        evasion_level=evasion_level,
        concurrency=concurrency,
        timeout=timeout,
        auth_header=auth_header,
        auth_cookie=auth_cookie,
        proxy=proxy,
        enable_crawl=False,
    )

    client = await create_smart_client(config)
    try:
        scanner = await create_scanner(scanner_name, config, client)
        if scanner is None:
            return {"success": False, "error": f"Scanner '{scanner_name}' could not be loaded"}

        findings_raw = await scanner.execute(target_url)
        findings = findings_raw or []

        return {
            "success": True,
            "scanner": scanner_name,
            "target": target_url,
            "evasion_enabled": enable_evasion,
            "evasion_level": evasion_level,
            "findings_count": len(findings),
            "findings": findings[:200],
        }
    except Exception as e:
        logger.error(f"[{scanner_name}] scan error: {e}")
        return {"success": False, "scanner": scanner_name, "target": target_url, "error": str(e)}
    finally:
        await client.close()


def _async_run(coro):
    """Run an async coroutine from sync context (MCP tools are sync)."""
    import asyncio
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        # We're inside an existing event loop -- use a new thread
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor() as pool:
            return pool.submit(asyncio.run, coro).result()
    else:
        return asyncio.run(coro)


# ── Registration ────────────────────────────────────────────────────────────

def register_v8_scanner_tools(mcp: FastMCP, hexstrike_client: HexStrikeClient):
    """Register individual V-8 native scanner MCP tools."""

    # ── SQLi ────────────────────────────────────────────────────────────────

    @mcp.tool()
    def v8_sqli_scan(
        target_url: str,
        enable_evasion: bool = True,
        evasion_level: int = 3,
        auth_header: str = "",
        auth_cookie: str = "",
        proxy: str = "",
    ) -> Dict[str, Any]:
        """
        V-8 SQL Injection Scanner -- 500+ payloads, 85+ error patterns.

        Uses error-based, time-based blind, and boolean-based blind detection
        with multi-database support (MySQL, PostgreSQL, MSSQL, Oracle, SQLite).
        WAF evasion via grammar-based SQL mutation and polyglot payloads.

        Args:
            target_url: URL with query parameters to test (e.g. https://example.com/page?id=1)
            enable_evasion: Enable WAF evasion pipeline
            evasion_level: Evasion aggressiveness (1-10)
            auth_header: Optional auth header (format: "Authorization: Bearer xxx")
            auth_cookie: Optional cookie string
            proxy: Optional proxy URL (e.g. http://127.0.0.1:8080)

        Returns:
            SQL injection findings with database fingerprinting
        """
        logger.info(f"[V-8 SQLi] Scanning {target_url}")
        return _async_run(_run_single_scanner(
            "sqli", target_url,
            enable_evasion=enable_evasion,
            evasion_level=evasion_level,
            auth_header=auth_header or None,
            auth_cookie=auth_cookie or None,
            proxy=proxy or None,
        ))

    # ── XSS ─────────────────────────────────────────────────────────────────

    @mcp.tool()
    def v8_xss_scan(
        target_url: str,
        enable_evasion: bool = True,
        evasion_level: int = 3,
        auth_header: str = "",
        auth_cookie: str = "",
        proxy: str = "",
    ) -> Dict[str, Any]:
        """
        V-8 Cross-Site Scripting Scanner -- 150+ payloads, 20+ contexts.

        Context-aware payload selection with polyglots, SVG vectors,
        template injection (Angular/Vue), and event handler detection.

        Args:
            target_url: URL with parameters to test
            enable_evasion: Enable WAF evasion pipeline
            evasion_level: Evasion aggressiveness (1-10)
            auth_header: Optional auth header
            auth_cookie: Optional cookie string
            proxy: Optional proxy URL

        Returns:
            XSS findings with context and reflection analysis
        """
        logger.info(f"[V-8 XSS] Scanning {target_url}")
        return _async_run(_run_single_scanner(
            "xss", target_url,
            enable_evasion=enable_evasion,
            evasion_level=evasion_level,
            auth_header=auth_header or None,
            auth_cookie=auth_cookie or None,
            proxy=proxy or None,
        ))

    # ── SSRF ────────────────────────────────────────────────────────────────

    @mcp.tool()
    def v8_ssrf_scan(
        target_url: str,
        enable_evasion: bool = True,
        evasion_level: int = 3,
        auth_header: str = "",
        auth_cookie: str = "",
        proxy: str = "",
    ) -> Dict[str, Any]:
        """
        V-8 Server-Side Request Forgery Scanner.

        Detects SSRF via cloud metadata endpoints (AWS/GCP/Azure/DigitalOcean),
        internal service scanning, and protocol smuggling (gopher/dict/ftp).
        Supports out-of-band (OOB) detection with DNS/HTTP callbacks.

        Args:
            target_url: URL with parameters to test
            enable_evasion: Enable WAF evasion pipeline
            evasion_level: Evasion aggressiveness (1-10)
            auth_header: Optional auth header
            auth_cookie: Optional cookie string
            proxy: Optional proxy URL

        Returns:
            SSRF findings with cloud metadata and internal service details
        """
        logger.info(f"[V-8 SSRF] Scanning {target_url}")
        return _async_run(_run_single_scanner(
            "ssrf", target_url,
            enable_evasion=enable_evasion,
            evasion_level=evasion_level,
            auth_header=auth_header or None,
            auth_cookie=auth_cookie or None,
            proxy=proxy or None,
        ))

    # ── LFI ─────────────────────────────────────────────────────────────────

    @mcp.tool()
    def v8_lfi_scan(
        target_url: str,
        enable_evasion: bool = True,
        evasion_level: int = 3,
        auth_header: str = "",
        auth_cookie: str = "",
        proxy: str = "",
    ) -> Dict[str, Any]:
        """
        V-8 Local File Inclusion Scanner -- 50+ traversal payloads.

        Tests null byte injection, UTF-8 overlong encoding, triple URL encoding,
        and PHP wrapper bypasses (php://filter, php://input, data://, expect://).
        Uses baseline comparison for accurate detection.

        Args:
            target_url: URL with parameters to test
            enable_evasion: Enable WAF evasion pipeline
            evasion_level: Evasion aggressiveness (1-10)
            auth_header: Optional auth header
            auth_cookie: Optional cookie string
            proxy: Optional proxy URL

        Returns:
            LFI findings with file content evidence
        """
        logger.info(f"[V-8 LFI] Scanning {target_url}")
        return _async_run(_run_single_scanner(
            "lfi", target_url,
            enable_evasion=enable_evasion,
            evasion_level=evasion_level,
            auth_header=auth_header or None,
            auth_cookie=auth_cookie or None,
            proxy=proxy or None,
        ))

    # ── RCE ─────────────────────────────────────────────────────────────────

    @mcp.tool()
    def v8_rce_scan(
        target_url: str,
        enable_evasion: bool = True,
        evasion_level: int = 3,
        auth_header: str = "",
        auth_cookie: str = "",
        proxy: str = "",
    ) -> Dict[str, Any]:
        """
        V-8 Remote Code Execution Scanner.

        Tests OS command injection via time-based blind detection on both
        Linux and Windows targets. Includes chained command separators
        (;, |, &&, ||, backticks, $()) and OOB verification.

        Args:
            target_url: URL with parameters to test
            enable_evasion: Enable WAF evasion pipeline
            evasion_level: Evasion aggressiveness (1-10)
            auth_header: Optional auth header
            auth_cookie: Optional cookie string
            proxy: Optional proxy URL

        Returns:
            RCE findings with OS fingerprinting
        """
        logger.info(f"[V-8 RCE] Scanning {target_url}")
        return _async_run(_run_single_scanner(
            "rce", target_url,
            enable_evasion=enable_evasion,
            evasion_level=evasion_level,
            auth_header=auth_header or None,
            auth_cookie=auth_cookie or None,
            proxy=proxy or None,
        ))

    # ── CSRF ────────────────────────────────────────────────────────────────

    @mcp.tool()
    def v8_csrf_scan(
        target_url: str,
        enable_evasion: bool = True,
        auth_header: str = "",
        auth_cookie: str = "",
        proxy: str = "",
    ) -> Dict[str, Any]:
        """
        V-8 Cross-Site Request Forgery Scanner.

        Detects missing CSRF tokens, SameSite cookie misconfiguration,
        weak referer validation, and state-changing operations without protection.

        Args:
            target_url: URL to test
            enable_evasion: Enable WAF evasion pipeline
            auth_header: Optional auth header
            auth_cookie: Optional cookie string
            proxy: Optional proxy URL

        Returns:
            CSRF findings with token analysis
        """
        logger.info(f"[V-8 CSRF] Scanning {target_url}")
        return _async_run(_run_single_scanner(
            "csrf", target_url,
            enable_evasion=enable_evasion,
            auth_header=auth_header or None,
            auth_cookie=auth_cookie or None,
            proxy=proxy or None,
        ))

    # ── IDOR ────────────────────────────────────────────────────────────────

    @mcp.tool()
    def v8_idor_scan(
        target_url: str,
        enable_evasion: bool = True,
        auth_header: str = "",
        auth_cookie: str = "",
        proxy: str = "",
    ) -> Dict[str, Any]:
        """
        V-8 Insecure Direct Object Reference Scanner.

        Detects IDOR via response differential analysis, JSON user data comparison,
        confidence scoring, and automatic PoC exploitation.

        Args:
            target_url: URL with numeric/UUID parameters to test
            enable_evasion: Enable WAF evasion pipeline
            auth_header: Optional auth header
            auth_cookie: Optional cookie string
            proxy: Optional proxy URL

        Returns:
            IDOR findings with response differentials
        """
        logger.info(f"[V-8 IDOR] Scanning {target_url}")
        return _async_run(_run_single_scanner(
            "idor", target_url,
            enable_evasion=enable_evasion,
            auth_header=auth_header or None,
            auth_cookie=auth_cookie or None,
            proxy=proxy or None,
        ))

    # ── JWT ─────────────────────────────────────────────────────────────────

    @mcp.tool()
    def v8_jwt_scan(
        target_url: str,
        enable_evasion: bool = True,
        auth_header: str = "",
        auth_cookie: str = "",
        proxy: str = "",
    ) -> Dict[str, Any]:
        """
        V-8 JWT Vulnerability Scanner.

        Tests 'none' algorithm attack, algorithm confusion (RS256 -> HS256),
        expired token acceptance, and weak key brute-force (10,000+ secrets).

        Args:
            target_url: URL that uses JWT authentication
            enable_evasion: Enable WAF evasion pipeline
            auth_header: Optional auth header with JWT (e.g. "Authorization: Bearer eyJ...")
            auth_cookie: Optional cookie containing JWT
            proxy: Optional proxy URL

        Returns:
            JWT vulnerability findings
        """
        logger.info(f"[V-8 JWT] Scanning {target_url}")
        return _async_run(_run_single_scanner(
            "jwt", target_url,
            enable_evasion=enable_evasion,
            auth_header=auth_header or None,
            auth_cookie=auth_cookie or None,
            proxy=proxy or None,
        ))

    # ── Open Redirect ───────────────────────────────────────────────────────

    @mcp.tool()
    def v8_open_redirect_scan(
        target_url: str,
        enable_evasion: bool = True,
        auth_header: str = "",
        auth_cookie: str = "",
        proxy: str = "",
    ) -> Dict[str, Any]:
        """
        V-8 Open Redirect Scanner.

        Detects open redirects via multiple payload techniques with actual
        redirect verification (not just reflection detection).

        Args:
            target_url: URL with redirect-like parameters (e.g. ?url=, ?next=, ?redirect=)
            enable_evasion: Enable WAF evasion pipeline
            auth_header: Optional auth header
            auth_cookie: Optional cookie string
            proxy: Optional proxy URL

        Returns:
            Open redirect findings with verified redirects
        """
        logger.info(f"[V-8 Open Redirect] Scanning {target_url}")
        return _async_run(_run_single_scanner(
            "open_redirect", target_url,
            enable_evasion=enable_evasion,
            auth_header=auth_header or None,
            auth_cookie=auth_cookie or None,
            proxy=proxy or None,
        ))

    # ── BAC (Broken Access Control) ─────────────────────────────────────────

    @mcp.tool()
    def v8_bac_scan(
        target_url: str,
        enable_evasion: bool = True,
        auth_header: str = "",
        auth_cookie: str = "",
        proxy: str = "",
    ) -> Dict[str, Any]:
        """
        V-8 Broken Access Control Scanner.

        Tests role-based access control by discovering endpoints via dynamic
        crawling and testing them with different role profiles.

        Args:
            target_url: Base URL of the application
            enable_evasion: Enable WAF evasion pipeline
            auth_header: Optional auth header
            auth_cookie: Optional cookie string
            proxy: Optional proxy URL

        Returns:
            Broken access control findings
        """
        logger.info(f"[V-8 BAC] Scanning {target_url}")
        return _async_run(_run_single_scanner(
            "bac", target_url,
            enable_evasion=enable_evasion,
            auth_header=auth_header or None,
            auth_cookie=auth_cookie or None,
            proxy=proxy or None,
        ))

    # ── WAF Detection ───────────────────────────────────────────────────────

    @mcp.tool()
    def v8_waf_detect(
        target_url: str,
    ) -> Dict[str, Any]:
        """
        V-8 WAF Detection -- Identify the WAF protecting a target.

        Uses V-8's WAFProber to fingerprint the web application firewall
        before scanning. Useful for choosing evasion strategies.

        Args:
            target_url: URL to probe for WAF

        Returns:
            WAF detection results (type, confidence, capabilities)
        """
        if not V8_AVAILABLE:
            return {"success": False, "error": "V-8 native engine not available"}

        import asyncio
        from src.evasion.waf_prober import WAFProber

        async def _detect():
            config = ScannerConfig(target_url=target_url, enable_evasion=True)
            client = await create_smart_client(config)
            try:
                prober = WAFProber(client)
                result = await prober.probe(target_url)
                return {
                    "success": True,
                    "target": target_url,
                    "waf_detected": result.waf_detected if hasattr(result, 'waf_detected') else bool(result),
                    "waf_type": getattr(result, 'waf_type', str(result)),
                    "confidence": getattr(result, 'confidence', 0.0),
                    "details": getattr(result, 'details', {}),
                }
            except Exception as e:
                return {"success": False, "target": target_url, "error": str(e)}
            finally:
                await client.close()

        logger.info(f"[V-8 WAF] Probing {target_url}")
        return _async_run(_detect())

    # ── Evasion Pipeline ────────────────────────────────────────────────────

    @mcp.tool()
    def v8_evade_payload(
        target_url: str,
        payload: str,
        vuln_type: str = "sqli",
        param: str = "id",
    ) -> Dict[str, Any]:
        """
        V-8 Evasion Pipeline -- Transform a payload to bypass WAF.

        Runs V-8's full evasion pipeline: WAF detection -> strategy selection ->
        grammar-based mutation -> payload transformation. Returns the mutated
        payload ready for use.

        Args:
            target_url: Target URL (used for WAF fingerprinting)
            payload: Original payload to transform
            vuln_type: Vulnerability type (sqli, xss, rce, lfi, ssrf)
            param: Parameter name being tested

        Returns:
            Mutated payload and evasion strategy used
        """
        if not V8_AVAILABLE:
            return {"success": False, "error": "V-8 native engine not available"}

        import asyncio
        from src.evasion.pipeline import EvasionPipeline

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
            except Exception as e:
                return {"success": False, "error": str(e)}
            finally:
                await client.close()

        logger.info(f"[V-8 Evasion] Transforming payload for {target_url}")
        return _async_run(_evade())

    logger.info(f"Registered V-8 native scanner tools (engine available: {V8_AVAILABLE})")
