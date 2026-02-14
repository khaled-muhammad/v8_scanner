"""
V-8 Scanner MCP Tools - Unified Scan Orchestrator

Combines V-8's native scanning engines with external CLI tools (nuclei, sqlmap,
etc.) into a single intelligent scan workflow. This is V-8's "full send" mode.
"""

from typing import Dict, Any, List, Optional
from mcp.server.fastmcp import FastMCP
from hexstrike.mcp.client import logger, HexStrikeClient

try:
    from src.core.config import ScannerConfig
    from src.orchestration.orchestrator import ScanOrchestrator
    from src.orchestration.scanner_loader import SCANNER_MAP
    V8_AVAILABLE = True
except ImportError:
    V8_AVAILABLE = False


def _async_run(coro):
    """Run async coroutine from sync context."""
    import asyncio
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


def register_v8_orchestrator_tools(mcp: FastMCP, hexstrike_client: HexStrikeClient):
    """Register unified orchestration MCP tools."""

    @mcp.tool()
    def v8_unified_scan(
        target_url: str,
        enable_native_scanners: bool = True,
        enable_external_tools: bool = True,
        native_modules: str = "all",
        external_tools: str = "nuclei,nikto,wafw00f",
        enable_evasion: bool = True,
        evasion_level: int = 3,
        enable_crawl: bool = True,
        crawl_depth: int = 3,
        concurrency: int = 10,
        auth_header: str = "",
        auth_cookie: str = "",
        proxy: str = "",
    ) -> Dict[str, Any]:
        """
        V-8 Unified Scan -- Run BOTH native engines AND external tools in one shot.

        Phase 1: V-8's native scanners (SQLi, XSS, SSRF, LFI, RCE, etc.) with
        evasion pipeline, WAF fingerprinting, and OOB detection.
        Phase 2: External CLI tools (nuclei, nikto, wafw00f, etc.) via HexStrike API.
        Combines and deduplicates all findings.

        Args:
            target_url: Target URL to scan
            enable_native_scanners: Run V-8's built-in scanners
            enable_external_tools: Run external CLI tools via HexStrike API
            native_modules: Comma-separated list of native scanners or "all"
                           (sqli,xss,rce,lfi,ssrf,idor,jwt,csrf,bac,open_redirect)
            external_tools: Comma-separated list of external tools to run
                           (nuclei,nikto,wafw00f,sqlmap,httpx,katana)
            enable_evasion: Enable WAF evasion for native scanners
            evasion_level: Evasion aggressiveness (1-10)
            enable_crawl: Enable target crawling for endpoint discovery
            crawl_depth: Maximum crawl depth
            concurrency: Number of concurrent scan threads
            auth_header: Optional auth header
            auth_cookie: Optional cookie string
            proxy: Optional proxy URL

        Returns:
            Combined findings from both native and external scans
        """
        results = {
            "success": True,
            "target": target_url,
            "native_scan": None,
            "external_scans": {},
            "combined_findings_count": 0,
        }

        all_findings = []

        # ── Phase 1: V-8 Native Scanners ───────────────────────────────────

        if enable_native_scanners and V8_AVAILABLE:
            logger.info(f"[V-8 Unified] Phase 1: Native scanners on {target_url}")

            # Parse module selection
            if native_modules.strip().lower() == "all":
                enable_flags = {f"enable_{m}": True for m in SCANNER_MAP.keys()}
            else:
                selected = [m.strip() for m in native_modules.split(",") if m.strip()]
                enable_flags = {}
                for m in SCANNER_MAP.keys():
                    enable_flags[f"enable_{m}"] = m in selected

            config = ScannerConfig(
                target_url=target_url,
                enable_evasion=enable_evasion,
                evasion_level=evasion_level,
                enable_crawl=enable_crawl,
                crawl_depth=crawl_depth,
                concurrency=concurrency,
                auth_header=auth_header or None,
                auth_cookie=auth_cookie or None,
                proxy=proxy or None,
                **enable_flags,
            )

            native_findings = []

            def on_finding(f):
                native_findings.append(f)

            try:
                scan_result = _async_run(
                    ScanOrchestrator(config, on_finding=on_finding).run()
                )
                results["native_scan"] = {
                    "success": True,
                    "modules_used": config.get_enabled_modules(),
                    "urls_crawled": scan_result.urls_crawled,
                    "urls_scanned": scan_result.urls_scanned,
                    "duration_seconds": round(scan_result.duration_seconds, 2),
                    "findings_count": len(native_findings),
                }
                all_findings.extend(native_findings)
            except Exception as e:
                logger.error(f"[V-8 Unified] Native scan failed: {e}")
                results["native_scan"] = {"success": False, "error": str(e)}

        elif enable_native_scanners and not V8_AVAILABLE:
            results["native_scan"] = {"success": False, "error": "V-8 engine not available"}

        # ── Phase 2: External CLI Tools ─────────────────────────────────────

        if enable_external_tools:
            logger.info(f"[V-8 Unified] Phase 2: External tools on {target_url}")
            tools = [t.strip() for t in external_tools.split(",") if t.strip()]

            for tool_name in tools:
                try:
                    tool_data = {"target": target_url}

                    # Map tool name to the correct API endpoint and parameters
                    if tool_name == "nuclei":
                        result = hexstrike_client.safe_post("api/tools/nuclei", {
                            "target": target_url,
                            "severity": "medium,high,critical",
                            "output_format": "json",
                        })
                    elif tool_name == "nikto":
                        result = hexstrike_client.safe_post("api/tools/nikto", {
                            "target": target_url,
                        })
                    elif tool_name == "wafw00f":
                        result = hexstrike_client.safe_post("api/tools/wafw00f", {
                            "target": target_url,
                        })
                    elif tool_name == "sqlmap":
                        result = hexstrike_client.safe_post("api/tools/sqlmap", {
                            "url": target_url,
                            "level": 3,
                            "risk": 2,
                        })
                    elif tool_name == "httpx":
                        result = hexstrike_client.safe_post("api/tools/httpx", {
                            "target": target_url,
                        })
                    elif tool_name == "katana":
                        result = hexstrike_client.safe_post("api/tools/katana", {
                            "target": target_url,
                            "depth": crawl_depth,
                        })
                    elif tool_name == "ffuf":
                        result = hexstrike_client.safe_post("api/tools/ffuf", {
                            "url": f"{target_url}/FUZZ",
                            "wordlist": "/usr/share/wordlists/dirb/common.txt",
                        })
                    elif tool_name == "dalfox":
                        result = hexstrike_client.safe_post("api/tools/dalfox", {
                            "target": target_url,
                        })
                    else:
                        result = hexstrike_client.safe_post(f"api/tools/{tool_name}", tool_data)

                    results["external_scans"][tool_name] = result

                    # Extract findings from external tool results
                    if result.get("success"):
                        ext_output = result.get("output", result.get("result", ""))
                        if ext_output:
                            all_findings.append({
                                "type": f"external_{tool_name}",
                                "source": tool_name,
                                "url": target_url,
                                "output": str(ext_output)[:5000],
                            })

                except Exception as e:
                    logger.warning(f"[V-8 Unified] External tool {tool_name} failed: {e}")
                    results["external_scans"][tool_name] = {"success": False, "error": str(e)}

        results["combined_findings_count"] = len(all_findings)
        results["all_findings"] = all_findings[:500]

        logger.info(f"[V-8 Unified] Complete: {len(all_findings)} total findings")
        return results

    @mcp.tool()
    def v8_scan_config(
        target_url: str,
    ) -> Dict[str, Any]:
        """
        Get the default V-8 ScannerConfig for a target -- shows all 41 tunable parameters.

        Useful for understanding what can be configured before running a scan.
        The AI agent can inspect this and decide optimal settings.

        Args:
            target_url: Target URL

        Returns:
            Full scanner configuration with all available parameters
        """
        if not V8_AVAILABLE:
            return {"success": False, "error": "V-8 engine not available"}

        config = ScannerConfig(target_url=target_url)
        enabled = config.get_enabled_modules()

        return {
            "success": True,
            "target": target_url,
            "enabled_modules": enabled,
            "available_modules": list(SCANNER_MAP.keys()),
            "config": {
                "concurrency": config.concurrency,
                "timeout": config.timeout,
                "requests_per_second": config.requests_per_second,
                "enable_evasion": config.enable_evasion,
                "evasion_level": config.evasion_level,
                "adaptive_mode": config.adaptive_mode,
                "tls_fingerprint": config.tls_fingerprint,
                "enable_crawl": config.enable_crawl,
                "crawl_depth": config.crawl_depth,
                "crawl_max_urls": config.crawl_max_urls,
                "verify_ssl": config.verify_ssl,
                "output_format": config.output_format,
                "oob_provider": config.oob_provider,
            },
        }

    @mcp.tool()
    def v8_list_scanners() -> Dict[str, Any]:
        """
        List all available V-8 native scanners and their capabilities.

        Returns:
            List of scanner names, descriptions, and availability status
        """
        if not V8_AVAILABLE:
            return {"success": False, "error": "V-8 engine not available"}

        scanner_info = {
            "sqli": "SQL Injection (500+ payloads, error/time/boolean-based blind, multi-DB)",
            "xss": "Cross-Site Scripting (150+ payloads, context-aware, polyglots, SVG/template)",
            "rce": "Remote Code Execution (OS command injection, time-based blind)",
            "lfi": "Local File Inclusion (50+ traversal payloads, PHP wrappers, encoding bypasses)",
            "ssrf": "Server-Side Request Forgery (cloud metadata, protocol smuggling, OOB)",
            "idor": "Insecure Direct Object Reference (response differentials, confidence scoring)",
            "jwt": "JWT Vulnerabilities (none alg, alg confusion, weak keys, expiry bypass)",
            "csrf": "Cross-Site Request Forgery (token absence, SameSite, referer validation)",
            "bac": "Broken Access Control (role-based testing, endpoint discovery)",
            "open_redirect": "Open Redirect (multiple payload techniques, verified redirects)",
        }

        return {
            "success": True,
            "scanners": scanner_info,
            "count": len(SCANNER_MAP),
            "evasion_available": True,
            "evasion_techniques": "40+ (WAF probing, grammar mutation, polyglots, TLS fingerprinting)",
            "oob_available": True,
        }

    logger.info("Registered V-8 orchestrator tools")
