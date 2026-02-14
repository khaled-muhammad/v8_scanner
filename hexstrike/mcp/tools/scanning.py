"""
V-8 Scanner MCP Tools - Scanning Module

This module contains tools for network and vulnerability scanning.
Includes both external CLI tool wrappers and V-8 native scanning engine integration.
"""

from typing import Dict, Any, List
from mcp.server.fastmcp import FastMCP
from hexstrike.mcp.client import logger, HexStrikeClient

# Cross-import: V-8 native scanning engine
try:
    from src.core.config import ScannerConfig
    V8_ENGINE_AVAILABLE = True
    logger.info("V-8 native scanning engine available")
except ImportError:
    V8_ENGINE_AVAILABLE = False
    logger.warning("V-8 native scanning engine not available (src.core.config not found)")

def register_scanning_tools(mcp: FastMCP, hexstrike_client: HexStrikeClient):
    """
    Register scanning tools with the MCP server.
    
    Args:
        mcp: The FastMCP server instance
        hexstrike_client: The HexStrike AI client instance
    """
    
    @mcp.tool()
    def nmap_scan(target: str, scan_type: str = "-sS", ports: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute an Nmap scan on the HexStrike server with enhanced logging.

        Args:
            target: The target IP or hostname
            scan_type: The type of Nmap scan (e.g., -sS, -sT, -sV)
            ports: Ports to scan (e.g., "1-1000", "80,443")
            additional_args: Additional arguments to pass to Nmap

        Returns:
            Nmap scan results
        """
        data = {
            "target": target,
            "scan_type": scan_type,
            "ports": ports,
            "additional_args": additional_args
        }
        logger.info(f"🔍 Starting Nmap scan: {target}")
        result = hexstrike_client.safe_post("api/tools/nmap", data)
        if result.get("success"):
            logger.info(f"✅ Nmap scan completed for {target}")
        else:
            logger.error(f"❌ Nmap scan failed for {target}")
        return result

    @mcp.tool()
    def gobuster_scan(url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt", threads: int = 10, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Gobuster for directory/file brute forcing with enhanced logging.

        Args:
            url: The target URL
            wordlist: Path to wordlist file
            threads: Number of threads
            additional_args: Additional Gobuster arguments

        Returns:
            Gobuster scan results
        """
        data = {
            "url": url,
            "wordlist": wordlist,
            "threads": threads,
            "additional_args": additional_args
        }
        logger.info(f"📁 Starting Gobuster scan: {url}")
        result = hexstrike_client.safe_post("api/tools/gobuster", data)
        if result.get("success"):
            logger.info(f"✅ Gobuster scan completed for {url}")
        else:
            logger.error(f"❌ Gobuster scan failed for {url}")
        return result

    @mcp.tool()
    def nuclei_scan(target: str, templates: str = "", severity: str = "", output_format: str = "json", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Nuclei for vulnerability scanning with enhanced logging.

        Args:
            target: The target URL or host
            templates: Specific templates to run
            severity: Filter by severity (opt)
            output_format: Output format (default: json)
            additional_args: Additional Nuclei arguments

        Returns:
            Nuclei scan results
        """
        data = {
            "target": target,
            "templates": templates,
            "output_format": output_format,
            "severity": severity,
            "additional_args": additional_args
        }
        logger.info(f"☢️  Starting Nuclei scan: {target}")
        result = hexstrike_client.safe_post("api/tools/nuclei", data)
        if result.get("success"):
            logger.info(f"✅ Nuclei scan completed for {target}")
        else:
            logger.error(f"❌ Nuclei scan failed for {target}")
        return result

    @mcp.tool()
    def v8_scan(target_url: str, enable_sqli: bool = True, enable_xss: bool = True,
                enable_ssrf: bool = True, enable_lfi: bool = True, enable_rce: bool = True,
                enable_csrf: bool = True, enable_idor: bool = True, enable_jwt: bool = True,
                enable_evasion: bool = True, enable_crawl: bool = False,
                concurrency: int = 5, crawl_depth: int = 2) -> Dict[str, Any]:
        """
        Run V-8's native vulnerability scanning engine against a target.

        This uses V-8's custom-built scanners with WAF evasion, polyglot payloads,
        TLS fingerprinting, and out-of-band detection -- not external CLI tools.

        Args:
            target_url: The target URL to scan
            enable_sqli: Enable SQL injection scanner
            enable_xss: Enable cross-site scripting scanner
            enable_ssrf: Enable server-side request forgery scanner
            enable_lfi: Enable local file inclusion scanner
            enable_rce: Enable remote code execution scanner
            enable_csrf: Enable CSRF scanner
            enable_idor: Enable IDOR scanner
            enable_jwt: Enable JWT vulnerability scanner
            enable_evasion: Enable WAF evasion pipeline (40+ techniques)
            enable_crawl: Enable target crawling for endpoint discovery
            concurrency: Number of concurrent scan threads
            crawl_depth: Crawling depth if crawling is enabled

        Returns:
            Scan results with discovered vulnerabilities
        """
        if not V8_ENGINE_AVAILABLE:
            return {
                "success": False,
                "error": "V-8 native scanning engine not available. Ensure src/ package is accessible."
            }

        import asyncio

        try:
            # Build V-8 ScannerConfig from MCP tool parameters
            config = ScannerConfig(
                target_url=target_url,
                enable_sqli=enable_sqli,
                enable_xss=enable_xss,
                enable_ssrf=enable_ssrf,
                enable_lfi=enable_lfi,
                enable_rce=enable_rce,
                enable_csrf=enable_csrf,
                enable_idor=enable_idor,
                enable_jwt=enable_jwt,
                enable_evasion=enable_evasion,
                enable_crawl=enable_crawl,
                concurrency=concurrency,
                crawl_depth=crawl_depth,
            )

            enabled = config.get_enabled_modules()
            logger.info(f"Starting V-8 native scan: {target_url} (modules: {', '.join(enabled)})")

            # Import and run the orchestrator
            from src.orchestration.orchestrator import ScanOrchestrator

            findings: List[Dict[str, Any]] = []

            def on_finding(vuln):
                findings.append(vuln if isinstance(vuln, dict) else {
                    "url": getattr(vuln, "url", ""),
                    "type": getattr(vuln, "vuln_type", "unknown"),
                    "param": getattr(vuln, "param", ""),
                    "payload": getattr(vuln, "payload", ""),
                    "severity": str(getattr(vuln, "severity", "INFO")),
                    "confidence": getattr(vuln, "confidence", 0),
                    "evidence": getattr(vuln, "evidence", ""),
                    "description": getattr(vuln, "description", ""),
                })

            orchestrator = ScanOrchestrator(config, on_finding=on_finding)
            scan_result = asyncio.run(orchestrator.run())

            logger.info(f"V-8 scan completed: {len(findings)} findings")

            return {
                "success": True,
                "target": target_url,
                "modules_used": enabled,
                "evasion_enabled": enable_evasion,
                "findings_count": len(findings),
                "findings": findings[:100],  # Cap at 100 for MCP response size
                "urls_crawled": getattr(scan_result, "urls_crawled", 0),
                "urls_scanned": getattr(scan_result, "urls_scanned", 0),
                "duration": getattr(scan_result, "duration", 0),
            }

        except Exception as e:
            logger.error(f"V-8 scan failed: {str(e)}")
            return {
                "success": False,
                "error": str(e),
                "target": target_url,
            }
