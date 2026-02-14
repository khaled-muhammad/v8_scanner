"""
HexStrike AI MCP Tools - Bug Bounty Module

This module contains tools and workflows for bug bounty hunting.
"""

from typing import Dict, Any, List
from mcp.server.fastmcp import FastMCP
from hexstrike.mcp.client import logger, HexStrikeClient
from datetime import datetime

def register_bug_bounty_tools(mcp: FastMCP, hexstrike_client: HexStrikeClient):
    """
    Register bug bounty tools with the MCP server.
    
    Args:
        mcp: The FastMCP server instance
        hexstrike_client: The HexStrike AI client instance
    """

    @mcp.tool()
    def bugbounty_reconnaissance_workflow(domain: str, scope: str = "", out_of_scope: str = "",
                                        program_type: str = "web") -> Dict[str, Any]:
        """
        Create comprehensive reconnaissance workflow for bug bounty hunting.

        Args:
            domain: Target domain for bug bounty
            scope: Comma-separated list of in-scope domains/IPs
            out_of_scope: Comma-separated list of out-of-scope domains/IPs
            program_type: Type of program (web, api, mobile, iot)

        Returns:
            Comprehensive reconnaissance workflow with phases and tools
        """
        data = {
            "domain": domain,
            "scope": scope.split(",") if scope else [],
            "out_of_scope": out_of_scope.split(",") if out_of_scope else [],
            "program_type": program_type
        }

        logger.info(f"🎯 Creating reconnaissance workflow for {domain}")
        result = hexstrike_client.safe_post("api/bugbounty/reconnaissance-workflow", data)

        if result.get("success"):
            workflow = result.get("workflow", {})
            logger.info(f"✅ Reconnaissance workflow created - {workflow.get('tools_count', 0)} tools")
        else:
            logger.error(f"❌ Failed to create reconnaissance workflow for {domain}")
        return result

    @mcp.tool()
    def bugbounty_vulnerability_hunting(domain: str, priority_vulns: str = "rce,sqli,xss,idor,ssrf",
                                       bounty_range: str = "unknown") -> Dict[str, Any]:
        """
        Create vulnerability hunting workflow prioritized by impact and bounty potential.

        Args:
            domain: Target domain for bug bounty
            priority_vulns: Comma-separated list of priority vulnerability types
            bounty_range: Expected bounty range (low, medium, high, critical)

        Returns:
            Vulnerability hunting workflow prioritized by impact
        """
        data = {
            "domain": domain,
            "priority_vulns": priority_vulns.split(",") if priority_vulns else [],
            "bounty_range": bounty_range
        }
        logger.info(f"🎯 Creating vulnerability hunting workflow for {domain}")
        result = hexstrike_client.safe_post("api/bugbounty/vulnerability-hunting-workflow", data)
        if result.get("success"):
            workflow = result.get("workflow", {})
            logger.info(f"✅ Vulnerability hunting workflow created - Priority score: {workflow.get('priority_score', 0)}")
        else:
            logger.error(f"❌ Failed to create vulnerability hunting workflow for {domain}")
        return result

    @mcp.tool()
    def bugbounty_business_logic_testing(domain: str, program_type: str = "web") -> Dict[str, Any]:
        """
        Create business logic testing workflow for advanced bug bounty hunting.

        Args:
            domain: Target domain for bug bounty
            program_type: Type of program (web, api, mobile)

        Returns:
            Business logic testing workflow with manual and automated tests
        """
        data = {"domain": domain, "program_type": program_type}
        logger.info(f"🎯 Creating business logic testing workflow for {domain}")
        result = hexstrike_client.safe_post("api/bugbounty/business-logic-workflow", data)
        if result.get("success"):
            workflow = result.get("workflow", {})
            logger.info(f"✅ Business logic testing workflow created")
        else:
            logger.error(f"❌ Failed to create business logic testing workflow for {domain}")
        return result

    @mcp.tool()
    def bugbounty_osint_gathering(domain: str) -> Dict[str, Any]:
        """
        Create OSINT (Open Source Intelligence) gathering workflow for bug bounty reconnaissance.

        Args:
            domain: Target domain for OSINT gathering

        Returns:
            OSINT gathering workflow with multiple intelligence phases
        """
        logger.info(f"🎯 Creating OSINT gathering workflow for {domain}")
        result = hexstrike_client.safe_post("api/bugbounty/osint-workflow", {"domain": domain})
        if result.get("success"):
            workflow = result.get("workflow", {})
            logger.info(f"✅ OSINT workflow created")
        else:
            logger.error(f"❌ Failed to create OSINT workflow for {domain}")
        return result

    @mcp.tool()
    def bugbounty_file_upload_testing(target_url: str) -> Dict[str, Any]:
        """
        Create file upload vulnerability testing workflow with bypass techniques.

        Args:
            target_url: Target URL with file upload functionality

        Returns:
            File upload testing workflow with malicious files and bypass techniques
        """
        logger.info(f"🎯 Creating file upload testing workflow for {target_url}")
        result = hexstrike_client.safe_post("api/bugbounty/file-upload-testing", {"target_url": target_url})
        if result.get("success"):
             logger.info(f"✅ File upload testing workflow created")
        else:
             logger.error(f"❌ Failed to create file upload testing workflow for {target_url}")
        return result

    @mcp.tool()
    def bugbounty_comprehensive_assessment(domain: str, scope: str = "",
                                         priority_vulns: str = "rce,sqli,xss,idor,ssrf",
                                         include_osint: bool = True,
                                         include_business_logic: bool = True) -> Dict[str, Any]:
        """
        Create comprehensive bug bounty assessment combining all specialized workflows.

        Args:
            domain: Target domain for bug bounty
            scope: Comma-separated list of in-scope domains/IPs
            priority_vulns: Comma-separated list of priority vulnerability types
            include_osint: Include OSINT gathering workflow
            include_business_logic: Include business logic testing workflow

        Returns:
            Comprehensive bug bounty assessment with all workflows and summary
        """
        data = {
            "domain": domain,
            "scope": scope.split(",") if scope else [],
            "priority_vulns": priority_vulns.split(",") if priority_vulns else [],
            "include_osint": include_osint,
            "include_business_logic": include_business_logic
        }
        logger.info(f"🎯 Creating comprehensive bug bounty assessment for {domain}")
        result = hexstrike_client.safe_post("api/bugbounty/comprehensive-assessment", data)
        if result.get("success"):
            logger.info(f"✅ Comprehensive assessment created")
        else:
            logger.error(f"❌ Failed to create comprehensive assessment for {domain}")
        return result

    @mcp.tool()
    def bugbounty_authentication_bypass_testing(target_url: str, auth_type: str = "form") -> Dict[str, Any]:
        """
        Create authentication bypass testing workflow for bug bounty hunting.

        Args:
            target_url: Target URL with authentication
            auth_type: Type of authentication (form, jwt, oauth, saml)

        Returns:
            Authentication bypass testing strategies and techniques
        """
        # Client-side logic for workflow generation as per original file
        bypass_techniques = {
            "form": [{"technique": "SQL Injection", "payloads": ["admin'--"]}, {"technique": "Default Credentials"}],
            "jwt": [{"technique": "Algorithm Confusion"}, {"technique": "None Algorithm"}],
            "oauth": [{"technique": "Redirect URI Manipulation"}],
            "saml": [{"technique": "XML Signature Wrapping"}]
        }
        
        workflow = {
            "target": target_url,
            "auth_type": auth_type,
            "bypass_techniques": bypass_techniques.get(auth_type, []),
            "testing_phases": [
                {"phase": "reconnaissance"},
                {"phase": "bypass_testing"}
            ],
            "estimated_time": 240,
            "manual_testing_required": True
        }
        logger.info(f"🎯 Created authentication bypass testing workflow for {target_url}")
        return {"success": True, "workflow": workflow, "timestamp": datetime.now().isoformat()}

    @mcp.tool()
    def hakrawler_crawl(url: str, depth: int = 2, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute hakrawler for fast web crawling and discovery.

        Args:
            url: The target URL
            depth: Crawling depth
            additional_args: Additional hakrawler arguments

        Returns:
            Crawling results
        """
        data = {"url": url, "depth": depth, "additional_args": additional_args}
        logger.info(f"🕷️ Starting hakrawler: {url}")
        result = hexstrike_client.safe_post("api/tools/hakrawler", data)
        if result.get("success"):
            logger.info(f"✅ hakrawler completed")
        else:
            logger.error(f"❌ hakrawler failed")
        return result

    @mcp.tool()
    def zap_scan(target: str, scan_type: str = "quick", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute OWASP ZAP scan for web application security.

        Args:
            target: The target URL
            scan_type: Type of scan (quick, full)
            additional_args: Additional ZAP arguments

        Returns:
            ZAP scan results
        """
        data = {"target": target, "scan_type": scan_type, "additional_args": additional_args}
        logger.info(f"⚡ Starting ZAP scan: {target}")
        result = hexstrike_client.safe_post("api/tools/zap", data)
        if result.get("success"):
            logger.info(f"✅ ZAP scan completed")
        else:
            logger.error(f"❌ ZAP scan failed")
        return result
