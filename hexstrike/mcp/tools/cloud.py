"""
HexStrike AI MCP Tools - Cloud Security Module

This module contains tools for cloud security assessment and auditing.
"""

from typing import Dict, Any
from mcp.server.fastmcp import FastMCP
from hexstrike.mcp.client import logger, HexStrikeClient

def register_cloud_tools(mcp: FastMCP, hexstrike_client: HexStrikeClient):
    """
    Register cloud security tools with the MCP server.
    
    Args:
        mcp: The FastMCP server instance
        hexstrike_client: The HexStrike AI client instance
    """
    
    @mcp.tool()
    def prowler_scan(provider: str = "aws", check: str = "", region: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Prowler for AWS security best practices assessment with enhanced logging.

        Args:
            provider: Cloud provider (aws, azure, gcp)
            check: Specific check ID(s) to run
            region: AWS region to scan
            additional_args: Additional Prowler arguments

        Returns:
            Prowler scan results
        """
        data = {
            "provider": provider,
            "check": check,
            "region": region,
            "additional_args": additional_args
        }
        logger.info(f"☁️  Starting Prowler scan: {provider}")
        result = hexstrike_client.safe_post("api/tools/prowler", data)
        if result.get("success"):
            logger.info(f"✅ Prowler scan completed for {provider}")
        else:
            logger.error(f"❌ Prowler scan failed for {provider}")
        return result

    @mcp.tool()
    def scout_suite_assessment(provider: str = "aws", profile: str = "", region: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Scout Suite for multi-cloud security auditing with enhanced logging.

        Args:
            provider: Cloud provider (aws, azure, gcp, ali, oracle)
            profile: Cloud profile/credentials to use
            region: Cloud region
            additional_args: Additional Scout Suite arguments

        Returns:
            Scout Suite assessment results
        """
        data = {
            "provider": provider,
            "profile": profile,
            "region": region,
            "additional_args": additional_args
        }
        logger.info(f"☁️  Starting Scout Suite assessment: {provider}")
        result = hexstrike_client.safe_post("api/tools/scout-suite", data)
        if result.get("success"):
            logger.info(f"✅ Scout Suite assessment completed for {provider}")
        else:
            logger.error(f"❌ Scout Suite assessment failed for {provider}")
        return result

    @mcp.tool()
    def cloudmapper_analysis(command: str = "report", account: str = "", region: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute CloudMapper for AWS visualization and auditing with enhanced logging.

        Args:
            command: CloudMapper command (report, webserver, collect, audit)
            account: AWS account name/ID
            region: AWS region
            additional_args: Additional CloudMapper arguments

        Returns:
            CloudMapper analysis results
        """
        data = {
            "command": command,
            "account": account,
            "region": region,
            "additional_args": additional_args
        }
        logger.info(f"🗺️  Starting CloudMapper analysis: {command}")
        result = hexstrike_client.safe_post("api/tools/cloudmapper", data)
        if result.get("success"):
            logger.info(f"✅ CloudMapper analysis completed")
        else:
            logger.error(f"❌ CloudMapper analysis failed")
        return result

    @mcp.tool()
    def pacu_exploitation(module: str, session: str = "default", payload: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Pacu for AWS exploitation and privilege escalation with enhanced logging.

        Args:
            module: Pacu module to execute
            session: Pacu session name
            payload: Module payload/arguments
            additional_args: Additional Pacu arguments

        Returns:
            Pacu exploitation results
        """
        data = {
            "module": module,
            "session": session,
            "payload": payload,
            "additional_args": additional_args
        }
        logger.info(f"⚔️  Starting Pacu exploitation: {module}")
        result = hexstrike_client.safe_post("api/tools/pacu", data)
        if result.get("success"):
            logger.info(f"✅ Pacu exploitation completed")
        else:
            logger.error(f"❌ Pacu exploitation failed")
        return result
