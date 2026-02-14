"""
HexStrike AI MCP Tools - AI Module

This module contains tools for AI-powered payload generation and attack suites.
"""

from typing import Dict, Any
from mcp.server.fastmcp import FastMCP
from hexstrike.mcp.client import logger, HexStrikeClient

def register_ai_tools(mcp: FastMCP, hexstrike_client: HexStrikeClient):
    """
    Register AI tools with the MCP server.
    
    Args:
        mcp: The FastMCP server instance
        hexstrike_client: The HexStrike AI client instance
    """

    @mcp.tool()
    def ai_generate_payload(target_os: str, evasion_level: str = "high") -> Dict[str, Any]:
        """
        Generate AI-optimized payloads for target environments.

        Args:
            target_os: Target operating system
            evasion_level: Level of evasion required (low, medium, high)

        Returns:
            AI generated payload
        """
        data = {
            "target_os": target_os,
            "evasion_level": evasion_level
        }
        logger.info(f"🤖 Generating AI payload for {target_os}")
        result = hexstrike_client.safe_post("api/ai/generate_payload", data)
        if result.get("success"):
            logger.info(f"✅ AI payload generated successfully")
        else:
            logger.error(f"❌ AI payload generation failed")
        return result

    @mcp.tool()
    def ai_test_payload(payload_id: str, sandbox_env: str = "default") -> Dict[str, Any]:
        """
        Test a generated payload in an AI-driven sandbox.

        Args:
            payload_id: ID of the payload to test
            sandbox_env: Sandbox environment to use

        Returns:
            Payload test results
        """
        data = {
            "payload_id": payload_id,
            "sandbox_env": sandbox_env
        }
        logger.info(f"🧪 Testing payload {payload_id} in sandbox")
        result = hexstrike_client.safe_post("api/ai/test_payload", data)
        if result.get("success"):
            logger.info(f"✅ Payload test completed")
        else:
            logger.error(f"❌ Payload test failed")
        return result

    @mcp.tool()
    def ai_generate_attack_suite(target_profile: str, intensity: str = "medium") -> Dict[str, Any]:
        """
        Generate a comprehensive attack suite based on target analysis.

        Args:
            target_profile: Analyzed target profile ID
            intensity: Intensity of the attack suite

        Returns:
            Generated attack suite
        """
        data = {
            "target_profile": target_profile,
            "intensity": intensity
        }
        logger.info(f"⚔️  Generating AI attack suite for {target_profile}")
        result = hexstrike_client.safe_post("api/ai/advanced-payload-generation", data)
        if result.get("success"):
            logger.info(f"✅ Attack suite generated successfully")
        else:
            logger.error(f"❌ Attack suite generation failed")
        return result

    @mcp.tool()
    def advanced_payload_generation(attack_type: str, target_context: str = "", evasion_level: str = "standard", custom_constraints: str = "") -> Dict[str, Any]:
        """
        Generate advanced payloads with AI-powered evasion techniques and contextual adaptation.

        Args:
            attack_type: Type of attack (rce, privilege_escalation, persistence, exfiltration, xss, sqli)
            target_context: Target environment details (OS, software versions, security controls)
            evasion_level: Evasion sophistication (basic, standard, advanced, nation-state)
            custom_constraints: Custom payload constraints (size limits, character restrictions, etc.)

        Returns:
            Advanced payloads with multiple evasion techniques and deployment instructions
        """
        valid_attack_types = ["rce", "privilege_escalation", "persistence", "exfiltration", "xss", "sqli", "lfi", "ssrf"]
        valid_evasion_levels = ["basic", "standard", "advanced", "nation-state"]

        if attack_type not in valid_attack_types:
            attack_type = "rce"

        if evasion_level not in valid_evasion_levels:
            evasion_level = "standard"

        data = {
            "attack_type": attack_type,
            "target_context": target_context,
            "evasion_level": evasion_level,
            "custom_constraints": custom_constraints
        }
        logger.info(f"🎯 Generating advanced {attack_type} payload | Evasion: {evasion_level}")
        result = hexstrike_client.safe_post("api/ai/advanced-payload-generation", data)

        if result.get("success"):
            payload_gen = result.get("advanced_payload_generation", {})
            payload_count = payload_gen.get("payload_count", 0)
            evasion_applied = payload_gen.get("evasion_level", "none")

            logger.info(f"📊 Generated {payload_count} advanced payloads")
            logger.info(f"🛡️ Evasion Level Applied: {evasion_applied}")

        return result
