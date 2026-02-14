"""
HexStrike AI MCP Tools - Intelligence Module

This module contains tools for intelligent decision making and automated workflows.
"""

from typing import Dict, Any
from mcp.server.fastmcp import FastMCP
from hexstrike.mcp.client import logger, HexStrikeColors, HexStrikeClient
from datetime import datetime

def register_intelligence_tools(mcp: FastMCP, hexstrike_client: HexStrikeClient):
    """
    Register intelligence tools with the MCP server.
    
    Args:
        mcp: The FastMCP server instance
        hexstrike_client: The HexStrike AI client instance
    """

    @mcp.tool()
    def analyze_target_intelligence(target: str) -> Dict[str, Any]:
        """
        Analyze target using AI-powered intelligence to create comprehensive profile.

        Args:
            target: Target URL, IP address, or domain to analyze

        Returns:
            Comprehensive target profile with technology detection, risk assessment, and recommendations
        """
        logger.info(f"🧠 Analyzing target intelligence for: {target}")
        result = hexstrike_client.safe_post("api/intelligence/analyze-target", {"target": target})
        if result.get("success"):
            profile = result.get("target_profile", {})
            logger.info(f"✅ Target analysis completed - Type: {profile.get('target_type')}, Risk: {profile.get('risk_level')}")
        else:
            logger.error(f"❌ Target analysis failed for {target}")
        return result

    @mcp.tool()
    def select_optimal_tools_ai(target: str, objective: str = "comprehensive") -> Dict[str, Any]:
        """
        Use AI to select optimal security tools based on target analysis and testing objective.

        Args:
            target: Target to analyze
            objective: Testing objective - "comprehensive", "quick", or "stealth"

        Returns:
            AI-selected optimal tools with effectiveness ratings and target profile
        """
        logger.info(f"🎯 Selecting optimal tools for {target} with objective: {objective}")
        data = {"target": target, "objective": objective}
        result = hexstrike_client.safe_post("api/intelligence/select-tools", data)
        if result.get("success"):
            tools = result.get("selected_tools", [])
            logger.info(f"✅ AI selected {len(tools)} optimal tools")
        else:
            logger.error(f"❌ Tool selection failed for {target}")
        return result

    @mcp.tool()
    def optimize_tool_parameters_ai(target: str, tool: str, context: str = "{}") -> Dict[str, Any]:
        """
        Use AI to optimize tool parameters based on target profile and context.

        Args:
            target: Target to test
            tool: Security tool to optimize
            context: JSON string with additional context (stealth, aggressive, etc.)

        Returns:
            AI-optimized parameters for maximum effectiveness
        """
        import json
        logger.info(f"⚙️  Optimizing parameters for {tool} against {target}")
        try:
            context_dict = json.loads(context) if context != "{}" else {}
        except:
            context_dict = {}

        data = {"target": target, "tool": tool, "context": context_dict}
        result = hexstrike_client.safe_post("api/intelligence/optimize-parameters", data)
        if result.get("success"):
            params = result.get("optimized_parameters", {})
            logger.info(f"✅ Parameters optimized for {tool} - {len(params)} parameters configured")
        else:
            logger.error(f"❌ Parameter optimization failed for {tool}")
        return result

    @mcp.tool()
    def create_attack_chain_ai(target: str, objective: str = "comprehensive") -> Dict[str, Any]:
        """
        Create an intelligent attack chain using AI-driven tool sequencing and optimization.

        Args:
            target: Target for the attack chain
            objective: Attack objective - "comprehensive", "quick", or "stealth"

        Returns:
            AI-generated attack chain with success probability and time estimates
        """
        logger.info(f"⚔️  Creating AI-driven attack chain for {target}")
        data = {"target": target, "objective": objective}
        result = hexstrike_client.safe_post("api/intelligence/create-attack-chain", data)
        if result.get("success"):
            chain = result.get("attack_chain", {})
            steps = len(chain.get("steps", []))
            logger.info(f"✅ Attack chain created - {steps} steps")
        else:
            logger.error(f"❌ Attack chain creation failed for {target}")
        return result

    @mcp.tool()
    def intelligent_smart_scan(target: str, objective: str = "comprehensive", max_tools: int = 5) -> Dict[str, Any]:
        """
        Execute an intelligent scan using AI-driven tool selection and parameter optimization.

        Args:
            target: Target to scan
            objective: Scanning objective - "comprehensive", "quick", or "stealth"
            max_tools: Maximum number of tools to use

        Returns:
            Results from AI-optimized scanning with tool execution summary
        """
        logger.info(f"🚀 Starting intelligent smart scan for {target}")
        data = {"target": target, "objective": objective, "max_tools": max_tools}
        result = hexstrike_client.safe_post("api/intelligence/smart-scan", data)
        if result.get("success"):
            scan_results = result.get("scan_results", {})
            execution_summary = scan_results.get("execution_summary", {})
            logger.info(f"✅ Intelligent scan completed for {target}")
            logger.info(f"   • Success rate: {execution_summary.get('success_rate', 0):.1f}%")
        else:
            logger.error(f"❌ Intelligent scan failed for {target}")
        return result

    @mcp.tool()
    def detect_technologies_ai(target: str) -> Dict[str, Any]:
        """
        Use AI to detect technologies and provide technology-specific testing recommendations.

        Args:
            target: Target to analyze for technology detection

        Returns:
            Detected technologies with AI-generated testing recommendations
        """
        logger.info(f"🔍 Detecting technologies for {target}")
        result = hexstrike_client.safe_post("api/intelligence/technology-detection", {"target": target})
        if result.get("success"):
            technologies = result.get("detected_technologies", [])
            logger.info(f"✅ Technology detection completed - Found {len(technologies)} technologies")
        else:
            logger.error(f"❌ Technology detection failed for {target}")
        return result

    @mcp.tool()
    def ai_reconnaissance_workflow(target: str, depth: str = "standard") -> Dict[str, Any]:
        """
        Execute AI-driven reconnaissance workflow with intelligent tool chaining.

        Args:
            target: Target for reconnaissance
            depth: Reconnaissance depth - "surface", "standard", or "deep"

        Returns:
            Comprehensive reconnaissance results with AI-driven insights
        """
        logger.info(f"🕵️  Starting AI reconnaissance workflow for {target} (depth: {depth})")
        
        # This orchestrates multiple AI steps. Logic preserved from original.
        analysis_result = hexstrike_client.safe_post("api/intelligence/analyze-target", {"target": target})
        if not analysis_result.get("success"): return analysis_result

        objective = "comprehensive" if depth == "deep" else "quick" if depth == "surface" else "comprehensive"
        chain_result = hexstrike_client.safe_post("api/intelligence/create-attack-chain", {
            "target": target, "objective": objective
        })
        if not chain_result.get("success"): return chain_result

        scan_result = hexstrike_client.safe_post("api/intelligence/smart-scan", {
            "target": target, "objective": objective,
            "max_tools": 8 if depth == "deep" else 3 if depth == "surface" else 5
        })

        logger.info(f"✅ AI reconnaissance workflow completed for {target}")
        return {
            "success": True,
            "target": target,
            "depth": depth,
            "target_analysis": analysis_result.get("target_profile", {}),
            "attack_chain": chain_result.get("attack_chain", {}),
            "scan_results": scan_result.get("scan_results", {}),
            "timestamp": datetime.now().isoformat()
        }

    @mcp.tool()
    def ai_vulnerability_assessment(target: str, focus_areas: str = "all") -> Dict[str, Any]:
        """
        Perform AI-driven vulnerability assessment with intelligent prioritization.

        Args:
            target: Target for vulnerability assessment
            focus_areas: Comma-separated focus areas - "web", "network", "api", "all"

        Returns:
            Prioritized vulnerability assessment results with AI insights
        """
        logger.info(f"🔬 Starting AI vulnerability assessment for {target}")
        
        analysis_result = hexstrike_client.safe_post("api/intelligence/analyze-target", {"target": target})
        if not analysis_result.get("success"): return analysis_result
        
        profile = analysis_result.get("target_profile", {})
        target_type = profile.get("target_type", "unknown")
        
        objective = "comprehensive"
        if focus_areas != "all" and "web" not in focus_areas and target_type == "web_application":
            objective = "quick" # Logic simplification for example
            
        scan_result = hexstrike_client.safe_post("api/intelligence/smart-scan", {
            "target": target, "objective": objective, "max_tools": 6
        })

        logger.info(f"✅ AI vulnerability assessment completed for {target}")
        return {
            "success": True,
            "target": target,
            "vulnerability_scan": scan_result.get("scan_results", {}),
            "risk_assessment": {
                "risk_level": profile.get("risk_level", "unknown"),
                "confidence_score": profile.get("confidence_score", 0)
            }
        }
