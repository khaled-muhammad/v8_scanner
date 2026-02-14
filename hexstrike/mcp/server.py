"""
V-8 Scanner MCP Server Entry Point

Sets up the FastMCP server, registers all tools (external CLI wrappers +
V-8 native scanning engines), and starts the server.
"""

import argparse
import logging
from mcp.server.fastmcp import FastMCP
from hexstrike.mcp.client import HexStrikeClient  # Also configures module-level logging
from hexstrike.mcp.tools import (
    scanning, cloud, containers, web, network, recon,
    system, ai, api_testing,
    vuln_intel, visual, intelligence, bug_bounty, browser, error_handling,
    v8_scanners, v8_orchestrator, v8_ai,
)

# Set up logging (uses the module-level config from hexstrike.mcp.client)
logger = logging.getLogger(__name__)

def setup_mcp_server(api_url: str) -> FastMCP:
    """
    Initialize and configure the FastMCP server with all tools.

    Args:
        api_url: URL of the HexStrike AI API Server

    Returns:
        Configured FastMCP server instance
    """
    # Initialize HexStrike Client
    client = HexStrikeClient(api_url)

    # Initialize FastMCP Server
    mcp = FastMCP("V-8 Scanner")

    # Register external CLI tool wrappers
    scanning.register_scanning_tools(mcp, client)
    cloud.register_cloud_tools(mcp, client)
    containers.register_container_tools(mcp, client)
    web.register_web_tools(mcp, client)
    network.register_network_tools(mcp, client)
    recon.register_recon_tools(mcp, client)
    system.register_system_tools(mcp, client)
    ai.register_ai_tools(mcp, client)
    api_testing.register_api_tools(mcp, client)
    vuln_intel.register_vuln_intel_tools(mcp, client)
    visual.register_visual_tools(mcp, client)
    intelligence.register_intelligence_tools(mcp, client)
    bug_bounty.register_bug_bounty_tools(mcp, client)
    browser.register_browser_tools(mcp, client)
    error_handling.register_error_handling_tools(mcp, client)

    # Register V-8 native scanning engine tools
    v8_scanners.register_v8_scanner_tools(mcp, client)
    v8_orchestrator.register_v8_orchestrator_tools(mcp, client)

    # Register V-8 AI Brain tools
    v8_ai.register_v8_ai_tools(mcp)

    return mcp

def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(description="HexStrike AI MCP Server")
    parser.add_argument("--api-url", default="http://localhost:8888", help="HexStrike AI API Server URL")
    return parser.parse_args()

def main():
    """Main entry point."""
    args = parse_args()
    
    logger.info("🚀 Starting V-8 Scanner MCP Server...")
    logger.info(f"🔗 Connecting to API Server at: {args.api_url}")

    mcp = setup_mcp_server(args.api_url)
    
    # Run the MCP server (stdio is default for FastMCP)
    mcp.run()

if __name__ == "__main__":
    main()
