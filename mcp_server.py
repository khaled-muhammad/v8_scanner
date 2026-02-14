"""
V-8 Scanner -- MCP Server Entry Point

Starts the FastMCP server that exposes V-8's scanning capabilities
and external security tools to AI agents via the Model Context Protocol.
"""

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from hexstrike.mcp.server import main

if __name__ == "__main__":
    main()
