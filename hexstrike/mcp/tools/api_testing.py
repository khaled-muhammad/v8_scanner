"""
HexStrike AI MCP Tools - API Testing Module

This module contains tools for API security testing.
"""

from typing import Dict, Any
from mcp.server.fastmcp import FastMCP
from hexstrike.mcp.client import logger, HexStrikeClient

def register_api_tools(mcp: FastMCP, hexstrike_client: HexStrikeClient):
    """
    Register API testing tools with the MCP server.
    
    Args:
        mcp: The FastMCP server instance
        hexstrike_client: The HexStrike AI client instance
    """

    @mcp.tool()
    def api_fuzzer(url: str, method: str = "GET", wordlist: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute API Fuzzer for discovering endpoints and parameters.

        Args:
            url: Base API URL
            method: HTTP method
            wordlist: Wordlist path
            additional_args: Additional arguments

        Returns:
            Fuzzing results
        """
        data = {"base_url": url, "methods": [method], "wordlist": wordlist, "additional_args": additional_args}
        logger.info(f"🌪️ Starting API fuzzer: {url}")
        result = hexstrike_client.safe_post("api/tools/api_fuzzer", data)
        if result.get("success"):
            logger.info(f"✅ API fuzzer completed")
        else:
            logger.error(f"❌ API fuzzer failed")
        return result

    @mcp.tool()
    def graphql_scanner(url: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute GraphQL scanner for schema introspection and vulnerability detection.

        Args:
            url: GraphQL endpoint URL
            additional_args: Additional arguments

        Returns:
            GraphQL scan results
        """
        data = {"endpoint": url, "additional_args": additional_args}
        logger.info(f"📊 Starting GraphQL scanner: {url}")
        result = hexstrike_client.safe_post("api/tools/graphql_scanner", data)
        if result.get("success"):
            logger.info(f"✅ GraphQL scanner completed")
        else:
            logger.error(f"❌ GraphQL scanner failed")
        return result

    @mcp.tool()
    def jwt_analyzer(token: str, secret_list: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute JWT Analyzer for token decoding and vulnerability testing (e.g., None alg, weak secrets).

        Args:
            token: JWT token string
            secret_list: Path to list of secrets for cracking
            additional_args: Additional arguments

        Returns:
            JWT analysis results
        """
        data = {"jwt_token": token, "secret_list": secret_list, "additional_args": additional_args}
        logger.info(f"🔑 Starting JWT analyzer")
        result = hexstrike_client.safe_post("api/tools/jwt_analyzer", data)
        if result.get("success"):
            logger.info(f"✅ JWT analyzer completed")
        else:
            logger.error(f"❌ JWT analyzer failed")
        return result

    @mcp.tool()
    def api_schema_analyzer(schema_url: str, schema_type: str = "openapi", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute API Schema Analyzer to parse and validate OpenAPI/Swagger/GraphQL schemas.

        Args:
            schema_url: URL or path to schema
            schema_type: Type of schema (openapi, swagger, graphql)
            additional_args: Additional arguments

        Returns:
            Schema analysis results
        """
        data = {"schema_url": schema_url, "schema_type": schema_type, "additional_args": additional_args}
        logger.info(f"📜 Starting API schema analyzer: {schema_url}")
        result = hexstrike_client.safe_post("api/tools/api_schema_analyzer", data)
        if result.get("success"):
            logger.info(f"✅ API schema analyzer completed")
        else:
            logger.error(f"❌ API schema analyzer failed")
        return result

    @mcp.tool()
    def comprehensive_api_audit(url: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute a comprehensive API security audit combining multiple tools.

        Args:
            url: Target API URL
            additional_args: Additional arguments

        Returns:
            Comprehensive audit results
        """
        data = {"url": url, "additional_args": additional_args}
        logger.info(f"🏥 Starting comprehensive API audit: {url}")
        result = hexstrike_client.safe_post("api/tools/api_audit", data)
        if result.get("success"):
            logger.info(f"✅ Comprehensive API audit completed")
        else:
            logger.error(f"❌ Comprehensive API audit failed")
        return result
