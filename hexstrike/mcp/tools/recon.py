"""
HexStrike AI MCP Tools - Reconnaissance Module

This module contains tools for information gathering and reconnaissance.
"""

from typing import Dict, Any
from mcp.server.fastmcp import FastMCP
from hexstrike.mcp.client import logger, HexStrikeClient

def register_recon_tools(mcp: FastMCP, hexstrike_client: HexStrikeClient):
    """
    Register reconnaissance tools with the MCP server.
    
    Args:
        mcp: The FastMCP server instance
        hexstrike_client: The HexStrike AI client instance
    """

    @mcp.tool()
    def amass_scan(domain: str, active: bool = False, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Amass for in-depth DNS enumeration and mapping.

        Args:
            domain: The target domain
            active: Enable active reconnaissance methods
            additional_args: Additional Amass arguments

        Returns:
            Amass enumeration results
        """
        data = {
            "domain": domain,
            "active": active,
            "additional_args": additional_args
        }
        logger.info(f"🌍 Starting Amass enum: {domain}")
        result = hexstrike_client.safe_post("api/tools/amass", data)
        if result.get("success"):
            logger.info(f"✅ Amass enum completed for {domain}")
        else:
            logger.error(f"❌ Amass enum failed for {domain}")
        return result

    @mcp.tool()
    def subfinder_scan(domain: str, threads: int = 10, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Subfinder for fast passive subdomain enumeration.

        Args:
            domain: The target domain
            threads: Number of threads
            additional_args: Additional Subfinder arguments

        Returns:
            Subdomain enumeration results
        """
        data = {
            "domain": domain,
            "threads": threads,
            "additional_args": additional_args
        }
        logger.info(f"🔍 Starting Subfinder: {domain}")
        result = hexstrike_client.safe_post("api/tools/subfinder", data)
        if result.get("success"):
            logger.info(f"✅ Subfinder completed for {domain}")
        else:
            logger.error(f"❌ Subfinder failed for {domain}")
        return result

    @mcp.tool()
    def gau_discovery(domain: str, providers: str = "wayback,gau,otx,urlscan", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Gau (GetAllUrls) for fetching known URLs from alien vault, wayback machine, etc.

        Args:
            domain: The target domain
            providers: Comma-separated list of providers
            additional_args: Additional Gau arguments

        Returns:
            URL discovery results
        """
        data = {
            "domain": domain,
            "providers": providers,
            "additional_args": additional_args
        }
        logger.info(f"🕷️ Starting Gau discovery: {domain}")
        result = hexstrike_client.safe_post("api/tools/gau", data)
        if result.get("success"):
            logger.info(f"✅ Gau discovery completed for {domain}")
        else:
            logger.error(f"❌ Gau discovery failed for {domain}")
        return result

    @mcp.tool()
    def waybackurls_discovery(domain: str, no_subs: bool = False, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute waybackurls to fetch URLs from the Wayback Machine.

        Args:
            domain: The target domain
            no_subs: Don't include subdomains
            additional_args: Additional waybackurls arguments

        Returns:
            Wayback Machine URL discovery results
        """
        data = {
            "domain": domain,
            "no_subs": no_subs,
            "additional_args": additional_args
        }
        logger.info(f"🕰️ Starting waybackurls: {domain}")
        result = hexstrike_client.safe_post("api/tools/waybackurls", data)
        if result.get("success"):
            logger.info(f"✅ waybackurls completed for {domain}")
        else:
            logger.error(f"❌ waybackurls failed for {domain}")
        return result

    @mcp.tool()
    def arjun_parameter_discovery(url: str, wordlist: str = "", threads: int = 10, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Arjun for HTTP parameter discovery with enhanced logging.

        Args:
            url: The target URL
            wordlist: Custom wordlist file
            threads: Number of threads
            additional_args: Additional Arjun arguments

        Returns:
            Parameter discovery results
        """
        data = {
            "url": url,
            "wordlist": wordlist,
            "threads": threads,
            "additional_args": additional_args
        }
        logger.info(f"❓ Starting Arjun discovery: {url}")
        result = hexstrike_client.safe_post("api/tools/arjun", data)
        if result.get("success"):
            logger.info(f"✅ Arjun discovery completed for {url}")
        else:
            logger.error(f"❌ Arjun discovery failed for {url}")
        return result

    @mcp.tool()
    def paramspider_mining(domain: str, exclude: str = "", level: str = "high", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute ParamSpider for mining parameters from dark corners of the web.

        Args:
            domain: The target domain
            exclude: Extensions to exclude
            level: Mining level (low, medium, high)
            additional_args: Additional ParamSpider arguments

        Returns:
            Parameter mining results
        """
        data = {
            "domain": domain,
            "exclude": exclude,
            "level": level,
            "additional_args": additional_args
        }
        logger.info(f"🕷️ Starting ParamSpider: {domain}")
        result = hexstrike_client.safe_post("api/tools/paramspider", data)
        if result.get("success"):
            logger.info(f"✅ ParamSpider completed for {domain}")
        else:
            logger.error(f"❌ ParamSpider failed for {domain}")
        return result

    @mcp.tool()
    def x8_parameter_discovery(url: str, wordlist: str = "", method: str = "GET", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute x8 for hidden parameter discovery with high accuracy.

        Args:
            url: The target URL
            wordlist: Custom wordlist file
            method: HTTP method
            additional_args: Additional x8 arguments

        Returns:
            Hidden parameter discovery results
        """
        data = {
            "url": url,
            "wordlist": wordlist,
            "method": method,
            "additional_args": additional_args
        }
        logger.info(f"🔎 Starting x8 discovery: {url}")
        result = hexstrike_client.safe_post("api/tools/x8", data)
        if result.get("success"):
            logger.info(f"✅ x8 discovery completed for {url}")
        else:
            logger.error(f"❌ x8 discovery failed for {url}")
        return result

    @mcp.tool()
    def httpx_probe(target_file: str, ports: str = "80,443,8080,8443", output_file: str = "httpx_results.json", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute httpx for multi-purpose HTTP probing and analysis.

        Args:
            target_file: File containing list of targets
            ports: Ports to probe
            output_file: Output file for results
            additional_args: Additional httpx arguments

        Returns:
            HTTP probing results
        """
        data = {
            "target_file": target_file,
            "ports": ports,
            "output_file": output_file,
            "additional_args": additional_args
        }
        logger.info(f"🌐 Starting httpx probe on targets in {target_file}")
        result = hexstrike_client.safe_post("api/tools/httpx", data)
        if result.get("success"):
            logger.info(f"✅ httpx probe completed")
        else:
            logger.error(f"❌ httpx probe failed")
        return result

    @mcp.tool()
    def anew_data_processing(input_file: str, append_to: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute anew for appending new lines to a file, filtering duplicates.

        Args:
            input_file: Input file with data
            append_to: File to append new data to
            additional_args: Additional anew arguments

        Returns:
            Data processing results
        """
        data = {
            "input_file": input_file,
            "append_to": append_to,
            "additional_args": additional_args
        }
        logger.info(f"📝 Starting anew processing on {input_file}")
        result = hexstrike_client.safe_post("api/tools/anew", data)
        if result.get("success"):
            logger.info(f"✅ anew processing completed")
        else:
            logger.error(f"❌ anew processing failed")
        return result

    @mcp.tool()
    def qsreplace_parameter_replacement(input_file: str, replacement: str = "FUZZ", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute qsreplace to replace query string parameters in URLs (e.g., for fuzzing prep).

        Args:
            input_file: File containing URLs
            replacement: Value to replace parameters with
            additional_args: Additional qsreplace arguments

        Returns:
            Parameter replacement results
        """
        data = {
            "input_file": input_file,
            "replacement": replacement,
            "additional_args": additional_args
        }
        logger.info(f"🔄 Starting qsreplace with '{replacement}'")
        result = hexstrike_client.safe_post("api/tools/qsreplace", data)
        if result.get("success"):
            logger.info(f"✅ qsreplace completed")
        else:
            logger.error(f"❌ qsreplace failed")
        return result

    @mcp.tool()
    def uro_url_filtering(input_file: str, output_file: str = "uro_filtered.txt", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute uro for clutter-free URL filtering and normalization.

        Args:
            input_file: File containing URLs
            output_file: Output file for filtered URLs
            additional_args: Additional uro arguments

        Returns:
            URL filtering results
        """
        data = {
            "input_file": input_file,
            "output_file": output_file,
            "additional_args": additional_args
        }
        logger.info(f"🧹 Starting uro filtering on {input_file}")
        result = hexstrike_client.safe_post("api/tools/uro", data)
        if result.get("success"):
            logger.info(f"✅ uro filtering completed")
        else:
            logger.error(f"❌ uro filtering failed")
        return result

    @mcp.tool()
    def fierce_scan(domain: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Fierce for DNS reconnaissance and subdomain discovery.

        Args:
            domain: The target domain
            additional_args: Additional Fierce arguments

        Returns:
            DNS reconnaissance results
        """
        data = {
            "domain": domain,
            "additional_args": additional_args
        }
        logger.info(f"🦁 Starting Fierce scan: {domain}")
        result = hexstrike_client.safe_post("api/tools/fierce", data)
        if result.get("success"):
            logger.info(f"✅ Fierce scan completed for {domain}")
        else:
            logger.error(f"❌ Fierce scan failed for {domain}")
        return result

    @mcp.tool()
    def dnsenum_scan(domain: str, threads: int = 5, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute DNSenum for multi-threaded DNS enumeration.

        Args:
            domain: The target domain
            threads: Number of threads
            additional_args: Additional DNSenum arguments

        Returns:
            DNS enumeration results
        """
        data = {
            "domain": domain,
            "threads": threads,
            "additional_args": additional_args
        }
        logger.info(f"📋 Starting DNSenum: {domain}")
        result = hexstrike_client.safe_post("api/tools/dnsenum", data)
        if result.get("success"):
            logger.info(f"✅ DNSenum completed for {domain}")
        else:
            logger.error(f"❌ DNSenum failed for {domain}")
        return result

    # NOTE: autorecon_scan, paramspider_discovery, and arjun_scan were removed
    # as they duplicated autorecon_comprehensive (network.py), paramspider_mining,
    # and arjun_parameter_discovery respectively.
