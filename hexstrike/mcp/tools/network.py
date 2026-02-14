"""
HexStrike AI MCP Tools - Network Security Module

This module contains tools for network scanning, enumeration, and exploitation.
"""

from typing import Dict, Any
from mcp.server.fastmcp import FastMCP
from hexstrike.mcp.client import logger, HexStrikeClient

def register_network_tools(mcp: FastMCP, hexstrike_client: HexStrikeClient):
    """
    Register network security tools with the MCP server.
    
    Args:
        mcp: The FastMCP server instance
        hexstrike_client: The HexStrike AI client instance
    """

    @mcp.tool()
    def enum4linux_scan(target: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute enum4linux for SMB/Samba enumeration with enhanced logging.

        Args:
            target: The target IP or hostname
            additional_args: Additional enum4linux arguments

        Returns:
            Enumeration results
        """
        data = {
            "target": target,
            "additional_args": additional_args
        }
        logger.info(f"🔍 Starting enum4linux scan: {target}")
        result = hexstrike_client.safe_post("api/tools/enum4linux", data)
        if result.get("success"):
            logger.info(f"✅ enum4linux scan completed for {target}")
        else:
            logger.error(f"❌ enum4linux scan failed for {target}")
        return result

    @mcp.tool()
    def netexec_scan(protocol: str, target: str, module: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute NetExec (formerly CrackMapExec) for network exploitation.

        Args:
            protocol: Protocol to target (smb, ssh, ldap, winrm, mssql)
            target: The target IP or hostname
            module: Module to use
            additional_args: Additional NetExec arguments

        Returns:
            NetExec scan results
        """
        data = {
            "protocol": protocol,
            "target": target,
            "module": module,
            "additional_args": additional_args
        }
        logger.info(f"⚔️  Starting NetExec: {protocol} on {target}")
        result = hexstrike_client.safe_post("api/tools/netexec", data)
        if result.get("success"):
            logger.info(f"✅ NetExec scan completed for {target}")
        else:
            logger.error(f"❌ NetExec scan failed for {target}")
        return result

    @mcp.tool()
    def smbmap_scan(host: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute SMBMap for SMB enumeration.

        Args:
            host: The target host
            additional_args: Additional SMBMap arguments

        Returns:
            SMBMap scan results
        """
        data = {
            "host": host,
            "additional_args": additional_args
        }
        logger.info(f"📂 Starting SMBMap scan: {host}")
        result = hexstrike_client.safe_post("api/tools/smbmap", data)
        if result.get("success"):
            logger.info(f"✅ SMBMap scan completed for {host}")
        else:
            logger.error(f"❌ SMBMap scan failed for {host}")
        return result

    @mcp.tool()
    def rustscan_fast_scan(target: str, ports: str = "all", batch_size: int = 1500, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute RustScan for ultra-fast port scanning with enhanced logging.

        Args:
            target: The target IP or hostname
            ports: Ports to scan (all, common, range)
            batch_size: Batch size for port scanning
            additional_args: Additional RustScan arguments

        Returns:
            Fast port scanning results
        """
        data = {
            "target": target,
            "ports": ports,
            "batch_size": batch_size,
            "additional_args": additional_args
        }
        logger.info(f"🚀 Starting RustScan: {target}")
        result = hexstrike_client.safe_post("api/tools/rustscan", data)
        if result.get("success"):
            logger.info(f"✅ RustScan completed for {target}")
        else:
            logger.error(f"❌ RustScan failed for {target}")
        return result

    @mcp.tool()
    def masscan_high_speed(target: str, ports: str = "0-65535", rate: int = 1000, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Masscan for high-speed network scanning with enhanced logging.

        Args:
            target: The target IP range or CIDR
            ports: Ports to scan
            rate: Packet rate (PPS)
            additional_args: Additional Masscan arguments

        Returns:
            High-speed scanning results
        """
        data = {
            "target": target,
            "ports": ports,
            "rate": rate,
            "additional_args": additional_args
        }
        logger.info(f"⚡ Starting Masscan: {target} at {rate} pps")
        result = hexstrike_client.safe_post("api/tools/masscan", data)
        if result.get("success"):
            logger.info(f"✅ Masscan completed for {target}")
        else:
            logger.error(f"❌ Masscan failed for {target}")
        return result

    @mcp.tool()
    def nmap_advanced_scan(target: str, scan_profile: str = "comprehensive", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute advanced Nmap scanning profiles with scripts and version detection.

        Args:
            target: The target IP or hostname
            scan_profile: Scan profile (quick, comprehensive, stealth, vulnerability)
            additional_args: Additional Nmap arguments

        Returns:
            Advanced Nmap scan results
        """
        data = {
            "target": target,
            "scan_profile": scan_profile,
            "additional_args": additional_args
        }
        logger.info(f"🔍 Starting Nmap Advanced Scan ({scan_profile}): {target}")
        result = hexstrike_client.safe_post("api/tools/nmap-advanced", data)
        if result.get("success"):
            logger.info(f"✅ Nmap detailed scan completed for {target}")
        else:
            logger.error(f"❌ Nmap detailed scan failed for {target}")
        return result

    @mcp.tool()
    def autorecon_comprehensive(target: str, profile: str = "default", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute AutoRecon for comprehensive multi-tool reconnaissance.

        Args:
            target: The target IP or hostname
            profile: Scan profile
            additional_args: Additional AutoRecon arguments

        Returns:
            Comprehensive reconnaissance results
        """
        data = {
            "target": target,
            "profile": profile,
            "additional_args": additional_args
        }
        logger.info(f"🤖 Starting AutoRecon: {target}")
        result = hexstrike_client.safe_post("api/tools/autorecon", data)
        if result.get("success"):
            logger.info(f"✅ AutoRecon completed for {target}")
        else:
            logger.error(f"❌ AutoRecon failed for {target}")
        return result

    @mcp.tool()
    def enum4linux_ng_advanced(target: str, mode: str = "standard", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute enum4linux-ng for next-generation SMB enumeration.

        Args:
            target: The target IP or hostname
            mode: Scan mode (standard, thorough, fast)
            additional_args: Additional arguments

        Returns:
            Advanced SMB enumeration results
        """
        data = {
            "target": target,
            "mode": mode,
            "additional_args": additional_args
        }
        logger.info(f"🔍 Starting enum4linux-ng: {target}")
        result = hexstrike_client.safe_post("api/tools/enum4linux-ng", data)
        if result.get("success"):
            logger.info(f"✅ enum4linux-ng completed for {target}")
        else:
            logger.error(f"❌ enum4linux-ng failed for {target}")
        return result

    @mcp.tool()
    def rpcclient_enumeration(target: str, user: str = "", password: str = "U%", commands: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute rpcclient for detailed RPC enumeration and interaction.

        Args:
            target: The target IP
            user: Username (optional)
            password: Password (default: null session)
            commands: Semicolon-separated commands to execute
            additional_args: Additional rpcclient arguments

        Returns:
            RPC enumeration results
        """
        data = {
            "target": target,
            "user": user,
            "password": password,
            "commands": commands,
            "additional_args": additional_args
        }
        logger.info(f"🔌 Starting rpcclient enumeration: {target}")
        result = hexstrike_client.safe_post("api/tools/rpcclient", data)
        if result.get("success"):
            logger.info(f"✅ rpcclient enumeration completed for {target}")
        else:
            logger.error(f"❌ rpcclient enumeration failed for {target}")
        return result

    @mcp.tool()
    def nbtscan_netbios(target: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute nbtscan for NetBIOS name information and usage.

        Args:
            target: The target IP or range
            additional_args: Additional nbtscan arguments

        Returns:
            NetBIOS scan results
        """
        data = {
            "target": target,
            "additional_args": additional_args
        }
        logger.info(f"🔍 Starting nbtscan: {target}")
        result = hexstrike_client.safe_post("api/tools/nbtscan", data)
        if result.get("success"):
            logger.info(f"✅ nbtscan completed for {target}")
        else:
            logger.error(f"❌ nbtscan failed for {target}")
        return result

    @mcp.tool()
    def arp_scan_discovery(interface: str = "eth0", localbox: bool = True, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute arp-scan for local network discovery.

        Args:
            interface: Network interface to use
            localbox: Scan local network
            additional_args: Additional arp-scan arguments

        Returns:
            ARP scan discovery results
        """
        data = {
            "interface": interface,
            "localbox": localbox,
            "additional_args": additional_args
        }
        logger.info(f"📡 Starting arp-scan on {interface}")
        result = hexstrike_client.safe_post("api/tools/arp-scan", data)
        if result.get("success"):
            logger.info(f"✅ arp-scan completed on {interface}")
        else:
            logger.error(f"❌ arp-scan failed on {interface}")
        return result

    @mcp.tool()
    def responder_credential_harvest(interface: str = "eth0", analyze: bool = False, verbose: bool = False, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Responder for LLMNR/NBT-NS poisoning and credential harvesting.

        Args:
            interface: Network interface to use
            analyze: Analyze mode (listen only)
            verbose: Verbose output
            additional_args: Additional Responder arguments

        Returns:
            Responder session results
        """
        data = {
            "interface": interface,
            "analyze": analyze,
            "verbose": verbose,
            "additional_args": additional_args
        }
        mode = "Analysis" if analyze else "Poisoning"
        logger.info(f"🎣 Starting Responder ({mode}) on {interface}")
        result = hexstrike_client.safe_post("api/tools/responder", data)
        if result.get("success"):
            logger.info(f"✅ Responder completed on {interface}")
        else:
            logger.error(f"❌ Responder failed on {interface}")
        return result
