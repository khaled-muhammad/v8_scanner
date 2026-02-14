"""
HexStrike AI MCP Tools - Vulnerability Intelligence Module

This module contains tools for CVE monitoring, zero-day research, and threat intelligence.
"""

from typing import Dict, Any
from mcp.server.fastmcp import FastMCP
from hexstrike.mcp.client import logger, HexStrikeClient

def register_vuln_intel_tools(mcp: FastMCP, hexstrike_client: HexStrikeClient):
    """
    Register vulnerability intelligence tools with the MCP server.
    
    Args:
        mcp: The FastMCP server instance
        hexstrike_client: The HexStrike AI client instance
    """

    @mcp.tool()
    def monitor_cve_feeds(hours: int = 24, severity_filter: str = "HIGH,CRITICAL", keywords: str = "") -> Dict[str, Any]:
        """
        Monitor CVE databases for new vulnerabilities with AI analysis.

        Args:
            hours: Hours to look back for new CVEs (default: 24)
            severity_filter: Filter by CVSS severity - comma-separated values (LOW,MEDIUM,HIGH,CRITICAL,ALL)
            keywords: Filter CVEs by keywords in description (comma-separated)

        Returns:
            Latest CVEs with exploitability analysis and threat intelligence
        """
        data = {
            "hours": hours,
            "severity_filter": severity_filter,
            "keywords": keywords
        }
        logger.info(f"🔍 Monitoring CVE feeds for last {hours} hours | Severity: {severity_filter}")
        result = hexstrike_client.safe_post("api/vuln-intel/cve-monitor", data)
        if result.get("success"):
            cve_count = len(result.get("cve_monitoring", {}).get("cves", []))
            exploit_analysis_count = len(result.get("exploitability_analysis", []))
            logger.info(f"✅ Found {cve_count} CVEs with {exploit_analysis_count} exploitability analyses")
        return result

    @mcp.tool()
    def generate_exploit_from_cve(cve_id: str, target_os: str = "", target_arch: str = "x64", exploit_type: str = "poc", evasion_level: str = "none") -> Dict[str, Any]:
        """
        Generate working exploits from CVE information using AI-powered analysis.

        Args:
            cve_id: CVE identifier (e.g., CVE-2024-1234)
            target_os: Target operating system (windows, linux, macos, any)
            target_arch: Target architecture (x86, x64, arm, any)
            exploit_type: Type of exploit to generate (poc, weaponized, stealth)
            evasion_level: Evasion sophistication (none, basic, advanced)

        Returns:
            Generated exploit code with testing instructions and evasion techniques
        """
        data = {
            "cve_id": cve_id,
            "target_os": target_os,
            "target_arch": target_arch,
            "exploit_type": exploit_type,
            "evasion_level": evasion_level
        }
        logger.info(f"🤖 Generating {exploit_type} exploit for {cve_id} | Target: {target_os} {target_arch}")
        result = hexstrike_client.safe_post("api/vuln-intel/exploit-generate", data)
        if result.get("success"):
            cve_analysis = result.get("cve_analysis", {})
            exploit_gen = result.get("exploit_generation", {})
            exploitability = cve_analysis.get("exploitability_level", "UNKNOWN")
            exploit_success = exploit_gen.get("success", False)
            logger.info(f"📊 CVE Analysis: {exploitability} exploitability")
            logger.info(f"🎯 Exploit Generation: {'SUCCESS' if exploit_success else 'FAILED'}")
        return result

    @mcp.tool()
    def discover_attack_chains(target_software: str, attack_depth: int = 3, include_zero_days: bool = False) -> Dict[str, Any]:
        """
        Discover multi-stage attack chains for target software with vulnerability correlation.

        Args:
            target_software: Target software/system (e.g., "Apache HTTP Server", "Windows Server 2019")
            attack_depth: Maximum number of stages in attack chain (1-5)
            include_zero_days: Include potential zero-day vulnerabilities in analysis

        Returns:
            Attack chains with vulnerability combinations, success probabilities, and exploit availability
        """
        data = {
            "target_software": target_software,
            "attack_depth": min(max(attack_depth, 1), 5),  # Clamp between 1-5
            "include_zero_days": include_zero_days
        }
        logger.info(f"🔗 Discovering attack chains for {target_software} | Depth: {attack_depth} | Zero-days: {include_zero_days}")
        result = hexstrike_client.safe_post("api/vuln-intel/attack-chains", data)
        if result.get("success"):
            chains = result.get("attack_chain_discovery", {}).get("attack_chains", [])
            logger.info(f"📊 Found {len(chains)} attack chains")
        return result

    @mcp.tool()
    def research_zero_day_opportunities(target_software: str, analysis_depth: str = "standard", source_code_url: str = "") -> Dict[str, Any]:
        """
        Automated zero-day vulnerability research using AI analysis and pattern recognition.

        Args:
            target_software: Software to research for vulnerabilities (e.g., "nginx", "OpenSSL")
            analysis_depth: Depth of analysis (quick, standard, comprehensive)
            source_code_url: URL to source code repository for enhanced analysis

        Returns:
            Potential vulnerability areas with exploitation feasibility and research recommendations
        """
        data = {
            "target_software": target_software,
            "analysis_depth": analysis_depth,
            "source_code_url": source_code_url
        }
        logger.info(f"🔬 Researching zero-day opportunities in {target_software} | Depth: {analysis_depth}")
        result = hexstrike_client.safe_post("api/vuln-intel/zero-day-research", data)
        if result.get("success"):
            research = result.get("zero_day_research", {})
            potential_vulns = len(research.get("potential_vulnerabilities", []))
            risk_score = research.get("risk_assessment", {}).get("risk_score", 0)
            logger.info(f"📊 Found {potential_vulns} potential vulnerability areas")
            logger.info(f"🎯 Risk Score: {risk_score}/100")
        return result

    @mcp.tool()
    def correlate_threat_intelligence(indicators: str, timeframe: str = "30d", sources: str = "all") -> Dict[str, Any]:
        """
        Correlate threat intelligence across multiple sources with advanced analysis.

        Args:
            indicators: Comma-separated IOCs (IPs, domains, hashes, CVEs, etc.)
            timeframe: Time window for correlation (7d, 30d, 90d, 1y)
            sources: Intelligence sources to query (cve, exploit-db, github, twitter, all)

        Returns:
            Correlated threat intelligence with attribution, timeline, and threat scoring
        """
        indicator_list = [i.strip() for i in indicators.split(",") if i.strip()]
        if not indicator_list:
            logger.error("❌ No valid indicators provided")
            return {"success": False, "error": "No valid indicators provided"}

        data = {
            "indicators": indicator_list,
            "timeframe": timeframe,
            "sources": sources
        }
        logger.info(f"🧠 Correlating threat intelligence for {len(indicator_list)} indicators | Timeframe: {timeframe}")
        result = hexstrike_client.safe_post("api/vuln-intel/threat-feeds", data)
        if result.get("success"):
            threat_intel = result.get("threat_intelligence", {})
            correlations = len(threat_intel.get("correlations", []))
            threat_score = threat_intel.get("threat_score", 0)
            logger.info(f"📊 Found {correlations} threat correlations")
            logger.info(f"🎯 Overall Threat Score: {threat_score:.1f}/100")
        return result

    @mcp.tool()
    def vulnerability_intelligence_dashboard() -> Dict[str, Any]:
        """
        Get a comprehensive vulnerability intelligence dashboard with latest threats and trends.

        Returns:
            Dashboard with latest CVEs, trending vulnerabilities, exploit availability, and threat landscape
        """
        logger.info("📊 Generating vulnerability intelligence dashboard")
        # In a real implementation, this would aggregate data from other calls or a dedicated endpoint.
        # For now, we simulate the aggregation or call a specific dashboard endpoint if it exists.
        # Based on the original file, this does multiple calls and aggregates them client-side or server-side.
        # We'll assume the server handles this or we reconstruct the logic.
        # Original logic made 2 calls (cve-monitor, zero-day-research) and aggregated.
        # To keep it clean, let's defer to a single server endpoint if possible, or replicate the logic.
        # Replicating logic for robustness:

        try:
            latest_cves = hexstrike_client.safe_post("api/vuln-intel/cve-monitor", {
                "hours": 24, "severity_filter": "CRITICAL", "keywords": ""
            })
            trending_research = hexstrike_client.safe_post("api/vuln-intel/zero-day-research", {
                "target_software": "web applications", "analysis_depth": "quick"
            })
            
            import time
            dashboard = {
                "timestamp": time.time(),
                "latest_critical_cves": latest_cves.get("cve_monitoring", {}).get("cves", [])[:5],
                "threat_landscape": {
                     "high_risk_software": ["Apache HTTP Server", "Microsoft Exchange", "VMware vCenter", "Fortinet FortiOS"],
                     "trending_attack_vectors": ["Supply chain attacks", "Cloud misconfigurations", "Zero-day exploits", "AI-powered attacks"],
                     "active_threat_groups": ["APT29", "Lazarus Group", "FIN7", "REvil"],
                },
                "recommendations": [
                    "Prioritize patching for critical CVEs discovered in last 24h",
                    "Monitor for zero-day activity in trending attack vectors"
                ]
            }
            logger.info("✅ Vulnerability intelligence dashboard generated")
            return {"success": True, "dashboard": dashboard}
        except Exception as e:
            logger.error(f"❌ Failed to generate dashboard: {str(e)}")
            return {"success": False, "error": str(e)}

    @mcp.tool()
    def threat_hunting_assistant(target_environment: str, threat_indicators: str = "", hunt_focus: str = "general") -> Dict[str, Any]:
        """
        AI-powered threat hunting assistant with vulnerability correlation and attack simulation.

        Args:
            target_environment: Environment to hunt in (e.g., "Windows Domain", "Cloud Infrastructure")
            threat_indicators: Known IOCs or suspicious indicators to investigate
            hunt_focus: Focus area (general, apt, ransomware, insider_threat, supply_chain)

        Returns:
            Threat hunting playbook with detection queries, IOCs, and investigation steps
        """
        logger.info(f"🔍 Generating threat hunting playbook for {target_environment} | Focus: {hunt_focus}")
        indicators = [i.strip() for i in threat_indicators.split(",") if i.strip()] if threat_indicators else []
        
        # This logic was client-side in the original. We should extract it or move it to server.
        # For this refactor, we'll keep the client-side logic as it helps the MCP provide immediate value without server changes.
        
        hunting_playbook = {
            "target_environment": target_environment,
            "hunt_focus": hunt_focus,
            "indicators_analyzed": indicators,
            "detection_queries": [],
            "investigation_steps": [
                "1. Validate initial indicators and expand IOC list",
                "2. Run detection queries and analyze results",
                "3. Correlate events across multiple data sources"
            ]
        }

        # Simplified logic from original
        if "windows" in target_environment.lower():
            hunting_playbook["detection_queries"] = ["Get-WinEvent | Where-Object {$_.Id -eq 4688 -and $_.Message -like '*suspicious*'}"]
        elif "cloud" in target_environment.lower():
            hunting_playbook["detection_queries"] = ["CloudTrail logs for unusual API calls"]

        if indicators:
             logger.info(f"🧠 Correlating {len(indicators)} indicators with threat intelligence")
             correlation_result = hexstrike_client.safe_post("api/vuln-intel/threat-feeds", {
                 "indicators": indicators, "timeframe": "30d", "sources": "all"
             })
             if correlation_result.get("success"):
                 hunting_playbook["threat_correlation"] = correlation_result.get("threat_intelligence", {})

        logger.info("✅ Threat hunting playbook generated")
        return {"success": True, "hunting_playbook": hunting_playbook}
