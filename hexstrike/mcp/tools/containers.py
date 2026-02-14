"""
HexStrike AI MCP Tools - Containers Module

This module contains tools for container and cloud/infrastructure security.
"""

from typing import Dict, Any
from mcp.server.fastmcp import FastMCP
from hexstrike.mcp.client import logger, HexStrikeClient

def register_container_tools(mcp: FastMCP, hexstrike_client: HexStrikeClient):
    """
    Register container security tools with the MCP server.
    
    Args:
        mcp: The FastMCP server instance
        hexstrike_client: The HexStrike AI client instance
    """

    @mcp.tool()
    def kube_hunter_scan(target: str, active: bool = False, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute kube-hunter for Kubernetes vulnerability scanning.

        Args:
            target: The target IP or CIDR (or 'cluster' for in-cluster)
            active: Enable active hunting (more intrusive)
            additional_args: Additional kube-hunter arguments

        Returns:
            Kubernetes scan results
        """
        data = {
            "target": target,
            "active": active,
            "additional_args": additional_args
        }
        logger.info(f"☸️  Starting kube-hunter scan: {target}")
        result = hexstrike_client.safe_post("api/tools/kube-hunter", data)
        if result.get("success"):
            logger.info(f"✅ kube-hunter scan completed")
        else:
            logger.error(f"❌ kube-hunter scan failed")
        return result

    @mcp.tool()
    def kube_bench_cis(targets: str = "master,node", version: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute kube-bench for Kubernetes CIS benchmark auditing.

        Args:
            targets: Components to check (master, node, etcd, etc.)
            version: Kubernetes version (optional)
            additional_args: Additional kube-bench arguments

        Returns:
            CIS benchmark results
        """
        data = {
            "targets": targets,
            "version": version,
            "additional_args": additional_args
        }
        logger.info(f"📋 Starting kube-bench audit")
        result = hexstrike_client.safe_post("api/tools/kube-bench", data)
        if result.get("success"):
            logger.info(f"✅ kube-bench audit completed")
        else:
            logger.error(f"❌ kube-bench audit failed")
        return result

    @mcp.tool()
    def docker_bench_security_scan(additional_args: str = "") -> Dict[str, Any]:
        """
        Execute docker-bench-security for Docker host auditing.

        Args:
            additional_args: Additional arguments

        Returns:
            Docker benchmark results
        """
        logger.info(f"🐳 Starting Docker Bench Security scan")
        result = hexstrike_client.safe_post("api/tools/docker-bench-security", {"additional_args": additional_args})
        if result.get("success"):
            logger.info(f"✅ Docker Bench Security completed")
        else:
            logger.error(f"❌ Docker Bench Security failed")
        return result

    @mcp.tool()
    def clair_vulnerability_scan(image: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Clair for container image vulnerability scanning.

        Args:
            image: Docker image to scan
            additional_args: Additional Clair arguments

        Returns:
            Image vulnerability scan results
        """
        data = {"image": image, "additional_args": additional_args}
        logger.info(f"🔍 Starting Clair scan: {image}")
        result = hexstrike_client.safe_post("api/tools/clair", data)
        if result.get("success"):
            logger.info(f"✅ Clair scan completed")
        else:
            logger.error(f"❌ Clair scan failed")
        return result

    @mcp.tool()
    def falco_runtime_monitoring(duration: int = 60, rules_file: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Falco for container runtime security monitoring.

        Args:
            duration: Monitoring duration in seconds
            rules_file: Custom rules file path
            additional_args: Additional Falco arguments

        Returns:
            Runtime security events
        """
        data = {"duration": duration, "rules_file": rules_file, "additional_args": additional_args}
        logger.info(f"🛡️ Starting Falco monitoring for {duration}s")
        result = hexstrike_client.safe_post("api/tools/falco", data)
        if result.get("success"):
            logger.info(f"✅ Falco monitoring completed")
        else:
            logger.error(f"❌ Falco monitoring failed")
        return result

    @mcp.tool()
    def checkov_iac_scan(directory: str = ".", framework: str = "all", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Checkov for Infrastructure-as-Code (IaC) security scanning.

        Args:
            directory: Directory to scan
            framework: specific framework to scan (terraform, cloudformation, kubernetes, all)
            additional_args: Additional Checkov arguments

        Returns:
            IaC scan results
        """
        data = {"directory": directory, "framework": framework, "additional_args": additional_args}
        logger.info(f"🏗️ Starting Checkov IaC scan: {directory}")
        result = hexstrike_client.safe_post("api/tools/checkov", data)
        if result.get("success"):
            logger.info(f"✅ Checkov scan completed")
        else:
            logger.error(f"❌ Checkov scan failed")
        return result

    @mcp.tool()
    def terrascan_iac_scan(directory: str = ".", iac_type: str = "terraform", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Terrascan for IaC compliance and security scanning.

        Args:
            directory: Directory to scan
            iac_type: IaC type (terraform, k8s, helm, kustomize)
            additional_args: Additional Terrascan arguments

        Returns:
            Terrascan results
        """
        data = {"directory": directory, "iac_type": iac_type, "additional_args": additional_args}
        logger.info(f"🌍 Starting Terrascan: {directory}")
        result = hexstrike_client.safe_post("api/tools/terrascan", data)
        if result.get("success"):
            logger.info(f"✅ Terrascan completed")
        else:
            logger.error(f"❌ Terrascan failed")
        return result

    @mcp.tool()
    def trivy_scan(scan_type: str = "image", target: str = "", output_format: str = "json", severity: str = "", output_file: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Trivy for container and filesystem vulnerability scanning.

        Args:
            scan_type: Type of scan (image, fs, repo, config)
            target: Target to scan (image name, directory, repository)
            output_format: Output format (json, table, sarif)
            severity: Severity filter (UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL)
            output_file: File to save results
            additional_args: Additional Trivy arguments

        Returns:
            Vulnerability scan results
        """
        data = {
            "scan_type": scan_type,
            "target": target,
            "output_format": output_format,
            "severity": severity,
            "output_file": output_file,
            "additional_args": additional_args
        }
        logger.info(f"🔍 Starting Trivy {scan_type} scan: {target}")
        result = hexstrike_client.safe_post("api/tools/trivy", data)
        if result.get("success"):
            logger.info(f"✅ Trivy scan completed for {target}")
        else:
            logger.error(f"❌ Trivy scan failed for {target}")
        return result
