from flask import Blueprint, jsonify, request
import os
import shlex
from pathlib import Path
from hexstrike.server.config import logger
from hexstrike.server.command_executor import execute_command, execute_command_with_recovery

tools_bp = Blueprint('tools', __name__)

# ============================================================================
# NETWORK & WEB TOOLS
# ============================================================================

@tools_bp.route("/nmap", methods=["POST"])
def nmap():
    """Execute nmap scan with enhanced logging, caching, and intelligent error handling"""
    try:
        params = request.json
        target = params.get("target", "")
        scan_type = params.get("scan_type", "-sCV")
        ports = params.get("ports", "")
        additional_args = params.get("additional_args", "-T4 -Pn")
        use_recovery = params.get("use_recovery", True)

        if not target:
            logger.warning("🎯 Nmap called without target parameter")
            return jsonify({
                "error": "Target parameter is required"
            }), 400

        command = f"nmap {scan_type}"

        if ports:
            command += f" -p {ports}"

        if additional_args:
            command += f" {additional_args}"

        command += f" {target}"

        logger.info(f"🔍 Starting Nmap scan: {target}")

        # Use intelligent error handling if enabled
        if use_recovery:
            tool_params = {
                "target": target,
                "scan_type": scan_type,
                "ports": ports,
                "additional_args": additional_args
            }
            result = execute_command_with_recovery("nmap", command, tool_params)
        else:
            result = execute_command(command)

        logger.info(f"📊 Nmap scan completed for {target}")
        return jsonify(result)

    except Exception as e:
        logger.error(f"💥 Error in nmap endpoint: {str(e)}")
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500

@tools_bp.route("/gobuster", methods=["POST"])
def gobuster():
    """Execute gobuster with enhanced logging and intelligent error handling"""
    try:
        params = request.json
        url = params.get("url", "")
        mode = params.get("mode", "dir")
        wordlist = params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
        additional_args = params.get("additional_args", "")
        use_recovery = params.get("use_recovery", True)

        if not url:
            logger.warning("🌐 Gobuster called without URL parameter")
            return jsonify({
                "error": "URL parameter is required"
            }), 400

        # Validate mode
        if mode not in ["dir", "dns", "fuzz", "vhost"]:
            logger.warning(f"❌ Invalid gobuster mode: {mode}")
            return jsonify({
                "error": f"Invalid mode: {mode}. Must be one of: dir, dns, fuzz, vhost"
            }), 400

        command = f"gobuster {mode} -u {url} -w {wordlist}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"📁 Starting Gobuster {mode} scan: {url}")

        # Use intelligent error handling if enabled
        if use_recovery:
            tool_params = {
                "target": url,
                "mode": mode,
                "wordlist": wordlist,
                "additional_args": additional_args
            }
            result = execute_command_with_recovery("gobuster", command, tool_params)
        else:
            result = execute_command(command)

        logger.info(f"📊 Gobuster scan completed for {url}")
        return jsonify(result)

    except Exception as e:
        logger.error(f"💥 Error in gobuster endpoint: {str(e)}")
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500

@tools_bp.route("/nuclei", methods=["POST"])
def nuclei():
    """Execute Nuclei vulnerability scanner with enhanced logging and intelligent error handling"""
    try:
        params = request.json
        target = params.get("target", "")
        severity = params.get("severity", "")
        tags = params.get("tags", "")
        template = params.get("template", "")
        additional_args = params.get("additional_args", "")
        use_recovery = params.get("use_recovery", True)

        if not target:
            logger.warning("🎯 Nuclei called without target parameter")
            return jsonify({
                "error": "Target parameter is required"
            }), 400

        command = f"nuclei -u {target}"

        if severity:
            command += f" -severity {severity}"

        if tags:
            command += f" -tags {tags}"

        if template:
            command += f" -t {template}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔬 Starting Nuclei vulnerability scan: {target}")

        # Use intelligent error handling if enabled
        if use_recovery:
            tool_params = {
                "target": target,
                "severity": severity,
                "tags": tags,
                "template": template,
                "additional_args": additional_args
            }
            result = execute_command_with_recovery("nuclei", command, tool_params)
        else:
            result = execute_command(command)

        logger.info(f"📊 Nuclei scan completed for {target}")
        return jsonify(result)

    except Exception as e:
        logger.error(f"💥 Error in nuclei endpoint: {str(e)}")
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500

@tools_bp.route("/nikto", methods=["POST"])
def nikto():
    """Execute nikto web scanner with enhanced logging"""
    try:
        params = request.json
        target = params.get("target", "")
        additional_args = params.get("additional_args", "")

        if not target:
            logger.warning("🎯 Nikto called without target parameter")
            return jsonify({
                "error": "Target parameter is required"
            }), 400

        command = f"nikto -h {target}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔬 Starting Nikto scan: {target}")
        result = execute_command(command)
        logger.info(f"📊 Nikto scan completed for {target}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in nikto endpoint: {str(e)}")
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500

@tools_bp.route("/sqlmap", methods=["POST"])
def sqlmap():
    """Execute sqlmap with enhanced logging"""
    try:
        params = request.json
        url = params.get("url", "")
        data = params.get("data", "")
        additional_args = params.get("additional_args", "")

        if not url:
            logger.warning("🎯 SQLMap called without URL parameter")
            return jsonify({
                "error": "URL parameter is required"
            }), 400

        from hexstrike.server.command_executor import sanitize_input
        safe_url = shlex.quote(url)
        command = f"sqlmap -u {safe_url} --batch"

        if data:
            safe_data = shlex.quote(sanitize_input(data))
            command += f" --data={safe_data}"

        if additional_args:
            safe_args = sanitize_input(additional_args, allow_flags=True)
            command += f" {safe_args}"

        logger.info(f"💉 Starting SQLMap scan: {url}")
        result = execute_command(command)
        logger.info(f"📊 SQLMap scan completed for {url}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in sqlmap endpoint: {str(e)}")
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500

@tools_bp.route("/wpscan", methods=["POST"])
def wpscan():
    """Execute wpscan with enhanced logging"""
    try:
        params = request.json
        url = params.get("url", "")
        additional_args = params.get("additional_args", "")

        if not url:
            logger.warning("🌐 WPScan called without URL parameter")
            return jsonify({
                "error": "URL parameter is required"
            }), 400

        command = f"wpscan --url {url}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting WPScan: {url}")
        result = execute_command(command)
        logger.info(f"📊 WPScan completed for {url}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in wpscan endpoint: {str(e)}")
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500

@tools_bp.route("/enum4linux", methods=["POST"])
def enum4linux():
    """Execute enum4linux with enhanced logging"""
    try:
        params = request.json
        target = params.get("target", "")
        additional_args = params.get("additional_args", "-a")

        if not target:
            logger.warning("🎯 Enum4linux called without target parameter")
            return jsonify({
                "error": "Target parameter is required"
            }), 400

        command = f"enum4linux {additional_args} {target}"

        logger.info(f"🔍 Starting Enum4linux: {target}")
        result = execute_command(command)
        logger.info(f"📊 Enum4linux completed for {target}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in enum4linux endpoint: {str(e)}")
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500

@tools_bp.route("/ffuf", methods=["POST"])
def ffuf():
    """Execute FFuf web fuzzer with enhanced logging"""
    try:
        params = request.json
        url = params.get("url", "")
        wordlist = params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
        mode = params.get("mode", "directory")
        match_codes = params.get("match_codes", "200,204,301,302,307,401,403")
        additional_args = params.get("additional_args", "")

        if not url:
            logger.warning("🌐 FFuf called without URL parameter")
            return jsonify({
                "error": "URL parameter is required"
            }), 400

        command = f"ffuf"

        if mode == "directory":
            command += f" -u {url}/FUZZ -w {wordlist}"
        elif mode == "vhost":
            command += f" -u {url} -H 'Host: FUZZ' -w {wordlist}"
        elif mode == "parameter":
            command += f" -u {url}?FUZZ=value -w {wordlist}"
        else:
            command += f" -u {url} -w {wordlist}"

        command += f" -mc {match_codes}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting FFuf {mode} fuzzing: {url}")
        result = execute_command(command)
        logger.info(f"📊 FFuf fuzzing completed for {url}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in ffuf endpoint: {str(e)}")
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500

@tools_bp.route("/netexec", methods=["POST"])
def netexec():
    """Execute NetExec (formerly CrackMapExec) with enhanced logging"""
    try:
        params = request.json
        target = params.get("target", "")
        protocol = params.get("protocol", "smb")
        username = params.get("username", "")
        password = params.get("password", "")
        hash_value = params.get("hash", "")
        module = params.get("module", "")
        additional_args = params.get("additional_args", "")

        if not target:
            logger.warning("🎯 NetExec called without target parameter")
            return jsonify({
                "error": "Target parameter is required"
            }), 400

        command = f"nxc {protocol} {target}"

        if username:
            command += f" -u {username}"

        if password:
            command += f" -p {password}"

        if hash_value:
            command += f" -H {hash_value}"

        if module:
            command += f" -M {module}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting NetExec {protocol} scan: {target}")
        result = execute_command(command)
        logger.info(f"📊 NetExec scan completed for {target}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in netexec endpoint: {str(e)}")
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500

@tools_bp.route("/amass", methods=["POST"])
def amass():
    """Execute Amass for subdomain enumeration with enhanced logging"""
    try:
        params = request.json
        domain = params.get("domain", "")
        mode = params.get("mode", "enum")
        additional_args = params.get("additional_args", "")

        if not domain:
            logger.warning("🌐 Amass called without domain parameter")
            return jsonify({
                "error": "Domain parameter is required"
            }), 400

        command = f"amass {mode}"

        if mode == "enum":
            command += f" -d {domain}"
        else:
            command += f" -d {domain}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting Amass {mode}: {domain}")
        result = execute_command(command)
        logger.info(f"📊 Amass completed for {domain}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in amass endpoint: {str(e)}")
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500

@tools_bp.route("/subfinder", methods=["POST"])
def subfinder():
    """Execute Subfinder for passive subdomain enumeration with enhanced logging"""
    try:
        params = request.json
        domain = params.get("domain", "")
        silent = params.get("silent", True)
        all_sources = params.get("all_sources", False)
        additional_args = params.get("additional_args", "")

        if not domain:
            logger.warning("🌐 Subfinder called without domain parameter")
            return jsonify({
                "error": "Domain parameter is required"
            }), 400

        command = f"subfinder -d {domain}"

        if silent:
            command += " -silent"

        if all_sources:
            command += " -all"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting Subfinder: {domain}")
        result = execute_command(command)
        logger.info(f"📊 Subfinder completed for {domain}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in subfinder endpoint: {str(e)}")
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500

@tools_bp.route("/smbmap", methods=["POST"])
def smbmap():
    """Execute SMBMap for SMB share enumeration with enhanced logging"""
    try:
        params = request.json
        target = params.get("target", "")
        username = params.get("username", "")
        password = params.get("password", "")
        domain = params.get("domain", "")
        additional_args = params.get("additional_args", "")

        if not target:
            logger.warning("🎯 SMBMap called without target parameter")
            return jsonify({
                "error": "Target parameter is required"
            }), 400

        command = f"smbmap -H {target}"

        if username:
            command += f" -u {username}"

        if password:
            command += f" -p {password}"

        if domain:
            command += f" -d {domain}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting SMBMap: {target}")
        result = execute_command(command)
        logger.info(f"📊 SMBMap completed for {target}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in smbmap endpoint: {str(e)}")
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500

@tools_bp.route("/rustscan", methods=["POST"])
def rustscan():
    """Execute Rustscan for ultra-fast port scanning with enhanced logging"""
    try:
        params = request.json
        target = params.get("target", "")
        ports = params.get("ports", "")
        ulimit = params.get("ulimit", 5000)
        batch_size = params.get("batch_size", 4500)
        timeout = params.get("timeout", 1500)
        scripts = params.get("scripts", "")
        additional_args = params.get("additional_args", "")

        if not target:
            logger.warning("🎯 Rustscan called without target parameter")
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"rustscan -a {target} --ulimit {ulimit} -b {batch_size} -t {timeout}"

        if ports:
            command += f" -p {ports}"

        if scripts:
            command += f" -- -sC -sV"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"⚡ Starting Rustscan: {target}")
        result = execute_command(command)
        logger.info(f"📊 Rustscan completed for {target}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in rustscan endpoint: {str(e)}")
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@tools_bp.route("/masscan", methods=["POST"])
def masscan():
    """Execute Masscan for high-speed Internet-scale port scanning with intelligent rate limiting"""
    try:
        params = request.json
        target = params.get("target", "")
        ports = params.get("ports", "1-65535")
        rate = params.get("rate", 1000)
        interface = params.get("interface", "")
        router_mac = params.get("router_mac", "")
        source_ip = params.get("source_ip", "")
        banners = params.get("banners", False)
        additional_args = params.get("additional_args", "")

        if not target:
            logger.warning("🎯 Masscan called without target parameter")
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"masscan {target} -p{ports} --rate={rate}"

        if interface:
            command += f" -e {interface}"

        if router_mac:
            command += f" --router-mac {router_mac}"

        if source_ip:
            command += f" --source-ip {source_ip}"

        if banners:
            command += " --banners"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🚀 Starting Masscan: {target} at rate {rate}")
        result = execute_command(command)
        logger.info(f"📊 Masscan completed for {target}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in masscan endpoint: {str(e)}")
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@tools_bp.route("/nmap-advanced", methods=["POST"])
def nmap_advanced():
    """Execute advanced Nmap scans with custom NSE scripts and optimized timing"""
    try:
        params = request.json
        target = params.get("target", "")
        scan_type = params.get("scan_type", "-sS")
        ports = params.get("ports", "")
        timing = params.get("timing", "T4")
        nse_scripts = params.get("nse_scripts", "")
        os_detection = params.get("os_detection", False)
        version_detection = params.get("version_detection", False)
        aggressive = params.get("aggressive", False)
        stealth = params.get("stealth", False)
        additional_args = params.get("additional_args", "")

        if not target:
            logger.warning("🎯 Advanced Nmap called without target parameter")
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"nmap {scan_type} {target}"

        if ports:
            command += f" -p {ports}"

        if stealth:
            command += " -T2 -f --mtu 24"
        else:
            command += f" -{timing}"

        if os_detection:
            command += " -O"

        if version_detection:
            command += " -sV"

        if aggressive:
            command += " -A"

        if nse_scripts:
            command += f" --script={nse_scripts}"
        elif not aggressive:  # Default useful scripts if not aggressive
            command += " --script=default,discovery,safe"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting Advanced Nmap: {target}")
        result = execute_command(command)
        logger.info(f"📊 Advanced Nmap completed for {target}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in advanced nmap endpoint: {str(e)}")
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@tools_bp.route("/autorecon", methods=["POST"])
def autorecon():
    """Execute AutoRecon for comprehensive automated reconnaissance"""
    try:
        params = request.json
        target = params.get("target", "")
        output_dir = params.get("output_dir", "/tmp/autorecon")
        port_scans = params.get("port_scans", "top-100-ports")
        service_scans = params.get("service_scans", "default")
        heartbeat = params.get("heartbeat", 60)
        timeout = params.get("timeout", 300)
        additional_args = params.get("additional_args", "")

        if not target:
            logger.warning("🎯 AutoRecon called without target parameter")
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"autorecon {target} -o {output_dir} --heartbeat {heartbeat} --timeout {timeout}"

        if port_scans != "default":
            command += f" --port-scans {port_scans}"

        if service_scans != "default":
            command += f" --service-scans {service_scans}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔄 Starting AutoRecon: {target}")
        result = execute_command(command)
        logger.info(f"📊 AutoRecon completed for {target}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in autorecon endpoint: {str(e)}")
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@tools_bp.route("/enum4linux-ng", methods=["POST"])
def enum4linux_ng():
    """Execute Enum4linux-ng for advanced SMB enumeration with enhanced logging"""
    try:
        params = request.json
        target = params.get("target", "")
        username = params.get("username", "")
        password = params.get("password", "")
        domain = params.get("domain", "")
        shares = params.get("shares", True)
        users = params.get("users", True)
        groups = params.get("groups", True)
        policy = params.get("policy", True)
        additional_args = params.get("additional_args", "")

        if not target:
            logger.warning("🎯 Enum4linux-ng called without target parameter")
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"enum4linux-ng {target}"

        if username:
            command += f" -u {username}"

        if password:
            command += f" -p {password}"

        if domain:
            command += f" -d {domain}"

        # Add specific enumeration options
        enum_options = []
        if shares:
            enum_options.append("S")
        if users:
            enum_options.append("U")
        if groups:
            enum_options.append("G")
        if policy:
            enum_options.append("P")

        if enum_options:
            command += f" -A {','.join(enum_options)}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting Enum4linux-ng: {target}")
        result = execute_command(command)
        logger.info(f"📊 Enum4linux-ng completed for {target}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in enum4linux-ng endpoint: {str(e)}")
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@tools_bp.route("/rpcclient", methods=["POST"])
def rpcclient():
    """Execute rpcclient for RPC enumeration with enhanced logging"""
    try:
        params = request.json
        target = params.get("target", "")
        username = params.get("username", "")
        password = params.get("password", "")
        domain = params.get("domain", "")
        commands = params.get("commands", "enumdomusers;enumdomgroups;querydominfo")
        additional_args = params.get("additional_args", "")

        if not target:
            logger.warning("🎯 rpcclient called without target parameter")
            return jsonify({"error": "Target parameter is required"}), 400

        from hexstrike.server.command_executor import sanitize_input

        # Sanitize all user inputs to prevent command injection
        safe_target = shlex.quote(sanitize_input(target))
        safe_username = sanitize_input(username)
        safe_password = sanitize_input(password)
        safe_domain = sanitize_input(domain)

        # Build authentication string
        auth_string = ""
        if safe_username and safe_password:
            auth_string = f"-U {shlex.quote(safe_username + '%' + safe_password)}"
        elif safe_username:
            auth_string = f"-U {shlex.quote(safe_username)}"
        else:
            auth_string = "-U ''"  # Anonymous

        if safe_domain:
            auth_string += f" -W {shlex.quote(safe_domain)}"

        # Sanitize RPC commands: only allow known-safe rpcclient commands
        allowed_rpc_cmds = {
            "enumdomusers", "enumdomgroups", "querydominfo", "querydispinfo",
            "queryuser", "querygroup", "enumprivs", "lsaenumsid", "lookupnames",
            "getdompwinfo", "getusrdompwinfo", "srvinfo",
        }
        cmd_list = [c.strip() for c in commands.replace(";", "\n").split("\n") if c.strip()]
        safe_cmds = [c for c in cmd_list if c.split()[0] in allowed_rpc_cmds]
        if not safe_cmds:
            safe_cmds = ["enumdomusers", "enumdomgroups", "querydominfo"]
        command_sequence = "\n".join(safe_cmds)

        command = f"echo -e {shlex.quote(command_sequence)} | rpcclient {auth_string} {safe_target}"

        if additional_args:
            safe_args = sanitize_input(additional_args, allow_flags=True)
            command += f" {safe_args}"

        logger.info(f"🔍 Starting rpcclient: {target}")
        result = execute_command(command)
        logger.info(f"📊 rpcclient completed for {target}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in rpcclient endpoint: {str(e)}")
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@tools_bp.route("/nbtscan", methods=["POST"])
def nbtscan():
    """Execute nbtscan for NetBIOS name scanning with enhanced logging"""
    try:
        params = request.json
        target = params.get("target", "")
        verbose = params.get("verbose", False)
        timeout = params.get("timeout", 2)
        additional_args = params.get("additional_args", "")

        if not target:
            logger.warning("🎯 nbtscan called without target parameter")
            return jsonify({"error": "Target parameter is required"}), 400

        command = f"nbtscan -t {timeout}"

        if verbose:
            command += " -v"

        command += f" {target}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting nbtscan: {target}")
        result = execute_command(command)
        logger.info(f"📊 nbtscan completed for {target}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in nbtscan endpoint: {str(e)}")
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@tools_bp.route("/arp-scan", methods=["POST"])
def arp_scan():
    """Execute arp-scan for network discovery with enhanced logging"""
    try:
        params = request.json
        target = params.get("target", "")
        interface = params.get("interface", "")
        local_network = params.get("local_network", False)
        timeout = params.get("timeout", 500)
        retry = params.get("retry", 3)
        additional_args = params.get("additional_args", "")

        if not target and not local_network:
            logger.warning("🎯 arp-scan called without target or local_network parameter")
            return jsonify({"error": "Target or local_network parameter is required"}), 400

        command = "arp-scan"

        if interface:
            command += f" --interface {interface}"

        if local_network:
            command += " --local"
        else:
            command += f" {target}"

        command += f" --timeout {timeout} --retry {retry}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting arp-scan")
        result = execute_command(command)
        logger.info(f"📊 arp-scan completed")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in arp-scan endpoint: {str(e)}")
        return jsonify({"error": f"Server error: {str(e)}"}), 500

# ============================================================================
# CLOUD SECURITY TOOLS
# ============================================================================

@tools_bp.route("/prowler", methods=["POST"])
def prowler():
    """Execute Prowler for AWS security assessment"""
    try:
        params = request.json
        provider = params.get("provider", "aws")
        profile = params.get("profile", "default")
        region = params.get("region", "")
        checks = params.get("checks", "")
        output_dir = params.get("output_dir", "/tmp/prowler_output")
        output_format = params.get("output_format", "json")
        additional_args = params.get("additional_args", "")

        # Ensure output directory exists
        Path(output_dir).mkdir(parents=True, exist_ok=True)

        command = f"prowler {provider}"

        if profile:
            command += f" --profile {profile}"

        if region:
            command += f" --region {region}"

        if checks:
            command += f" --checks {checks}"

        command += f" --output-directory {output_dir}"
        command += f" --output-format {output_format}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"☁️  Starting Prowler {provider} security assessment")
        result = execute_command(command)
        result["output_directory"] = output_dir
        logger.info(f"📊 Prowler assessment completed")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in prowler endpoint: {str(e)}")
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500

@tools_bp.route("/trivy", methods=["POST"])
def trivy():
    """Execute Trivy for container/filesystem vulnerability scanning"""
    try:
        params = request.json
        scan_type = params.get("scan_type", "image")  # image, fs, repo
        target = params.get("target", "")
        output_format = params.get("output_format", "json")
        severity = params.get("severity", "")
        output_file = params.get("output_file", "")
        additional_args = params.get("additional_args", "")

        if not target:
            logger.warning("🎯 Trivy called without target parameter")
            return jsonify({
                "error": "Target parameter is required"
            }), 400

        command = f"trivy {scan_type} {target}"

        if output_format:
            command += f" --format {output_format}"

        if severity:
            command += f" --severity {severity}"

        if output_file:
            command += f" --output {output_file}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🔍 Starting Trivy {scan_type} scan: {target}")
        result = execute_command(command)
        if output_file:
            result["output_file"] = output_file
        logger.info(f"📊 Trivy scan completed for {target}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in trivy endpoint: {str(e)}")
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500

@tools_bp.route("/scout-suite", methods=["POST"])
def scout_suite():
    """Execute Scout Suite for multi-cloud security assessment"""
    try:
        params = request.json
        provider = params.get("provider", "aws")  # aws, azure, gcp, aliyun, oci
        profile = params.get("profile", "default")
        report_dir = params.get("report_dir", "/tmp/scout-suite")
        services = params.get("services", "")
        exceptions = params.get("exceptions", "")
        additional_args = params.get("additional_args", "")

        # Ensure report directory exists
        Path(report_dir).mkdir(parents=True, exist_ok=True)

        command = f"scout {provider}"

        if profile and provider == "aws":
            command += f" --profile {profile}"

        if services:
            command += f" --services {services}"

        if exceptions:
            command += f" --exceptions {exceptions}"

        command += f" --report-dir {report_dir}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"☁️  Starting Scout Suite {provider} assessment")
        result = execute_command(command)
        result["report_directory"] = report_dir
        logger.info(f"📊 Scout Suite assessment completed")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in scout-suite endpoint: {str(e)}")
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@tools_bp.route("/cloudmapper", methods=["POST"])
def cloudmapper():
    """Execute CloudMapper for AWS network visualization and security analysis"""
    try:
        params = request.json
        action = params.get("action", "collect")  # collect, prepare, webserver, find_admins, etc.
        account = params.get("account", "")
        config = params.get("config", "config.json")
        additional_args = params.get("additional_args", "")

        if not account and action != "webserver":
            logger.warning("☁️  CloudMapper called without account parameter")
            return jsonify({"error": "Account parameter is required for most actions"}), 400

        command = f"cloudmapper {action}"

        if account:
            command += f" --account {account}"

        if config:
            command += f" --config {config}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"☁️  Starting CloudMapper {action}")
        result = execute_command(command)
        logger.info(f"📊 CloudMapper {action} completed")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in cloudmapper endpoint: {str(e)}")
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@tools_bp.route("/pacu", methods=["POST"])
def pacu():
    """Execute Pacu for AWS exploitation framework"""
    try:
        params = request.json
        session_name = params.get("session_name", "hexstrike_session")
        modules = params.get("modules", "")
        data_services = params.get("data_services", "")
        regions = params.get("regions", "")
        additional_args = params.get("additional_args", "")

        # Create Pacu command sequence
        commands = []
        commands.append(f"set_session {session_name}")

        if data_services:
            commands.append(f"data {data_services}")

        if regions:
            commands.append(f"set_regions {regions}")

        if modules:
            for module in modules.split(","):
                commands.append(f"run {module.strip()}")

        commands.append("exit")

        # Create command file
        command_file = "/tmp/pacu_commands.txt"
        with open(command_file, "w") as f:
            f.write("\n".join(commands))

        command = f"pacu < {command_file}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"☁️  Starting Pacu AWS exploitation")
        result = execute_command(command)

        # Cleanup
        try:
            os.remove(command_file)
        except:
            pass

        logger.info(f"📊 Pacu exploitation completed")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in pacu endpoint: {str(e)}")
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@tools_bp.route("/kube-hunter", methods=["POST"])
def kube_hunter():
    """Execute kube-hunter for Kubernetes penetration testing"""
    try:
        params = request.json
        target = params.get("target", "")
        remote = params.get("remote", "")
        cidr = params.get("cidr", "")
        interface = params.get("interface", "")
        active = params.get("active", False)
        report = params.get("report", "json")
        additional_args = params.get("additional_args", "")

        command = "kube-hunter"

        if target:
            command += f" --remote {target}"
        elif remote:
            command += f" --remote {remote}"
        elif cidr:
            command += f" --cidr {cidr}"
        elif interface:
            command += f" --interface {interface}"
        else:
            # Default to pod scanning
            command += " --pod"

        if active:
            command += " --active"

        if report:
            command += f" --report {report}"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"☁️  Starting kube-hunter Kubernetes scan")
        result = execute_command(command)
        logger.info(f"📊 kube-hunter scan completed")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in kube-hunter endpoint: {str(e)}")
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@tools_bp.route("/kube-bench", methods=["POST"])
def kube_bench():
    """Execute kube-bench for CIS Kubernetes benchmark checks"""
    try:
        params = request.json
        targets = params.get("targets", "")  # master, node, etcd, policies
        version = params.get("version", "")
        config_dir = params.get("config_dir", "")
        output_format = params.get("output_format", "json")
        additional_args = params.get("additional_args", "")

        command = "kube-bench"

        if targets:
            command += f" --targets {targets}"

        if version:
            command += f" --version {version}"

        if config_dir:
            command += f" --config-dir {config_dir}"

        if output_format:
            command += f" --outputfile /tmp/kube-bench-results.{output_format} --json"

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"☁️  Starting kube-bench CIS benchmark")
        result = execute_command(command)
        logger.info(f"📊 kube-bench benchmark completed")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in kube-bench endpoint: {str(e)}")
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@tools_bp.route("/docker-bench-security", methods=["POST"])
def docker_bench_security():
    """Execute Docker Bench for Security for Docker security assessment"""
    try:
        params = request.json
        checks = params.get("checks", "")  # Specific checks to run
        exclude = params.get("exclude", "")  # Checks to exclude
        output_file = params.get("output_file", "/tmp/docker-bench-results.json")
        additional_args = params.get("additional_args", "")

        command = "docker-bench-security"

        if checks:
            command += f" -c {checks}"

        if exclude:
            command += f" -e {exclude}"

        if output_file:
            # Note: docker-bench outputs usually to stdout or specific file location handling might differ
            # Assuming standard output redirection or flag support
            pass

        if additional_args:
            command += f" {additional_args}"

        logger.info(f"🐳 Starting Docker Bench for Security")
        result = execute_command(command)
        logger.info(f"📊 Docker Bench completed")
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in docker-bench-security endpoint: {str(e)}")
        return jsonify({"error": f"Server error: {str(e)}"}), 500

# ============================================================================
# ADDITIONAL TOOL ROUTES
# ============================================================================

@tools_bp.route("/clair", methods=["POST"])
def clair():
    """Container vulnerability analysis with Clair"""
    try:
        params = request.json or {}
        image = params.get("image", "")
        config = params.get("config", "")
        output_format = params.get("output_format", "")
        additional_args = params.get("additional_args", "")
        if not image:
            return jsonify({"error": "image is required"}), 400
        command = f"clairctl analyze {image}"
        if config:
            command += f" --config {config}"
        if output_format:
            command += f" --format {output_format}"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting Clair analyze: {image}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in clair endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/falco", methods=["POST"])
def falco():
    """Runtime security monitoring with Falco"""
    try:
        params = request.json or {}
        config_file = params.get("config_file", "")
        rules_file = params.get("rules_file", "")
        output_format = params.get("output_format", "")
        duration = params.get("duration", 60)
        additional_args = params.get("additional_args", "")
        command = f"timeout {duration} falco"
        if config_file:
            command += f" -c {config_file}"
        if rules_file:
            command += f" -r {rules_file}"
        if output_format:
            command += f" -o {output_format}"
        if additional_args:
            command += f" {additional_args}"
        logger.info("🔍 Starting Falco")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in falco endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/checkov", methods=["POST"])
def checkov():
    """IaC security scanning with Checkov"""
    try:
        params = request.json or {}
        directory = params.get("directory", ".")
        framework = params.get("framework", "")
        check = params.get("check", "")
        skip_check = params.get("skip_check", "")
        output_format = params.get("output_format", "")
        additional_args = params.get("additional_args", "")
        command = f"checkov -d {directory}"
        if framework:
            command += f" --framework {framework}"
        if check:
            command += f" --check {check}"
        if skip_check:
            command += f" --skip-check {skip_check}"
        if output_format:
            command += f" --output-format {output_format}"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting Checkov: {directory}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in checkov endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/terrascan", methods=["POST"])
def terrascan():
    """IaC security scanning with Terrascan"""
    try:
        params = request.json or {}
        scan_type = params.get("scan_type", "terraform")
        iac_dir = params.get("iac_dir", ".")
        policy_type = params.get("policy_type", "")
        output_format = params.get("output_format", "")
        severity = params.get("severity", "")
        additional_args = params.get("additional_args", "")
        command = f"terrascan scan -t {scan_type} -d {iac_dir}"
        if policy_type:
            command += f" --policy-type {policy_type}"
        if output_format:
            command += f" -o {output_format}"
        if severity:
            command += f" --severity {severity}"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting Terrascan: {iac_dir}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in terrascan endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/dirb", methods=["POST"])
def dirb():
    """Directory brute-force with dirb"""
    try:
        params = request.json or {}
        url = params.get("url", "")
        wordlist = params.get("wordlist", "")
        additional_args = params.get("additional_args", "")
        if not url:
            return jsonify({"error": "url is required"}), 400
        command = f"dirb {url}"
        if wordlist:
            command += f" {wordlist}"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting dirb: {url}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in dirb endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/feroxbuster", methods=["POST"])
def feroxbuster():
    """Content discovery with feroxbuster"""
    try:
        params = request.json or {}
        url = params.get("url", "")
        wordlist = params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
        threads = params.get("threads", 10)
        additional_args = params.get("additional_args", "")
        if not url:
            return jsonify({"error": "url is required"}), 400
        command = f"feroxbuster -u {url} -w {wordlist} -t {threads}"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting feroxbuster: {url}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in feroxbuster endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/dotdotpwn", methods=["POST"])
def dotdotpwn():
    """Directory traversal testing with dotdotpwn"""
    try:
        params = request.json or {}
        target = params.get("target", "")
        module = params.get("module", "http")
        additional_args = params.get("additional_args", "")
        if not target:
            return jsonify({"error": "target is required"}), 400
        command = f"dotdotpwn -m {module} -h {target} -b"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting dotdotpwn: {target}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in dotdotpwn endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/xsser", methods=["POST"])
def xsser():
    """XSS testing with xsser"""
    try:
        params = request.json or {}
        url = params.get("url", "")
        params_list = params.get("params", "")
        additional_args = params.get("additional_args", "")
        if not url:
            return jsonify({"error": "url is required"}), 400
        command = f"xsser --url '{url}'"
        if params_list:
            command += f" --payload '{params_list}'"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting xsser: {url}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in xsser endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/wfuzz", methods=["POST"])
def wfuzz():
    """Web fuzzing with wfuzz"""
    try:
        params = request.json or {}
        url = params.get("url", "")
        wordlist = params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
        additional_args = params.get("additional_args", "")
        if not url:
            return jsonify({"error": "url is required"}), 400
        command = f"wfuzz -w {wordlist} '{url}'"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting wfuzz: {url}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in wfuzz endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/dirsearch", methods=["POST"])
def dirsearch():
    """Directory discovery with dirsearch"""
    try:
        params = request.json or {}
        url = params.get("url", "")
        extensions = params.get("extensions", "")
        wordlist = params.get("wordlist", "")
        threads = params.get("threads", "")
        recursive = params.get("recursive", False)
        additional_args = params.get("additional_args", "")
        if not url:
            return jsonify({"error": "url is required"}), 400
        command = f"dirsearch -u {url}"
        if extensions:
            command += f" -e {extensions}"
        if wordlist:
            command += f" -w {wordlist}"
        if threads:
            command += f" -t {threads}"
        if recursive:
            command += " -r"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting dirsearch: {url}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in dirsearch endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/katana", methods=["POST"])
def katana():
    """Web crawler with katana"""
    try:
        params = request.json or {}
        url = params.get("url", "")
        depth = params.get("depth", "")
        js_crawl = params.get("js_crawl", False)
        form_extraction = params.get("form_extraction", False)
        output_format = params.get("output_format", "")
        additional_args = params.get("additional_args", "")
        if not url:
            return jsonify({"error": "url is required"}), 400
        command = f"katana -u {url}"
        if depth:
            command += f" -d {depth}"
        if js_crawl:
            command += " -jc"
        if form_extraction:
            command += " -kf all"
        if output_format:
            command += f" -o {output_format}"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting katana: {url}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in katana endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/gau", methods=["POST"])
def gau():
    """URL discovery with gau"""
    try:
        params = request.json or {}
        domain = params.get("domain", "")
        providers = params.get("providers", "")
        include_subs = params.get("include_subs", False)
        blacklist = params.get("blacklist", "")
        additional_args = params.get("additional_args", "")
        if not domain:
            return jsonify({"error": "domain is required"}), 400
        command = f"gau {domain}"
        if providers:
            command += f" --providers {providers}"
        if include_subs:
            command += " --subs"
        if blacklist:
            command += f" --blacklist {blacklist}"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting gau: {domain}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in gau endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/waybackurls", methods=["POST"])
def waybackurls():
    """Historical URLs with waybackurls"""
    try:
        params = request.json or {}
        domain = params.get("domain", "")
        get_versions = params.get("get_versions", False)
        no_subs = params.get("no_subs", False)
        additional_args = params.get("additional_args", "")
        if not domain:
            return jsonify({"error": "domain is required"}), 400
        command = f"waybackurls {domain}"
        if get_versions:
            command += " --get-versions"
        if no_subs:
            command += " --no-subs"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting waybackurls: {domain}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in waybackurls endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/arjun", methods=["POST"])
def arjun():
    """Parameter discovery with arjun"""
    try:
        params = request.json or {}
        url = params.get("url", "")
        method = params.get("method", "GET")
        wordlist = params.get("wordlist", "")
        delay = params.get("delay", "")
        threads = params.get("threads", 10)
        stable = params.get("stable", False)
        additional_args = params.get("additional_args", "")
        if not url:
            return jsonify({"error": "url is required"}), 400
        command = f"arjun -u {url} -m {method} -t {threads}"
        if wordlist:
            command += f" -w {wordlist}"
        if delay:
            command += f" --delay {delay}"
        if stable:
            command += " --stable"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting arjun: {url}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in arjun endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/paramspider", methods=["POST"])
def paramspider():
    """Parameter mining with paramspider"""
    try:
        params = request.json or {}
        domain = params.get("domain", "")
        level = params.get("level", "")
        exclude = params.get("exclude", "")
        output = params.get("output", "")
        additional_args = params.get("additional_args", "")
        if not domain:
            return jsonify({"error": "domain is required"}), 400
        command = f"paramspider -d {domain}"
        if level:
            command += f" -l {level}"
        if exclude:
            command += f" --exclude {exclude}"
        if output:
            command += f" -o {output}"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting paramspider: {domain}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in paramspider endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/x8", methods=["POST"])
def x8():
    """Hidden parameters with x8"""
    try:
        params = request.json or {}
        url = params.get("url", "")
        wordlist = params.get("wordlist", "")
        method = params.get("method", "GET")
        body = params.get("body", "")
        headers = params.get("headers", "")
        additional_args = params.get("additional_args", "")
        if not url:
            return jsonify({"error": "url is required"}), 400
        command = f"x8 -u {url} -X {method}"
        if wordlist:
            command += f" -w {wordlist}"
        if body:
            command += f" -b '{body}'"
        if headers:
            command += f" -H '{headers}'"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting x8: {url}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in x8 endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/jaeles", methods=["POST"])
def jaeles():
    """Vulnerability scanning with jaeles"""
    try:
        params = request.json or {}
        url = params.get("url", "")
        signatures = params.get("signatures", "")
        config = params.get("config", "")
        threads = params.get("threads", 5)
        timeout = params.get("timeout", 10)
        additional_args = params.get("additional_args", "")
        if not url:
            return jsonify({"error": "url is required"}), 400
        command = f"jaeles scan -u {url} -c {threads} --timeout {timeout}"
        if signatures:
            command += f" -s {signatures}"
        if config:
            command += f" --config {config}"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting jaeles: {url}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in jaeles endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/dalfox", methods=["POST"])
def dalfox():
    """XSS scanning with dalfox"""
    try:
        params = request.json or {}
        url = params.get("url", "")
        pipe_mode = params.get("pipe_mode", False)
        blind = params.get("blind", False)
        mining_dom = params.get("mining_dom", False)
        mining_dict = params.get("mining_dict", "")
        custom_payload = params.get("custom_payload", "")
        additional_args = params.get("additional_args", "")
        if not url and not pipe_mode:
            return jsonify({"error": "url is required (or pipe_mode)"}), 400
        if pipe_mode:
            command = "dalfox pipe"
        else:
            command = f"dalfox url {url}"
        if blind:
            command += " --blind"
        if mining_dom:
            command += " --mining-doms"
        if mining_dict:
            command += f" --mining-dict {mining_dict}"
        if custom_payload:
            command += f" --payload {custom_payload}"
        if additional_args:
            command += f" {additional_args}"
        logger.info("🔍 Starting dalfox")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in dalfox endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/httpx", methods=["POST"])
def httpx():
    """HTTP probing with httpx"""
    try:
        params = request.json or {}
        target = params.get("target", "")
        probe = params.get("probe", False)
        tech_detect = params.get("tech_detect", False)
        status_code = params.get("status_code", False)
        content_length = params.get("content_length", False)
        title = params.get("title", False)
        web_server = params.get("web_server", False)
        threads = params.get("threads", 50)
        additional_args = params.get("additional_args", "")
        if not target:
            return jsonify({"error": "target is required"}), 400
        # Use -u for URL strings, -l only for file paths
        if target.startswith("/") or target.startswith("./"):
            command = f"httpx -l {target} -t {threads}"
        else:
            command = f"echo '{target}' | httpx -t {threads}"
        if probe:
            command += " -probe"
        if tech_detect:
            command += " -td"
        if status_code:
            command += " -sc"
        if content_length:
            command += " -cl"
        if title:
            command += " -title"
        if web_server:
            command += " -web-server"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting httpx: {target}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in httpx endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/anew", methods=["POST"])
def anew():
    """Data processing with anew"""
    try:
        params = request.json or {}
        input_data = params.get("input_data", "")
        output_file = params.get("output_file", "")
        additional_args = params.get("additional_args", "")
        if not input_data:
            return jsonify({"error": "input_data is required"}), 400
        command = f"echo '{input_data}' | anew"
        if output_file:
            command += f" {output_file}"
        if additional_args:
            command += f" {additional_args}"
        logger.info("🔍 Starting anew")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in anew endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/qsreplace", methods=["POST"])
def qsreplace():
    """Query string replace with qsreplace"""
    try:
        params = request.json or {}
        urls = params.get("urls", "")
        replacement = params.get("replacement", "")
        additional_args = params.get("additional_args", "")
        if not urls:
            return jsonify({"error": "urls is required"}), 400
        command = f"echo '{urls}' | qsreplace '{replacement or 'FUZZ'}'"
        if additional_args:
            command += f" {additional_args}"
        logger.info("🔍 Starting qsreplace")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in qsreplace endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/uro", methods=["POST"])
def uro():
    """URL filtering with uro"""
    try:
        params = request.json or {}
        urls = params.get("urls", "")
        whitelist = params.get("whitelist", "")
        blacklist = params.get("blacklist", "")
        additional_args = params.get("additional_args", "")
        if not urls:
            return jsonify({"error": "urls is required"}), 400
        command = f"echo '{urls}' | uro"
        if whitelist:
            command += f" -w {whitelist}"
        if blacklist:
            command += f" -b {blacklist}"
        if additional_args:
            command += f" {additional_args}"
        logger.info("🔍 Starting uro")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in uro endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/http-framework", methods=["POST"])
def http_framework():
    """HTTP testing framework - uses hexstrike.server.web_testing.HTTPTestingFramework"""
    try:
        try:
            from hexstrike.server.web_testing import HTTPTestingFramework
        except ImportError as ie:
            logger.warning(f"web_testing module not available: {ie}")
            return jsonify({"error": "web_testing module not available. Install or create hexstrike.server.web_testing with HTTPTestingFramework."}), 503
        params = request.json or {}
        action = params.get("action", "request")
        url = params.get("url", "")
        method = params.get("method", "GET")
        data = params.get("data", "")
        headers = params.get("headers", {})
        cookies = params.get("cookies", {})
        framework = HTTPTestingFramework()
        if action == "request":
            result = framework.intercept_request(url=url, method=method, data=data, headers=headers, cookies=cookies)
        elif action == "spider":
            max_depth = params.get("max_depth", 3)
            max_pages = params.get("max_pages", 100)
            result = framework.spider_website(base_url=url, max_depth=max_depth, max_pages=max_pages)
        elif action == "proxy_history":
            result = {"success": True, "proxy_history": framework.proxy_history}
        elif action == "set_rules":
            framework.set_match_replace_rules(params.get("rules", []))
            result = {"success": True, "message": "Match/replace rules updated"}
        elif action == "set_scope":
            host = params.get("host", "")
            include_subdomains = params.get("include_subdomains", True)
            framework.set_scope(host=host, include_subdomains=include_subdomains)
            result = {"success": True, "message": f"Scope set to {host}"}
        elif action == "repeater":
            request_spec = params.get("request", {"url": url, "method": method, "data": data, "headers": headers})
            result = framework.send_custom_request(request_spec)
        elif action == "intruder":
            location = params.get("location", "query")
            intruder_params = params.get("params", [])
            payloads = params.get("payloads", None)
            base_data = params.get("base_data", None)
            max_requests = params.get("max_requests", 100)
            result = framework.intruder_sniper(
                url=url, method=method, location=location,
                params=intruder_params, payloads=payloads,
                base_data=base_data, max_requests=max_requests
            )
        else:
            return jsonify({"error": f"Unknown action: {action}"}), 400
        return jsonify(result if isinstance(result, dict) else {"result": result})
    except Exception as e:
        logger.error(f"💥 Error in http-framework endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/browser-agent", methods=["POST"])
def browser_agent():
    """Browser automation - uses hexstrike.server.web_testing.BrowserAgent"""
    try:
        try:
            from hexstrike.server.web_testing import BrowserAgent
        except ImportError as ie:
            logger.warning(f"web_testing module not available: {ie}")
            return jsonify({"error": "web_testing module not available. Install or create hexstrike.server.web_testing with BrowserAgent."}), 503
        params = request.json or {}
        action = params.get("action", "navigate")
        url = params.get("url", "")
        headless = params.get("headless", True)
        wait_time = params.get("wait_time", 2)
        proxy_port = params.get("proxy_port", "")
        active_tests = params.get("active_tests", False)
        agent = BrowserAgent()
        setup_ok = agent.setup_browser(headless=headless, proxy_port=int(proxy_port) if proxy_port else None)
        if not setup_ok:
            return jsonify({"error": "Failed to setup browser (selenium/chrome not available)"}), 503
        try:
            if action == "navigate":
                result = agent.navigate_and_inspect(url=url, wait_time=wait_time)
                if active_tests and result.get("success"):
                    active_result = agent.run_active_tests(result.get("page_info", {}))
                    result["active_tests"] = active_result
            elif action == "screenshot":
                if not url:
                    return jsonify({"error": "url is required for screenshot action"}), 400
                result = agent.navigate_and_inspect(url=url, wait_time=wait_time)
                result = {"success": True, "screenshot": result.get("screenshot", ""), "url": url}
            elif action == "close":
                agent.close_browser()
                result = {"success": True, "message": "Browser closed"}
            elif action == "status":
                result = {
                    "success": True,
                    "browser_active": agent.driver is not None,
                    "screenshots_taken": len(agent.screenshots),
                    "pages_inspected": len(agent.page_sources)
                }
            else:
                return jsonify({"error": f"Unknown action: {action}"}), 400
        finally:
            if action != "close":
                agent.close_browser()
        return jsonify(result if isinstance(result, dict) else {"result": result})
    except Exception as e:
        logger.error(f"💥 Error in browser-agent endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/burpsuite-alternative", methods=["POST"])
def burpsuite_alternative():
    """Comprehensive scan using http_framework and browser_agent"""
    try:
        try:
            from hexstrike.server.web_testing import HTTPTestingFramework, BrowserAgent
        except ImportError as ie:
            logger.warning(f"web_testing module not available: {ie}")
            return jsonify({"error": "web_testing module not available. Install or create hexstrike.server.web_testing."}), 503
        params = request.json or {}
        target = params.get("target", "")
        scan_type = params.get("scan_type", "full")
        headless = params.get("headless", True)
        max_depth = params.get("max_depth", 2)
        max_pages = params.get("max_pages", 50)
        if not target:
            return jsonify({"error": "target is required"}), 400
        results = {"http_framework": None, "browser_agent": None}
        # Phase 1: HTTP framework spider
        http_fw = HTTPTestingFramework()
        results["http_framework"] = http_fw.spider_website(
            base_url=target, max_depth=max_depth, max_pages=max_pages
        )
        # Phase 2: Browser agent inspection
        browser = BrowserAgent()
        if browser.setup_browser(headless=headless):
            try:
                results["browser_agent"] = browser.navigate_and_inspect(url=target, wait_time=2)
                # Run active tests if full scan
                if scan_type == "full" and results["browser_agent"].get("success"):
                    active = browser.run_active_tests(results["browser_agent"].get("page_info", {}))
                    results["browser_agent"]["active_tests"] = active
            finally:
                browser.close_browser()
        else:
            results["browser_agent"] = {"success": False, "error": "Browser setup failed (selenium/chrome not available)"}
        return jsonify(results)
    except Exception as e:
        logger.error(f"💥 Error in burpsuite-alternative endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/zap", methods=["POST"])
def zap():
    """OWASP ZAP scanning"""
    try:
        params = request.json or {}
        target = params.get("target", "")
        scan_type = params.get("scan_type", "quick")
        api_key = params.get("api_key", "")
        daemon = params.get("daemon", False)
        port = params.get("port", 8090)
        host = params.get("host", "127.0.0.1")
        format_type = params.get("format", "json")
        output_file = params.get("output_file", "")
        additional_args = params.get("additional_args", "")
        if daemon:
            command = f"zaproxy -daemon -host {host} -port {port}"
            if api_key:
                command += f" -config api.key={api_key}"
        else:
            if not target:
                return jsonify({"error": "target is required for quick scan"}), 400
            command = f"zaproxy -cmd -quickurl {target}"
            if api_key:
                command += f" -config api.key={api_key}"
            if format_type:
                command += f" -format {format_type}"
            if output_file:
                command += f" -output {output_file}"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting ZAP: {target or 'daemon'}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in zap endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/wafw00f", methods=["POST"])
def wafw00f():
    """WAF detection with wafw00f"""
    try:
        params = request.json or {}
        target = params.get("target", "")
        additional_args = params.get("additional_args", "")
        if not target:
            return jsonify({"error": "target is required"}), 400
        command = f"wafw00f {target}"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting wafw00f: {target}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in wafw00f endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/fierce", methods=["POST"])
def fierce():
    """DNS recon with fierce"""
    try:
        params = request.json or {}
        domain = params.get("domain", "")
        dns_server = params.get("dns_server", "")
        additional_args = params.get("additional_args", "")
        if not domain:
            return jsonify({"error": "domain is required"}), 400
        command = f"fierce --domain {domain}"
        if dns_server:
            command += f" --dns {dns_server}"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting fierce: {domain}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in fierce endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/dnsenum", methods=["POST"])
def dnsenum():
    """DNS enumeration with dnsenum"""
    try:
        params = request.json or {}
        domain = params.get("domain", "")
        dns_server = params.get("dns_server", "")
        wordlist = params.get("wordlist", "")
        additional_args = params.get("additional_args", "")
        if not domain:
            return jsonify({"error": "domain is required"}), 400
        command = f"dnsenum {domain}"
        if dns_server:
            command += f" --dnsserver {dns_server}"
        if wordlist:
            command += f" -f {wordlist}"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting dnsenum: {domain}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in dnsenum endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/api_fuzzer", methods=["POST"])
def api_fuzzer():
    """API fuzzing - tests endpoints or uses ffuf for discovery"""
    try:
        params = request.json or {}
        base_url = params.get("base_url", "")
        endpoints = params.get("endpoints", [])
        methods = params.get("methods", ["GET"])
        wordlist = params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
        if not base_url:
            return jsonify({"error": "base_url is required"}), 400
        if endpoints:
            results = []
            for ep in endpoints:
                for method in methods:
                    url = base_url.rstrip("/") + "/" + ep.lstrip("/")
                    cmd = f"curl -s -o /dev/null -w '%{{http_code}}' -X {method} '{url}'"
                    r = execute_command(cmd)
                    results.append({"url": url, "method": method, "result": r})
            return jsonify({"results": results})
        command = f"ffuf -u {base_url}/FUZZ -w {wordlist} -mc 200,201,204,301,302,401,403"
        logger.info(f"🔍 Starting API fuzzer: {base_url}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in api_fuzzer endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/graphql_scanner", methods=["POST"])
def graphql_scanner():
    """GraphQL security - introspection, depth limits, batch queries"""
    try:
        params = request.json or {}
        endpoint = params.get("endpoint", "")
        introspection = params.get("introspection", True)
        query_depth = params.get("query_depth", 5)
        mutations = params.get("mutations", False)
        if not endpoint:
            return jsonify({"error": "endpoint is required"}), 400
        results = {}
        if introspection:
            intro_query = '{"query":"{ __schema { types { name fields { name } } } }"}'
            cmd = f"curl -s -X POST -H 'Content-Type: application/json' -d '{intro_query}' '{endpoint}'"
            r = execute_command(cmd)
            results["introspection"] = r
        # Build a nested depth test query: { __typename a1: __typename { a2: __typename { ... } } }
        depth_inner = "{ __typename }"
        for i in range(query_depth):
            depth_inner = "{ __typename nested_" + str(i) + ": __type(name: \\\"Query\\\") " + depth_inner + " }"
        depth_payload = '{"query":"' + depth_inner + '"}'
        cmd2 = f"curl -s -X POST -H 'Content-Type: application/json' -d '{depth_payload}' '{endpoint}'"
        r2 = execute_command(cmd2)
        results["depth_test"] = r2
        if mutations:
            mutation_query = '{"query":"{ __schema { mutationType { fields { name args { name type { name } } } } } }"}'
            cmd3 = f"curl -s -X POST -H 'Content-Type: application/json' -d '{mutation_query}' '{endpoint}'"
            r3 = execute_command(cmd3)
            results["mutations"] = r3
        return jsonify(results)
    except Exception as e:
        logger.error(f"💥 Error in graphql_scanner endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/jwt_analyzer", methods=["POST"])
def jwt_analyzer():
    """JWT analysis - decode, algorithm check, expiration, none alg attack"""
    try:
        import base64
        import json as json_mod
        params = request.json or {}
        jwt_token = params.get("jwt_token", "")
        target_url = params.get("target_url", "")
        if not jwt_token:
            return jsonify({"error": "jwt_token is required"}), 400
        parts = jwt_token.split(".")
        result = {"header": None, "payload": None, "valid": True, "none_alg_test": None}
        if len(parts) >= 2:
            try:
                pad = parts[0] + "=="
                result["header"] = json_mod.loads(base64.urlsafe_b64decode(pad))
            except Exception:
                result["header"] = parts[0]
            try:
                pad2 = parts[1] + "=="
                result["payload"] = json_mod.loads(base64.urlsafe_b64decode(pad2))
            except Exception:
                result["payload"] = parts[1]
        if target_url:
            none_alg = parts[0] + "." + parts[1] + "."
            cmd = f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Authorization: Bearer {none_alg}' '{target_url}'"
            r = execute_command(cmd)
            result["none_alg_test"] = r
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in jwt_analyzer endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/api_schema_analyzer", methods=["POST"])
def api_schema_analyzer():
    """Fetch and analyze OpenAPI/Swagger schemas"""
    try:
        params = request.json or {}
        schema_url = params.get("schema_url", "")
        schema_type = params.get("schema_type", "openapi")
        if not schema_url:
            return jsonify({"error": "schema_url is required"}), 400
        command = f"curl -s '{schema_url}'"
        logger.info(f"🔍 Fetching schema: {schema_url}")
        result = execute_command(command)
        if result.get("stdout"):
            try:
                import json as json_mod
                schema = json_mod.loads(result["stdout"])
                result["parsed"] = {"paths": list(schema.get("paths", {}).keys())[:50], "type": schema_type}
            except Exception:
                result["parsed"] = None
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in api_schema_analyzer endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/hakrawler", methods=["POST"])
def hakrawler():
    """Web endpoint discovery with hakrawler"""
    try:
        params = request.json or {}
        url = params.get("url", "")
        depth = params.get("depth", 2)
        forms = params.get("forms", False)
        robots = params.get("robots", False)
        sitemap = params.get("sitemap", False)
        wayback = params.get("wayback", False)
        additional_args = params.get("additional_args", "")
        if not url:
            return jsonify({"error": "url is required"}), 400
        command = f"echo '{url}' | hakrawler -d {depth} -s -subs -u"
        if forms:
            command += " -forms"
        if robots:
            command += " -robots"
        if sitemap:
            command += " -sitemap"
        if wayback:
            command += " -wayback"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting hakrawler: {url}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in hakrawler endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/burpsuite", methods=["POST"])
def burpsuite():
    """Burp Suite CLI scanning"""
    try:
        params = request.json or {}
        project_file = params.get("project_file", "")
        config_file = params.get("config_file", "")
        target = params.get("target", "")
        headless = params.get("headless", False)
        scan_type = params.get("scan_type", "")
        scan_config = params.get("scan_config", "")
        output_file = params.get("output_file", "")
        additional_args = params.get("additional_args", "")
        command = "java -jar /opt/BurpSuitePro/burpsuite_pro.jar"
        if headless:
            command += " --unpause-spider-and-scanner"
        if project_file:
            command += f" --project-file={project_file}"
        if config_file:
            command += f" --config-file={config_file}"
        if scan_type:
            command += f" --scan-type={scan_type}"
        if scan_config:
            command += f" --scan-config={scan_config}"
        if target:
            command += f" --target-url={target}"
        if output_file:
            command += f" > {output_file}"
        if additional_args:
            command += f" {additional_args}"
        logger.info(f"🔍 Starting Burp Suite scan: {target}")
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in burpsuite endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500

@tools_bp.route("/api_audit", methods=["POST"])
def api_audit():
    """Comprehensive API security audit - orchestrates multiple API testing tools"""
    try:
        params = request.json or {}
        url = params.get("url", "")
        additional_args = params.get("additional_args", "")
        if not url:
            return jsonify({"error": "url is required"}), 400
        results = {"fuzzing": None, "schema": None, "baseline": None}
        # Phase 1: API endpoint discovery via ffuf
        wordlist = "/usr/share/wordlists/dirb/common.txt"
        fuzz_cmd = f"ffuf -u {url}/FUZZ -w {wordlist} -mc 200,201,204,301,302,401,403 -t 20 -timeout 10"
        logger.info(f"🏥 API audit phase 1 - endpoint discovery: {url}")
        results["fuzzing"] = execute_command(fuzz_cmd)
        # Phase 2: Schema fetch attempt (common paths)
        for path in ["/openapi.json", "/swagger.json", "/api-docs", "/v2/api-docs", "/v3/api-docs"]:
            schema_cmd = f"curl -s -o /dev/null -w '%{{http_code}}' '{url.rstrip('/')}{path}'"
            r = execute_command(schema_cmd)
            stdout = r.get("stdout", "").strip()
            if stdout in ("200", "301", "302"):
                fetch_cmd = f"curl -s '{url.rstrip('/')}{path}'"
                results["schema"] = execute_command(fetch_cmd)
                break
        # Phase 3: Baseline request to check target health
        baseline_cmd = f"curl -s -o /dev/null -w '%{{http_code}}\\n%{{time_total}}' '{url}'"
        results["baseline"] = execute_command(baseline_cmd)
        logger.info(f"✅ API audit completed for {url}")
        return jsonify({"success": True, "results": results})
    except Exception as e:
        logger.error(f"💥 Error in api_audit endpoint: {str(e)}")
        return jsonify({"error": str(e)}), 500
