"""
CLI Argument Parser - Categorized groups for granular control.
"""

import argparse
from typing import Any

def create_advanced_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="V-8 Scanner Elite - Professional Offensive Security Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Command to execute")

    # --- SCAN COMMAND ---
    scan_p = subparsers.add_parser("scan", help="Execute a vulnerability assessment")
    scan_p.add_argument("target", help="URL, IP, or '-' for stdin", nargs='?')
    
    # Power Features
    power = scan_p.add_argument_group("ISEF Power Features")
    power.add_argument("--profile", "-p", help="Load named profile (quick/standard/deep/stealth/bug_bounty/api)")
    power.add_argument("--save-profile", help="Save settings as profile")
    power.add_argument("--adaptive", "-a", action="store_true", help="Enable Autonomous Adaptation")
    power.add_argument("--ai", action="store_true", help="Enable AI Brain (LLM-powered planning, analysis, payload crafting)")
    power.add_argument("--cortex", action="store_true", help="Enable V-8 Cortex (AI validation, autonomous probing, narrative report)")
    power.add_argument("--cortex-model", default="phi3:3.8b", help="Local model name for Cortex (for Ollama)")
    power.add_argument("--cortex-steps", type=int, default=30, help="Max autonomous Cortex agent steps")
    power.add_argument("--no-cortex-stream", action="store_true", help="Disable live Cortex reasoning stream")
    
    # Network/Performance
    perf = scan_p.add_argument_group("Network & Performance")
    perf.add_argument("--concurrency", "-c", type=int, default=20)
    perf.add_argument("--timeout", "-t", type=float, default=30.0)
    perf.add_argument("--rps", type=float, default=10.0, help="Initial Rate Limit")
    perf.add_argument("--jitter", type=float, default=0.1)
    
    # Evasion
    evasion = scan_p.add_argument_group("Advanced Evasion")
    evasion.add_argument("--level", type=int, choices=range(1, 11), default=3)
    evasion.add_argument("--proxy", help="SOCKS5/HTTP Proxy")
    evasion.add_argument("--no-ghost", action="store_false", dest="ghost", help="Disable protocol mimicry")
    
    # Authentication
    auth = scan_p.add_argument_group("Authentication")
    auth.add_argument("--header", help="Static Auth Header")
    auth.add_argument("--login-url", help="Automated login endpoint")
    
    # Output
    out = scan_p.add_argument_group("Output & Verbosity")
    out.add_argument("-o", "--output", help="Save report to file")
    out.add_argument("-v", "--verbose", action="store_true")
    out.add_argument("--debug", action="store_true")

    # --- PROFILE COMMAND ---
    prof_p = subparsers.add_parser("profile", help="Manage scan profiles")
    prof_p.add_argument("action", choices=["list", "show", "delete", "create"], default="list", nargs="?")
    prof_p.add_argument("name", nargs="?", help="Profile identifier")

    return parser
