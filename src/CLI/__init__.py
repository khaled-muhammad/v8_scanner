"""
CLI Main Entry Point - Package coordinator.
"""

import sys
import asyncio
from src.utils.logging import setup_logging
import os
import logging

# Load .env early (HACKCLUB_API_KEY, etc.)
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass
from src.CLI.arguments import create_advanced_parser
from src.CLI.profiles import ProfileManager
from src.CLI.display import UIBuilder
from src.CLI.runner import ScanRunner
from src.core.config import ScannerConfig

async def main():
    ui = UIBuilder()
    parser = create_advanced_parser()
    
    if len(sys.argv) == 1:
        ui.welcome_panel()
        parser.print_help()
        return

    args = parser.parse_args()
    
    # Init Manager
    config_dir = os.path.expanduser("~/.v8_scanner")
    prof_manager = ProfileManager(config_dir)

    if args.command == "scan":
        if args.target == "-":
            # Stdin support
            targets = [line.strip() for line in sys.stdin if line.strip()]
        elif args.target:
            targets = [args.target]
        else:
            parser.print_help()
            return

        if args.verbose or args.debug:
            # Create logs directory
            log_dir = "logs"
            os.makedirs(log_dir, exist_ok=True)
            log_file = f"{log_dir}/scan_{int(asyncio.get_event_loop().time())}.log"
            
            # Use the project's setup_logging() which automatically mutes
            # noisy third-party loggers (httpcore, httpx, urllib3, asyncio)
            # that otherwise flood the log with ~37K useless DEBUG lines.
            setup_logging(
                level="DEBUG" if args.debug else "INFO",
                log_file=log_file,
                verbose=args.verbose,
                debug=args.debug,
            )
            print(f"[*] Logging enabled: {log_file}")
        
        if not (args.verbose or args.debug):
            ui.welcome_panel()
        
        # Build Config from base
        config = ScannerConfig()
        if args.profile:
            p_data = prof_manager.load(args.profile)
            if p_data: 
                config = ScannerConfig.from_dict(p_data)
        
        # Comprehensive Override with CLI flags
        config.target_url = targets[0] if targets else ""
        config.concurrency = args.concurrency
        config.timeout = args.timeout
        config.verbose = args.verbose
        config.debug = args.debug
        if hasattr(args, 'rps'): config.requests_per_second = args.rps
        if hasattr(args, 'jitter'): config.rate_limit_jitter = args.jitter
        
        # Evasion & Brain
        config.evasion_level = args.level
        if hasattr(args, 'adaptive'): config.adaptive_mode = args.adaptive
        if hasattr(args, 'ai') and args.ai: config.enable_ai_brain = True
        if hasattr(args, 'cortex') and args.cortex:
            config.enable_cortex = True
            config.enable_ai_brain = True
            config.ai_provider = config.ai_provider or "ollama"
            config.cortex_model = args.cortex_model
            config.ai_ollama_model = args.cortex_model
            config.cortex_autonomous_steps = args.cortex_steps
            config.cortex_stream_reasoning = not args.no_cortex_stream
        config.enable_evasion = getattr(args, 'ghost', True)
        
        # Apply scan profile if provided
        if hasattr(args, 'profile') and args.profile:
            valid_profiles = {"quick", "standard", "deep", "stealth", "bug_bounty", "api"}
            if args.profile.lower().replace("-", "_") in valid_profiles:
                config.scan_profile = args.profile
        
        # Modules
        config.enable_sqli = not getattr(args, 'no_sqli', False)
        config.enable_xss = not getattr(args, 'no_xss', False)
        config.enable_rce = not getattr(args, 'no_rce', False)
        config.enable_jwt = not getattr(args, 'no_jwt', False)
        if hasattr(args, 'enable_ssrf'): config.enable_ssrf = args.enable_ssrf
        
        # Discovery
        config.enable_crawl = not getattr(args, 'no_crawl', False)
        if hasattr(args, 'crawl_depth'): config.crawl_depth = args.crawl_depth
        if hasattr(args, 'crawl_max'): config.crawl_max_urls = args.crawl_max
        
        # Auth
        if args.header: config.auth_header = args.header
        if args.login_url: config.login_url = args.login_url

        if args.save_profile:
            prof_manager.save(args.save_profile, config.to_dict())

        runner = ScanRunner(config)
        await runner.run()

    elif args.command == "profile":
        if args.action == "list":
            profiles = prof_manager.list_all()
            print(f"Stored Profiles: {', '.join(profiles)}")
        elif args.action == "delete" and args.name:
            prof_manager.delete(args.name)
            print(f"Deleted profile: {args.name}")

if __name__ == "__main__":
    asyncio.run(main())
