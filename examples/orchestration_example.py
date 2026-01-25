"""
Example usage of the ScanOrchestrator.

This demonstrates how to use the new orchestration system
to organize and coordinate scanning operations.
"""

import asyncio
import logging

from src.core.orchestration import (
    ScanOrchestrator,
    ScanPhase,
    TaskPriority,
)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

logger = logging.getLogger(__name__)


# Example scanner functions
async def crawler_task(url: str):
    """Simulate crawler task."""
    logger.info(f"🕷️  Crawling {url}...")
    await asyncio.sleep(2)  # Simulate work
    return {
        "links": ["http://example.com/page1", "http://example.com/page2"],
        "forms": [{"action": "/login", "method": "POST"}],
    }


async def network_scan_task(url: str):
    """Simulate network scan."""
    logger.info(f"🌐 Scanning network for {url}...")
    await asyncio.sleep(1.5)
    return {
        "open_ports": [80, 443, 8080],
        "services": ["http", "https"],
    }


async def sqli_scan_task(url: str, params: list):
    """Simulate SQL injection scan."""
    logger.info(f"💉 Testing SQLi on {url} with {len(params)} params...")
    await asyncio.sleep(3)
    return {
        "vulnerabilities_found": 1,
        "details": "SQL injection in param 'id'",
    }


async def xss_scan_task(url: str, params: list):
    """Simulate XSS scan."""
    logger.info(f"🔄 Testing XSS on {url} with {len(params)} params...")
    await asyncio.sleep(2.5)
    return {
        "vulnerabilities_found": 0,
    }


async def rce_scan_task(url: str):
    """Simulate RCE scan."""
    logger.info(f"💣 Testing RCE on {url}...")
    await asyncio.sleep(2)
    return {
        "vulnerabilities_found": 0,
    }


async def exploit_poc_task(vuln_info: dict):
    """Simulate exploitation PoC."""
    logger.info(f"🎯 Running PoC for {vuln_info.get('details', 'unknown')}...")
    await asyncio.sleep(1)
    return {
        "confirmed": True,
        "data_extracted": ["admin", "user123"],
    }


async def generate_report_task(results: dict):
    """Simulate report generation."""
    logger.info("📄 Generating final report...")
    await asyncio.sleep(0.5)
    return {
        "report_path": "/reports/scan_report_2025.html",
        "findings": len(results),
    }


async def main():
    """Example orchestrated scan."""
    target = "https://example.com"
    
    print("\n" + "=" * 80)
    print("🚀 V-8 Scanner with Orchestration - Example Usage")
    print("=" * 80 + "\n")
    
    # Initialize orchestrator
    orchestrator = ScanOrchestrator(
        target=target,
        base_delay=0.5,              # 0.5s base delay
        initial_rate=10,             # Start with 10 req/s
        max_concurrent=20,           # Max 20 concurrent tasks
        enable_adaptive_timing=True, # Smart timing
        enable_adaptive_rate=True,   # Adaptive rate limiting
        stealth_mode=False,          # No stealth for this example
    )
    
    # ========================================
    # Phase 1: Authentication (if needed)
    # ========================================
    # orchestrator.add_task(
    #     name="authentication",
    #     phase=ScanPhase.AUTHENTICATION,
    #     coroutine=login_task,
    #     url=target,
    # )
    
    # ========================================
    # Phase 2: Reconnaissance
    # ========================================
    orchestrator.add_task(
        name="dynamic_crawler",
        phase=ScanPhase.RECONNAISSANCE,
        coroutine=crawler_task,
        url=target,
    )
    
    # ========================================
    # Phase 3: Enumeration
    # ========================================
    orchestrator.add_task(
        name="network_scanner",
        phase=ScanPhase.ENUMERATION,
        coroutine=network_scan_task,
        url=target,
    )
    
    # ========================================
    # Phase 4: Vulnerability Scanning
    # ========================================
    
    # Add multiple vulnerability scanners
    test_params = ["id", "user", "q", "search"]
    
    orchestrator.add_task(
        name="sqli_scanner",
        phase=ScanPhase.VULNERABILITY_SCAN,
        coroutine=sqli_scan_task,
        url=target,
        params=test_params,
        priority=TaskPriority.NORMAL,  # Can specify custom priority
    )
    
    orchestrator.add_task(
        name="xss_scanner",
        phase=ScanPhase.VULNERABILITY_SCAN,
        coroutine=xss_scan_task,
        url=target,
        params=test_params,
    )
    
    orchestrator.add_task(
        name="rce_scanner",
        phase=ScanPhase.VULNERABILITY_SCAN,
        coroutine=rce_scan_task,
        url=target,
    )
    
    # ========================================
    # Phase 5: Exploitation (PoC)
    # ========================================
    orchestrator.add_task(
        name="exploit_poc",
        phase=ScanPhase.EXPLOITATION,
        coroutine=exploit_poc_task,
        vuln_info={"details": "SQL injection in param 'id'"},
    )
    
    # ========================================
    # Phase 6: Reporting
    # ========================================
    orchestrator.add_task(
        name="report_generator",
        phase=ScanPhase.REPORTING,
        coroutine=generate_report_task,
        results={},  # Would pass actual results here
    )
    
    # ========================================
    # Execute all tasks!
    # ========================================
    results = await orchestrator.execute()
    
    # ========================================
    # Display results
    # ========================================
    print("\n" + "=" * 80)
    print("📊 FINAL RESULTS")
    print("=" * 80)
    
    print(f"\n✅ Successful tasks: {len(results['results'])}")
    for task_name, result in results['results'].items():
        print(f"   - {task_name}: {result}")
    
    if results['errors']:
        print(f"\n❌ Failed tasks: {len(results['errors'])}")
        for task_name, error in results['errors'].items():
            print(f"   - {task_name}: {error}")
    
    print(f"\n📊 Statistics:")
    stats = results['stats']
    print(f"   Total Duration: {stats['total_duration']:.2f}s")
    print(f"   Timing Stats: {stats['timing_stats']}")
    
    if 'rate_limiter_stats' in stats:
        print(f"   Rate Limiter: {stats['rate_limiter_stats']}")
    
    print("\n" + "=" * 80 + "\n")


if __name__ == "__main__":
    asyncio.run(main())
