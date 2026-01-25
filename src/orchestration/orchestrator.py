"""
V-8 Scanner -  Orchestrator (Refactored)

Orchestrator واحد موحد - أقل من 250 سطر.
Types في types.py، Scanner loading في scanner_loader.py.

Author: V-8 Security Research Team
"""

import asyncio
import logging
import os
import signal
import time
from typing import Any, Callable, Dict, List, Optional, Set
from urllib.parse import urlparse

from src.core.config import ScannerConfig
from src.core.rate_limiter import RateLimiter
from src.http.smart_client import create_smart_client, SmartClient
from src.orchestration.types import ScanPhase, ScanProgress, ScanResult
from src.orchestration.scanner_loader import load_scanners
from src.core.scan_statistics import create_scan_statistics, ScanStatistics
from src.core.adaptation.engine import AdaptationEngine
from src.core.adaptation.types import AdaptationAction

logger = logging.getLogger(__name__)


class ScanOrchestrator:
    """
     Scan Orchestrator - Manages entire scan lifecycle.
    
    Usage:
        config = ScannerConfig(target_url="https://example.com")
        orchestrator = ScanOrchestrator(config)
        result = await orchestrator.run()
    """
    
    def __init__(
        self,
        config: ScannerConfig,
        on_progress: Optional[Callable[[ScanProgress], None]] = None,
        on_finding: Optional[Callable[[Dict], None]] = None,
    ):
        self.config = config
        self.on_progress = on_progress
        self.on_finding = on_finding
        
        self._progress = ScanProgress()
        self._findings: List[Dict] = []
        self._finding_hashes: Set[int] = set()
        self._shutdown_event = asyncio.Event()
        self._active_tasks: Set[asyncio.Task] = set()
        
        self._client: Optional[SmartClient] = None
        self._rate_limiter: Optional[RateLimiter] = None
        self._scanners: List[tuple] = []
        self._start_time: Optional[float] = None
        self._stats: Optional[ScanStatistics] = None
        self._adaptation_engine = AdaptationEngine()
    
    async def run(self) -> ScanResult:
        """Execute full scan pipeline."""
        self._start_time = time.time()
        self._setup_signals()
        target = self.config.target_url
        
        try:
            logger.info(f"Initializing scan for {target}")
            await self._initialize()
            
            if self._shutdown_event.is_set():
                return self._result(target, aborted=True)
            
            urls = await self._discover(target)
            if not urls:
                logger.warning(f"No URLs discovered for {target}")
                return self._result(target)
            
            logger.info(f"Starting scan on {len(urls)} URLs")
            self._progress.total_urls = len(urls)
            self._progress.phase = ScanPhase.SCANNING
            if self.on_progress:
                self.on_progress(self._progress)
            await self._scan_urls(urls)
            
            await self._report(target)
            logger.info("Scan complete.")
            return self._result(target)
            
        except asyncio.CancelledError:
            return self._result(target, aborted=True)
        except Exception as e:
            logger.error(f"Error: {e}", exc_info=True)
            return self._result(target, error=str(e))
        finally:
            await self._cleanup()
    
    async def shutdown(self) -> None:
        """Graceful shutdown."""
        self._shutdown_event.set()
        for task in self._active_tasks:
            task.cancel()
    
    async def _initialize(self) -> None:
        """Initialize components."""
        self._rate_limiter = RateLimiter(
            initial_rate=self.config.requests_per_second,
            jitter=self.config.rate_limit_jitter,
        )
        
        # Use SmartClient for feedback integration
        self._client = await create_smart_client(self.config)
        
        # Initialize global stats
        self._stats = create_scan_statistics(self.config.target_url)
        
        self._scanners = await load_scanners(
            self.config.get_enabled_modules(),
            self.config,
            self._client,
        )
    
    async def _discover(self, target: str) -> List[str]:
        """Discover URLs."""
        if not self.config.enable_crawl:
            return [target]
        
        try:
            self._progress.phase = ScanPhase.DISCOVERY
            if self.on_progress: self.on_progress(self._progress)
            
            # Import here to avoid circular dependency
            from src.discovery.crawler import FastCrawler
            crawler = FastCrawler(self._client)
            urls = await crawler.crawl(target)
            urls = list(urls) # Convert set to list
            urls = [u for u in urls if not self.config.is_static_file(u)]
            logger.info(f"Discovery found {len(urls)} URLs (filtered)")
            return urls[:self.config.crawl_max_urls]
        except Exception as e:
            logger.warning(f"Discovery failed: {e}")
            return [target]
    
    async def _scan_urls(self, urls: List[str]) -> None:
        """Scan all URLs."""
        sem = asyncio.Semaphore(self.config.concurrency)
        
        async def scan_one(url: str):
            async with sem:
                if self._shutdown_event.is_set():
                    return
                await self._scan_url(url)
                self._progress.scanned_urls += 1
                self._progress.elapsed_seconds = time.time() - self._start_time
                if self.on_progress:
                    self.on_progress(self._progress)
        
        tasks = [asyncio.create_task(scan_one(u)) for u in urls]
        for t in tasks:
            self._active_tasks.add(t)
            t.add_done_callback(self._active_tasks.discard)
        
        await asyncio.gather(*tasks, return_exceptions=True)
        
        # ISEF Brain: Analyze stats after the batch and adapt
        if self._client and self.config.adaptive_mode:
            stats_data = self._client.get_stats()
            signal = self._adaptation_engine.analyze(stats_data, "Global")
            if signal and signal.action != AdaptationAction.NONE:
                self._adaptation_engine.log_decision(signal)
                await self._apply_adaptation(signal)
    
    async def _scan_url(self, url: str) -> None:
        """Scan single URL with all scanners."""
        for name, scanner in self._scanners:
            if self._shutdown_event.is_set():
                break
            try:
                # Define callback for real-time reporting
                def on_find(finding: Dict):
                    self._add_finding(finding, name)

                findings = await asyncio.wait_for(
                    scanner.execute(url, on_finding=on_find), timeout=60.0
                )
                # We still iterate findings in case the scanner doesn't support callback
                # or returned them in batch. _add_finding handles duplicates.
                for f in (findings or []):
                    self._add_finding(f, name)
            except asyncio.TimeoutError:
                logger.warning(f"[{name}] Timeout: {url[:50]}")
            except Exception as e:
                logger.warning(f"[{name}] Scan failed for {url[:50]}: {e}")
    
    async def _apply_adaptation(self, signal) -> None:
        """Apply tactical adjustments based on engine signal."""
        if not self._client:
            return

        if signal.action == AdaptationAction.THROTTLE and signal.new_delay:
            # Update Rate Limiter
            if self._rate_limiter:
                old_rate = self._rate_limiter.current_rate
                new_rate = max(0.2, old_rate * 0.5)
                self._rate_limiter.set_rate(new_rate)
                logger.info(f"[Adaptation] Throttling requests: {old_rate:.1f} -> {new_rate:.1f} RPS")

        elif signal.action == AdaptationAction.ESCALATE:
            # Notify scanners to increase depth
            old_level = getattr(self.config, 'evasion_level', 3)
            self.config.evasion_level = min(10, old_level + 1)
            logger.info(f"[Adaptation] Escalating evasion level: {old_level} -> {self.config.evasion_level}")

        elif signal.action == AdaptationAction.SHIFT_TECHNIQUE:
            # Trigger stealth mode logic in the client/evasion layer
            logger.info(f"[Adaptation] Shifting to Stealth tactical mode")

    def _add_finding(self, finding: Any, scanner: str) -> None:
        """Add deduplicated finding."""
        # Detect if it's a dict or object
        if hasattr(finding, "to_dict"):
            data = finding.to_dict()
            vuln_obj = finding
        else:
            data = finding
            # If it's a dict, we might have issues with some methods, but let's try to be compatible
            vuln_obj = finding 

        key = f"{data.get('url')}:{data.get('param')}:{data.get('type')}"
        h = hash(key)
        
        if h in self._finding_hashes:
            return
        
        self._finding_hashes.add(h)
        self._findings.append(data)
        self._progress.total_findings += 1
        
        if hasattr(self._stats, "add_vulnerability"):
            self._stats.add_vulnerability(vuln_obj)
            
        logger.info(f"[Finding] {data.get('type')} @ {data.get('url')[:50]} ({scanner})")
        
        if self.on_finding:
            self.on_finding(data)
    
    async def _report(self, target: str) -> None:
        """Generate report."""
        # Removed check 'if not self._findings:' to ensure report is always saved
        try:
            from src.reporting.manager import ReportManager
            # Ensure reports directory exists
            os.makedirs("reports", exist_ok=True)
            report_file = ReportManager().save_json(self._findings, target)
            logger.info(f"[Report] Saved scan report to {report_file}")
            # Also print to stdout if verbose
            if self.config.verbose:
                print(f"\n[+] Report saved: {report_file}")
        except Exception as e:
            logger.error(f"[Report] Failed to save report: {e}")
    
    async def _cleanup(self) -> None:
        """Proper cleanup of resources."""
        if self._client:
            await self._client.close()
    
    def _result(self, target: str, aborted: bool = False, error: str = None) -> ScanResult:
        """Build result."""
        return ScanResult(
            target=target,
            findings=self._findings,
            urls_crawled=self._progress.total_urls,
            urls_scanned=self._progress.scanned_urls,
            duration_seconds=time.time() - (self._start_time or time.time()),
            aborted=aborted,
            error=error,
        )
    
    
    def _setup_signals(self) -> None:
        """Setup signal handlers."""
        try:
            loop = asyncio.get_running_loop()
            for sig in (signal.SIGINT, signal.SIGTERM):
                loop.add_signal_handler(sig, lambda: asyncio.create_task(self.shutdown()))
        except Exception:
            pass  # Logged above or intentional skip


__all__ = ["ScanOrchestrator", "ScanResult", "ScanProgress", "ScanPhase"]
