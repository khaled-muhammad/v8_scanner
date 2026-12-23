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

# New V-8 Pro modules
from src.core.cvss import enrich_finding_with_cvss
from src.core.chain_detector import detect_chains
from src.core.evidence import EvidenceCollector
from src.core.remediation import enrich_finding_with_remediation
from src.core.poc_generator import enrich_findings_with_poc
from src.core.fingerprinter import fingerprint_target, FingerprintResult
from src.core.scan_profiles import apply_profile

# AI Brain (optional)
try:
    from src.ai.brain import V8Brain
    AI_AVAILABLE = True
except ImportError:
    AI_AVAILABLE = False

logger = logging.getLogger(__name__)


class ScanOrchestrator:
    """
     Scan Orchestrator - Manages entire scan lifecycle.
    
    Usage:
        config = ScannerConfig(target_url="https://example.com")
        orchestrator = ScanOrchestrator(config)
        result = await orchestrator.run()
    """
    
    # Common credentials for auto-authentication
    COMMON_CREDS = [
        ("admin", "admin123"), ("admin", "admin"), ("admin", "password"),
        ("test", "test"), ("user", "password"), ("admin", "123456"),
        ("user", "user"), ("demo", "demo"), ("root", "root"),
    ]
    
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
        self._brain: Optional["V8Brain"] = None
        self._evidence: EvidenceCollector = EvidenceCollector()
        self._fingerprint: Optional[FingerprintResult] = None
        
        # Form-aware scanning
        self._forms: List = []
        self._post_forms: List = []
    
    async def run(self) -> ScanResult:
        """Execute full scan pipeline."""
        self._start_time = time.time()
        self._setup_signals()
        target = self.config.target_url
        
        try:
            # ── Apply scan profile if configured ──
            if self.config.scan_profile:
                apply_profile(self.config, self.config.scan_profile)

            logger.info(f"Initializing scan for {target}")
            await self._initialize()
            assert self._client is not None  # guaranteed by _initialize()
            assert self._start_time is not None
            
            if self._shutdown_event.is_set():
                return self._result(target, aborted=True)
            
            # ── Target Fingerprinting (pre-scan recon) ──
            if self.config.fingerprint_target and self._client:
                try:
                    logger.info("[Fingerprint] Probing target technology stack...")
                    self._fingerprint = await fingerprint_target(self._client, target)
                    if self._fingerprint.waf_detected:
                        logger.info(
                            f"[Fingerprint] WAF detected: {self._fingerprint.waf_name} "
                            f"— auto-escalating evasion level"
                        )
                        self.config.evasion_level = max(self.config.evasion_level, 5)
                        self.config.enable_evasion = True
                except Exception as e:
                    logger.warning(f"[Fingerprint] Probing failed (continuing): {e}")
            
            # ── AI Brain: Pre-scan planning ──
            if self._brain and self._brain.is_active:
                try:
                    logger.info("AI Brain: creating scan plan...")
                    probe_resp = await self._client.get(target)
                    plan = await self._brain.plan_scan(
                        target_url=target,
                        initial_headers=dict(probe_resp.headers) if probe_resp.headers else None,
                        initial_body=probe_resp.text[:5000] if probe_resp.text else None,
                        status_code=probe_resp.status_code,
                    )
                    if plan.scanner_priority:
                        logger.info(f"AI Brain: scanner priority = {plan.scanner_priority}")
                    if plan.get_evasion_level() != self.config.evasion_level:
                        self.config.evasion_level = plan.get_evasion_level()
                        logger.info(f"AI Brain: evasion level -> {self.config.evasion_level}")
                except Exception as e:
                    logger.warning(f"AI Brain planning failed (continuing without): {e}")
            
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
            
            # ── Post-scan enrichment pipeline ──
            await self._enrich_findings(target)

            # ── V-8 Cortex phase (validation + autonomous probing + narrative) ──
            await self._run_cortex(target)
            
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
        
        # Use SmartClient for feedback integration, sharing orchestrator's rate limiter
        self._client = await create_smart_client(self.config)
        if self._client and self._client._base_client and self._rate_limiter:
            self._client._base_client.rate_limiter = self._rate_limiter
        
        # Initialize global stats
        self._stats = create_scan_statistics(self.config.target_url)
        
        # Initialize AI Brain (optional)
        if AI_AVAILABLE and self.config.enable_ai_brain:
            try:
                self._brain = V8Brain(
                    gemini_api_key=self.config.ai_api_key,
                    openai_api_key=self.config.ai_api_key,
                    hackclub_api_key=self.config.ai_hackclub_key,
                    ollama_model=self.config.ai_ollama_model,
                    preferred_provider=self.config.ai_provider,
                )
                if await self._brain.initialize():
                    logger.info("AI Brain active -- intelligent scan mode enabled")
                    # Connect AI Brain to Adaptation Engine for hybrid mode
                    self._adaptation_engine.set_brain(self._brain)
                else:
                    self._brain = None
            except Exception as e:
                logger.warning(f"AI Brain init failed: {e}")
                self._brain = None
        
        self._scanners = await load_scanners(
            self.config.get_enabled_modules(),
            self.config,
            self._client,
        )
    
    async def _discover(self, target: str) -> List[str]:
        """Discover URLs via aggressive multi-strategy crawling + auto-auth."""
        if not self.config.enable_crawl:
            return [target]
        
        try:
            self._progress.phase = ScanPhase.DISCOVERY
            if self.on_progress: self.on_progress(self._progress)
            
            all_urls: Set[str] = set()
            
            # ── Primary: FastCrawler (spider + brute-force + param probe) ──
            from src.discovery.crawler import FastCrawler
            crawler = FastCrawler(self._client, self.config)
            crawl_urls = await crawler.crawl(target, depth=self.config.crawl_depth)
            all_urls.update(crawl_urls)
            self._forms = crawler.get_forms()
            self._post_forms = crawler.get_post_forms()
            
            # ── Bonus: DynamicCrawler (Playwright JS + API schema) ──
            try:
                from src.services.dynamic_crawler import DynamicCrawler
                dynamic = DynamicCrawler(self._client, self.config)
                dynamic_urls = await dynamic.crawl(target, depth=self.config.crawl_depth)
                all_urls.update(dynamic_urls)
            except Exception as e:
                logger.debug(f"DynamicCrawler bonus failed (non-critical): {e}")
            
            # ── Auto-authentication: login to discover protected endpoints ──
            if await self._try_auto_auth():
                logger.info("[Discovery] Auth succeeded — re-crawling authenticated pages...")
                auth_crawler = FastCrawler(self._client, self.config)
                auth_urls = await auth_crawler.crawl(target, depth=self.config.crawl_depth)
                all_urls.update(auth_urls)
                self._forms.extend(auth_crawler.get_forms())
                self._post_forms.extend(auth_crawler.get_post_forms())
            
            all_urls.add(target)
            raw_urls = [u for u in all_urls if not self.config.is_static_file(u)]
            # Collapse redundant numeric-ID routes (e.g. /api/records/1..25 -> max 2 samples)
            import re as _re
            pattern_counts: Dict[str, int] = {}
            urls: List[str] = []
            for u in sorted(raw_urls):
                p = urlparse(u)
                norm_path = _re.sub(r'/\d+(?=/|$)', '/{id}', p.path)
                key = f"{p.scheme}://{p.netloc}{norm_path}?{p.query}"
                cnt = pattern_counts.get(key, 0)
                if cnt < 2:
                    pattern_counts[key] = cnt + 1
                    urls.append(u)
            logger.info(
                f"Discovery: {len(urls)} URLs (deduped from {len(raw_urls)}), "
                f"{len(self._forms)} forms, {len(self._post_forms)} POST forms"
            )
            return urls[:self.config.crawl_max_urls]
        except Exception as e:
            logger.warning(f"Discovery failed: {e}")
            return [target]
    
    async def _try_auto_auth(self) -> bool:
        """Try to authenticate using discovered login forms with common creds."""
        if not self._post_forms or not self._client:
            return False
        
        for form in self._post_forms:
            inputs = form.inputs
            user_fields = [k for k in inputs if k.lower() in
                          ("username", "user", "email", "login", "name", "user_name")]
            pass_fields = [k for k in inputs if k.lower() in
                          ("password", "pass", "pwd", "passwd", "secret")]
            
            if not user_fields or not pass_fields:
                continue
            
            logger.info(f"[Auth] Login form found: {form.url} ({user_fields[0]}/{pass_fields[0]})")
            
            for username, password in self.COMMON_CREDS:
                try:
                    data = {k: v for k, v in inputs.items()}
                    data[user_fields[0]] = username
                    data[pass_fields[0]] = password
                    
                    resp = await self._client.post(form.url, data=data, follow_redirects=False)
                    if not resp:
                        continue
                    
                    # Collect all Set-Cookie headers safely (multi-cookie aware)
                    raw_cookies = getattr(resp, 'set_cookies', None) or []
                    if not raw_cookies and hasattr(resp, 'headers') and resp.headers:
                        sc_val = resp.headers.get('set-cookie', '')
                        if sc_val:
                            raw_cookies = [sc_val]
                    
                    # Only treat login as successful when redirected away from login page
                    # (never on a failed 200 OK login that merely sets a CSRF/flash cookie).
                    if resp.status_code in (301, 302, 303, 307, 308):
                        location = (resp.headers.get('location', '') if resp.headers else '').lower()
                        if location and not any(bad in location for bad in ('login', 'signin', 'error', 'fail')):
                            for sc in raw_cookies:
                                cookie_main = sc.split(';')[0].strip()
                                if '=' in cookie_main:
                                    cname, cvalue = cookie_main.split('=', 1)
                                    self._client.set_cookie(cname.strip(), cvalue.strip())
                            logger.info(f"[Auth] SUCCESS — logged in as '{username}' via {form.url} -> {location}")
                            return True
                
                except Exception as e:
                    logger.debug(f"[Auth] Login attempt failed: {e}")
        
        return False
    
    async def _scan_urls(self, urls: List[str]) -> None:
        """Scan all URLs."""
        sem = asyncio.Semaphore(self.config.concurrency)
        
        # Set total scan count: URLs × scanners
        num_scanners = len(self._scanners)
        self._progress.total_scans = len(urls) * num_scanners
        self._progress.completed_scans = 0
        
        async def scan_one(url: str):
            async with sem:
                if self._shutdown_event.is_set():
                    return
                await self._scan_url(url)
                self._progress.scanned_urls += 1
        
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
            self._progress.current_scanner = name
            try:
                # Define callback for real-time reporting
                def on_find(finding: Dict):
                    self._add_finding(finding, name)

                rps = max(0.05, float(getattr(self.config, "requests_per_second", 10.0)))
                per_url_timeout = max(60.0, min(600.0, 120.0 / rps))
                findings = await asyncio.wait_for(
                    scanner.execute(url, on_finding=on_find), timeout=per_url_timeout
                )
                # We still iterate findings in case the scanner doesn't support callback
                # or returned them in batch. _add_finding handles duplicates.
                for f in (findings or []):
                    self._add_finding(f, name)
            except asyncio.TimeoutError:
                logger.warning(f"[{name}] Timeout: {url[:50]}")
            except Exception as e:
                logger.warning(f"[{name}] Scan failed for {url[:50]}: {e}")
            finally:
                # Update progress after EVERY scanner run (not just per-URL)
                self._progress.completed_scans += 1
                self._progress.elapsed_seconds = time.time() - (self._start_time or time.time())
                if self.on_progress:
                    self.on_progress(self._progress)
    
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
        """Add deduplicated finding with real-time CVSS scoring."""
        # Normalize to dict
        if hasattr(finding, "to_dict"):
            data = finding.to_dict()
        elif isinstance(finding, dict):
            data = finding
        else:
            logger.warning(f"[Finding] Unexpected finding type from {scanner}: {type(finding)}")
            return

        raw_url = str(data.get("url") or "")
        parsed_u = urlparse(raw_url)
        norm_url = f"{parsed_u.scheme}://{parsed_u.netloc}{parsed_u.path}" if parsed_u.scheme else raw_url.split("?")[0]
        key = f"{norm_url}:{data.get('param')}:{data.get('type')}"
        h = hash(key)
        
        if h in self._finding_hashes:
            return
        
        self._finding_hashes.add(h)

        # Real-time CVSS scoring on each finding as it arrives
        if self.config.auto_cvss:
            try:
                enrich_finding_with_cvss(data)
            except Exception:
                pass

        self._findings.append(data)
        self._progress.total_findings += 1
        
        # Pass dict to stats
        if hasattr(self._stats, "add_vulnerability"):
            try:
                self._stats.add_vulnerability(data)
            except Exception:
                pass  # Stats are non-critical

        cvss_str = f" (CVSS {data.get('cvss_score', '?')})" if "cvss_score" in data else ""
        logger.info(f"[Finding] {data.get('type')} @ {data.get('url', '')[:50]} ({scanner}){cvss_str}")
        
        if self.on_finding:
            self.on_finding(data)
    
    async def _enrich_findings(self, target: str) -> None:
        """Post-scan enrichment pipeline: remediation, chains, evidence."""
        if not self._findings:
            return

        # 1. Attach remediation info (CWE, OWASP, fix steps)
        if self.config.enrich_remediation:
            logger.info("[Enrich] Attaching remediation guidance...")
            for f in self._findings:
                try:
                    enrich_finding_with_remediation(f)
                except Exception:
                    pass

        # 2. Generate PoC reproduction data (curl commands, steps)
        logger.info("[Enrich] Generating proof-of-concept reproduction steps...")
        enrich_findings_with_poc(self._findings)

        # 3. Attach evidence data
        if self.config.collect_evidence:
            self._evidence.enrich_findings(self._findings)

        # 4. Detect exploitation chains
        if self.config.detect_chains:
            logger.info("[Enrich] Analyzing vulnerability chains...")
            chains = detect_chains(self._findings)
            if chains:
                logger.info(f"[Enrich] Discovered {len(chains)} exploitation chains")
                self._findings.append({
                    "type": "exploitation_chains",
                    "url": target,
                    "severity": chains[0].severity if chains else "info",
                    "chains": [c.to_dict() for c in chains],
                    "chain_count": len(chains),
                })

        # 5. AI Brain: Advanced chain analysis (if available)
        if self._brain and self._brain.is_active:
            try:
                logger.info("AI Brain: analyzing exploitation chains...")
                chain_analysis = await self._brain.analyze_chains(self._findings, target)
                if chain_analysis.chains:
                    logger.info(
                        f"AI Brain: found {len(chain_analysis.chains)} AI chains, "
                        f"overall risk: {chain_analysis.overall_risk}"
                    )
                    self._findings.append({
                        "type": "ai_chain_analysis",
                        "url": target,
                        "severity": chain_analysis.overall_risk,
                        "chains": [
                            {
                                "name": c.name,
                                "severity": c.severity,
                                "confidence": c.confidence,
                                "steps": [{"step": s.step, "action": s.action, "vuln_type": s.vuln_type} for s in c.steps],
                                "impact": c.impact,
                            }
                            for c in chain_analysis.chains
                        ],
                        "recommendations": chain_analysis.recommendations,
                    })
            except Exception as e:
                logger.warning(f"AI Brain chain analysis failed: {e}")

        # 6. Attach fingerprint data
        if self._fingerprint:
            self._findings.append({
                "type": "target_fingerprint",
                "url": target,
                "severity": "info",
                "fingerprint": self._fingerprint.to_dict(),
                "missing_security_headers": self._fingerprint.missing_security_headers,
            })

    async def _report(self, target: str) -> None:
        """Generate report and save evidence."""
        try:
            from src.reporting.manager import ReportManager
            os.makedirs("reports", exist_ok=True)
            report_file = ReportManager().save_json(self._findings, target)  # type: ignore[arg-type]
            logger.info(f"[Report] Saved scan report to {report_file}")
            if self.config.verbose:
                print(f"\n[+] Report saved: {report_file}")
        except Exception as e:
            logger.error(f"[Report] Failed to save report: {e}")

        # Save evidence artifacts
        if self.config.collect_evidence and self._evidence.get_all_records():
            try:
                evidence_path = self._evidence.save("reports/evidence")
                logger.info(f"[Evidence] Saved to {evidence_path}")
            except Exception as e:
                logger.error(f"[Evidence] Failed to save: {e}")

    async def _run_cortex(self, target: str) -> None:
        """Run Cortex phase if enabled and AI Brain is active."""
        if not getattr(self.config, "enable_cortex", False):
            return
        if not self._findings:
            return
        if not self._brain:
            logger.warning("[Cortex] Requested but AI Brain object was not initialized; skipping Cortex phase.")
            return

        try:
            logger.info("[Cortex] Running validation, autonomous probing, and narrative generation...")
            cortex_result = await self._brain.run_cortex(
                findings=self._findings,
                target_url=target,
                client=self._client,
                max_agent_steps=getattr(self.config, "cortex_autonomous_steps", 30),
                stream_reasoning=getattr(self.config, "cortex_stream_reasoning", True),
            )
            self._findings = list(cortex_result.findings)
            self._findings.append(cortex_result.to_summary_finding(target))
            logger.info(
                "[Cortex] Complete: raw=%s validated=%s noise_reduction=%s%% agent_steps=%s",
                cortex_result.metrics.get("raw_findings"),
                cortex_result.metrics.get("validated_findings"),
                cortex_result.metrics.get("noise_reduction_percent"),
                cortex_result.agent_steps,
            )
        except Exception as e:
            logger.warning(f"[Cortex] Failed (continuing with base findings): {e}")
    
    async def _cleanup(self) -> None:
        """Proper cleanup of resources — avoids 'unclosed transport' on Windows."""
        # 1. Cancel any lingering active tasks
        for task in list(self._active_tasks):
            if not task.done():
                task.cancel()
        if self._active_tasks:
            await asyncio.gather(*self._active_tasks, return_exceptions=True)
            self._active_tasks.clear()

        # 2. Close the SmartClient (and its underlying httpx.AsyncClient)
        if self._client:
            try:
                await self._client.close()
            except Exception as e:
                logger.debug(f"[Cleanup] SmartClient close error (non-critical): {e}")
            finally:
                self._client = None
    
    def _result(self, target: str, aborted: bool = False, error: Optional[str] = None) -> ScanResult:
        """Build result with enriched metadata."""
        result = ScanResult(
            target=target,
            findings=self._findings,
            urls_crawled=self._progress.total_urls,
            urls_scanned=self._progress.scanned_urls,
            duration_seconds=time.time() - (self._start_time or time.time()),
            aborted=aborted,
            error=error,
        )
        # Attach extra metadata to the result object
        result.fingerprint = self._fingerprint.to_dict() if self._fingerprint else None
        result.evidence_summary = self._evidence.summary() if self._evidence.get_all_records() else None
        result.scan_profile = self.config.scan_profile
        return result
    
    
    def _setup_signals(self) -> None:
        """Setup signal handlers."""
        try:
            loop = asyncio.get_running_loop()
            for sig in (signal.SIGINT, signal.SIGTERM):
                loop.add_signal_handler(sig, lambda: asyncio.create_task(self.shutdown()))
        except Exception:
            pass  # Logged above or intentional skip


__all__ = ["ScanOrchestrator", "ScanResult", "ScanProgress", "ScanPhase"]
