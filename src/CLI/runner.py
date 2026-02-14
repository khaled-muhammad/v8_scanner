import asyncio
import logging
import time
from rich.live import Live
from rich.panel import Panel
from src.core.config import ScannerConfig
from src.orchestration.orchestrator import ScanOrchestrator
from src.CLI.display import UIBuilder

logger = logging.getLogger(__name__)


class ScanRunner:
    def __init__(self, config: ScannerConfig):
        self.config = config
        self.ui = UIBuilder()
        self.orchestrator = ScanOrchestrator(
            config,
            on_progress=self._handle_progress,
            on_finding=self._handle_finding,
        )
        self.layout = self.ui.create_dashboard_layout()
        self._current_findings = []
        self._last_progress = None
        self._start_time = None
        self._scan_done = False

    def _handle_progress(self, progress):
        """Update dashboard on progress callback from orchestrator."""
        self._last_progress = progress
        if not (self.config.verbose or self.config.debug):
            self.layout["progress"].update(self.ui.update_progress_panel(progress))

    def _handle_finding(self, finding):
        """Update dashboard on new finding."""
        if not (self.config.verbose or self.config.debug):
            self._current_findings.append(finding)
            self.layout["vulns"].update(self.ui.update_vuln_table(self._current_findings))

    async def _ticker(self):
        """Background task: update elapsed time every second so UI never looks frozen."""
        while not self._scan_done:
            await asyncio.sleep(1)
            if self._last_progress and not (self.config.verbose or self.config.debug):
                # Update elapsed time from our own clock (orchestrator only updates on URL completion)
                self._last_progress.elapsed_seconds = time.time() - self._start_time
                self.layout["progress"].update(self.ui.update_progress_panel(self._last_progress))

    async def run(self):
        """Execute the scan."""
        self._start_time = time.time()

        # Verbose/debug mode — no dashboard
        if self.config.verbose or self.config.debug:
            logger.info("Starting scan in verbose mode (Dashboard Disabled)")
            try:
                result = await self.orchestrator.run()
                return result
            except Exception as e:
                logger.error(f"Execution Error: {e}")
                raise

        # Standard Dashboard Mode — initialize ALL panels before going live
        self.layout["header"].update(Panel(
            "[bold white]V-8 SCANNER ELITE[/bold white] - Active Session",
            style="blue",
        ))
        self.layout["footer"].update(Panel(
            f"Target: [bold cyan]{self.config.target_url}[/bold cyan]",
            style="blue",
        ))
        self.layout["progress"].update(Panel(
            "[dim]Initializing scan...[/dim]",
            title="[bold blue]Scan Progress[/bold blue]",
            border_style="blue",
        ))
        self.layout["vulns"].update(Panel(
            "[dim]Waiting for findings...[/dim]",
            title="[bold red]Vulnerability Feed[/bold red]",
            border_style="red",
        ))

        with Live(self.layout, refresh_per_second=4, screen=True):
            ticker_task = asyncio.create_task(self._ticker())
            try:
                result = await self.orchestrator.run()

                # Final update so the dashboard shows 100% and COMPLETE
                if self._last_progress:
                    self._last_progress.elapsed_seconds = time.time() - self._start_time
                    self.layout["progress"].update(self.ui.update_progress_panel(self._last_progress))
                if self._current_findings:
                    self.layout["vulns"].update(self.ui.update_vuln_table(self._current_findings))

                # Hold the final dashboard for 2 seconds so the user can see it
                await asyncio.sleep(2)
                return result
            except KeyboardInterrupt:
                pass
            except Exception as e:
                logger.error(f"Execution Error: {e}")
                raise
            finally:
                self._scan_done = True
                ticker_task.cancel()
                try:
                    await ticker_task
                except asyncio.CancelledError:
                    pass
