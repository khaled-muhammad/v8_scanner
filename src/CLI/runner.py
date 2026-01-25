import asyncio
import logging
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
        # Initialize orchestrator with progress callback
        self.orchestrator = ScanOrchestrator(
            config,
            on_progress=self._handle_progress,
            on_finding=self._handle_finding
        )
        self.layout = self.ui.create_dashboard_layout()
        self._current_findings = []

    def _handle_progress(self, progress):
        """Update dashboard on progress."""
        if not (self.config.verbose or self.config.debug):
            self.layout["progress"].update(self.ui.update_progress_panel(progress))

    def _handle_finding(self, finding):
        """Update dashboard on new finding."""
        if not (self.config.verbose or self.config.debug):
            self._current_findings.append(finding)
            self.layout["vulns"].update(self.ui.update_vuln_table(self._current_findings))

    async def run(self):
        """Execute the scan."""
        # Check for verbose/debug mode to disable UI
        if self.config.verbose or self.config.debug:
            logger.info("Starting scan in verbose mode (Dashboard Disabled)")
            try:
                result = await self.orchestrator.run()
                return result
            except Exception as e:
                logger.error(f"Execution Error: {e}")
                raise

        # Standard Dashboard Mode
        self.layout["header"].update(Panel("[bold white]V-8 SCANNER ELITE[/bold white] - Active Session", style="blue"))
        self.layout["footer"].update(Panel(f"Target: [bold cyan]{self.config.target_url}[/bold cyan]", style="blue"))

        with Live(self.layout, refresh_per_second=4, screen=True):
            try:
                result = await self.orchestrator.run()
                return result
            except KeyboardInterrupt:
                pass
            except Exception as e:
                logger.error(f"Execution Error: {e}")
                raise
