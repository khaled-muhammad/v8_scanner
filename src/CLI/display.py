"""
Display & UI Module - Beautiful visualization with Rich.
"""

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.layout import Layout
from rich.live import Live
from rich.progress_bar import ProgressBar
from rich.text import Text


# Severity color mapping
SEV_COLORS = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "bold yellow",
    "low": "bold green",
    "info": "dim cyan",
}


class UIBuilder:
    def __init__(self):
        self.console = Console()

    def welcome_panel(self):
        self.console.print(Panel.fit(
            "[bold cyan]V-8 SCANNER ELITE[/bold cyan]\n[dim]Offensive Research System[/dim]",
            border_style="blue",
            subtitle="ISEF 2026 Edition"
        ))

    def create_dashboard_layout(self) -> Layout:
        layout = Layout()
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="main"),
            Layout(name="footer", size=3)
        )
        layout["main"].split_row(
            Layout(name="progress", ratio=1),
            Layout(name="vulns", ratio=2)
        )
        return layout

    def update_vuln_table(self, findings: list) -> Panel:
        """Build the vulnerability feed panel with severity colors and CVSS."""
        table = Table(expand=True, border_style="red", padding=(0, 1))
        table.add_column("Sev", style="bold", width=5, justify="center")
        table.add_column("Type", style="bold white", min_width=10)
        table.add_column("URL", style="cyan", ratio=2)
        table.add_column("CVSS", justify="right", width=5)
        table.add_column("Scanner", style="dim", width=10)

        for f in findings[-20:]:  # Show last 20
            sev = str(f.get("cvss_severity", f.get("severity", "info"))).lower()
            sev_style = SEV_COLORS.get(sev, "dim")
            cvss = f.get("cvss_score", "")
            cvss_str = f"[bold]{cvss}[/bold]" if cvss else "-"

            table.add_row(
                Text(sev[:4].upper(), style=sev_style),
                str(f.get("type", "?")),
                str(f.get("url", ""))[:50],
                cvss_str,
                str(f.get("scanner", ""))[:10],
            )

        count = len(findings)
        title = f"[bold red]Vulnerability Feed[/bold red] [dim]({count} total)[/dim]"
        return Panel(table, title=title, border_style="red")

    def update_progress_panel(self, progress_data) -> Panel:
        """Create a progress summary panel with scanner-level granularity."""
        table = Table.grid(expand=True, padding=(0, 1))
        table.add_column(style="bold cyan", min_width=10)
        table.add_column(justify="right")

        phase = getattr(progress_data, "phase", None)
        phase_str = phase.value.upper() if phase else "INIT"
        phase_colors = {
            "INIT": "dim white",
            "DISCOVERY": "bold magenta",
            "SCANNING": "bold green",
            "REPORTING": "bold blue",
            "COMPLETE": "bold cyan",
            "ABORTED": "bold red",
        }
        phase_style = phase_colors.get(phase_str, "white")

        # Scanner-level progress (the real metric)
        completed = getattr(progress_data, "completed_scans", 0)
        total_scans = getattr(progress_data, "total_scans", 0)
        current = getattr(progress_data, "current_scanner", "")

        # URL-level (secondary)
        scanned_urls = progress_data.scanned_urls
        total_urls = progress_data.total_urls or 0

        # Percent based on scanner completions
        if total_scans > 0:
            pct = (completed / total_scans) * 100
        elif total_urls > 0:
            pct = (scanned_urls / total_urls) * 100
        else:
            pct = 0.0

        table.add_row("Phase:", Text(phase_str, style=phase_style))
        if current and phase_str == "SCANNING":
            table.add_row("Scanner:", f"[bold yellow]{current}[/bold yellow]")
        if total_scans > 0:
            table.add_row("Progress:", f"{completed}/{total_scans} scans ({pct:.1f}%)")
        table.add_row("URLs:", f"{scanned_urls}/{total_urls} complete")
        table.add_row("Findings:", f"[bold red]{progress_data.total_findings}[/bold red]")
        table.add_row("Elapsed:", f"{progress_data.elapsed_seconds:.1f}s")

        # Speed based on scanner completions
        elapsed = max(progress_data.elapsed_seconds, 0.1)
        if completed > 0:
            table.add_row("Speed:", f"{completed / elapsed:.1f} scans/s")

        return Panel(table, title="[bold blue]Scan Progress[/bold blue]", border_style="blue")
