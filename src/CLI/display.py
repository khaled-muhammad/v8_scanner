"""
Display & UI Module - Beautiful visualization with Rich.
"""

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.layout import Layout
from rich.live import Live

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

    def update_vuln_table(self, findings: list) -> Table:
        table = Table(title="[bold red]Vulnerability Feed[/bold red]", expand=True, border_style="red")
        table.add_column("Type", style="bold red")
        table.add_column("Target URL", style="cyan")
        table.add_column("Scanner", style="yellow")
        
        for f in findings[-15:]:  # Show last 15
            table.add_row(
                str(f.get("type", "Unknown")),
                str(f.get("url", ""))[:40],
                str(f.get("scanner", ""))
            )
        return table

    def update_progress_panel(self, progress_data) -> Panel:
        """Create a progress summary panel."""
        table = Table.grid(expand=True)
        table.add_column(style="bold cyan")
        table.add_column(justify="right")
        
        scanned = progress_data.scanned_urls
        total = progress_data.total_urls or 1
        pct = (scanned / total) * 100
        
        table.add_row("Scanned:", f"{scanned}/{total} ({pct:.1f}%)")
        table.add_row("Findings:", f"[bold red]{progress_data.total_findings}[/bold red]")
        table.add_row("Elapsed:", f"{progress_data.elapsed_seconds:.1f}s")
        
        return Panel(table, title="[bold blue]Scan Progress[/bold blue]", border_style="blue")
