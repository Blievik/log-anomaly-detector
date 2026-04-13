"""
reporter.py — Renders AI threat findings as a color-coded terminal report using Rich.
"""

import json
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box

console = Console()

SEVERITY_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green",
}

SEVERITY_ICONS = {
    "CRITICAL": "🚨",
    "HIGH": "🔴",
    "MEDIUM": "🟡",
    "LOW": "🟢",
}


def _severity_text(level: str) -> Text:
    color = SEVERITY_COLORS.get(level.upper(), "white")
    icon = SEVERITY_ICONS.get(level.upper(), "•")
    t = Text(f"{icon} {level.upper()}")
    t.stylize(color)
    return t


def render_report(findings: dict, log_file: str):
    """Prints the full threat report to the terminal."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    overall = findings.get("overall_threat_level", "UNKNOWN").upper()
    summary = findings.get("overall_summary", "No summary provided.")
    threat_findings = findings.get("findings", [])

    # Header
    console.print()
    console.print(Panel.fit(
        f"[bold white]AI-POWERED LOG ANOMALY DETECTOR[/bold white]\n"
        f"[dim]Log file:[/dim] {log_file}    [dim]Analyzed:[/dim] {timestamp}",
        border_style="bright_blue"
    ))
    console.print()

    # Overall threat level
    color = SEVERITY_COLORS.get(overall, "white")
    console.print(Panel(
        f"[{color}]{SEVERITY_ICONS.get(overall, '•')} OVERALL THREAT LEVEL: {overall}[/{color}]\n\n{summary}",
        title="[bold]Threat Assessment[/bold]",
        border_style=color.replace("bold ", ""),
        padding=(1, 2)
    ))
    console.print()

    if not threat_findings:
        console.print("[green]No threat findings detected.[/green]")
        return

    # Findings table
    table = Table(
        title="Security Findings",
        box=box.ROUNDED,
        border_style="bright_blue",
        show_lines=True,
        expand=True
    )
    table.add_column("#", style="dim", width=3, justify="right")
    table.add_column("Severity", width=12, justify="center")
    table.add_column("Finding", style="bold white")
    table.add_column("Description")
    table.add_column("Recommendation", style="cyan")

    for i, finding in enumerate(threat_findings, 1):
        sev = finding.get("severity", "LOW").upper()
        table.add_row(
            str(i),
            _severity_text(sev),
            finding.get("title", "—"),
            finding.get("description", "—"),
            finding.get("recommendation", "—"),
        )

    console.print(table)
    console.print()

    # Footer
    console.print(f"[dim]Total findings: {len(threat_findings)} | "
                  f"Critical: {sum(1 for f in threat_findings if f.get('severity','').upper() == 'CRITICAL')} | "
                  f"High: {sum(1 for f in threat_findings if f.get('severity','').upper() == 'HIGH')} | "
                  f"Medium: {sum(1 for f in threat_findings if f.get('severity','').upper() == 'MEDIUM')} | "
                  f"Low: {sum(1 for f in threat_findings if f.get('severity','').upper() == 'LOW')}[/dim]")
    console.print()


def export_report(findings: dict, log_file: str, output_path: str):
    """Exports the findings to a JSON file."""
    export_data = {
        "log_file": log_file,
        "analyzed_at": datetime.now().isoformat(),
        "report": findings
    }
    with open(output_path, "w") as f:
        json.dump(export_data, f, indent=2)
    console.print(f"[green]✓ Report exported to:[/green] {output_path}")
