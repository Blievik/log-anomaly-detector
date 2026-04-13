#!/usr/bin/env python3
"""
detector.py — AI-Powered Log Anomaly Detector
Analyzes Linux auth logs for suspicious activity using the Claude API.

Usage:
    python detector.py --log sample_auth.log
    python detector.py --log sample_auth.log --export report.json
"""

import argparse
import os
import sys

from dotenv import load_dotenv
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from parser import parse_log, build_prompt_context
from analyzer import analyze
from reporter import render_report, export_report

console = Console()


def main():
    load_dotenv()

    # --- CLI Arguments ---
    parser = argparse.ArgumentParser(
        description="AI-Powered Log Anomaly Detector — analyzes auth logs for threats."
    )
    parser.add_argument(
        "--log",
        required=True,
        help="Path to the auth log file (e.g. sample_auth.log or /var/log/auth.log)"
    )
    parser.add_argument(
        "--export",
        default=None,
        help="Optional: export findings to a JSON file (e.g. report.json)"
    )
    args = parser.parse_args()

    # --- Validate log file ---
    if not os.path.exists(args.log):
        console.print(f"[red]Error:[/red] Log file not found: {args.log}")
        sys.exit(1)

    # --- Validate API key ---
    api_key = os.getenv("ANTHROPIC_API_KEY")
    if not api_key:
        console.print(
            "[red]Error:[/red] ANTHROPIC_API_KEY not set.\n"
            "Create a .env file with: ANTHROPIC_API_KEY=your_key_here\n"
            "Get a key at: https://console.anthropic.com"
        )
        sys.exit(1)

    # --- Parse the log ---
    console.print(f"\n[bright_blue]►[/bright_blue] Parsing log file: [bold]{args.log}[/bold]")
    summary = parse_log(args.log)
    context = build_prompt_context(summary)

    console.print(
        f"[dim]  {summary.total_lines} lines parsed | "
        f"{sum(len(v) for v in summary.failed_logins.values())} failed logins | "
        f"{len(summary.successful_logins)} successful logins | "
        f"{len(summary.sudo_commands)} sudo commands[/dim]"
    )

    # --- Send to Claude ---
    with Progress(
        SpinnerColumn(),
        TextColumn("[bright_blue]Sending to Claude for AI analysis...[/bright_blue]"),
        transient=True,
    ) as progress:
        progress.add_task("analyze", total=None)
        try:
            findings = analyze(context, api_key)
        except Exception as e:
            console.print(f"\n[red]Error calling Claude API:[/red] {e}")
            sys.exit(1)

    # --- Render report ---
    render_report(findings, args.log)

    # --- Export if requested ---
    if args.export:
        export_report(findings, args.log, args.export)


if __name__ == "__main__":
    main()
