"""
parser.py — Reads and summarizes auth log entries for AI analysis.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import List, Dict


@dataclass
class LogSummary:
    total_lines: int = 0
    failed_logins: Dict[str, List[dict]] = field(default_factory=lambda: defaultdict(list))
    successful_logins: List[dict] = field(default_factory=list)
    sudo_commands: List[dict] = field(default_factory=list)
    invalid_users: List[dict] = field(default_factory=list)


# Regex patterns for common auth log events
PATTERNS = {
    "failed": re.compile(
        r"(\w+ \d+ \d+:\d+:\d+).+Failed password for (?:invalid user )?(\S+) from (\S+)"
    ),
    "accepted": re.compile(
        r"(\w+ \d+ \d+:\d+:\d+).+Accepted (?:password|publickey) for (\S+) from (\S+)"
    ),
    "sudo": re.compile(
        r"(\w+ \d+ \d+:\d+:\d+).+sudo.+USER=(\S+).+COMMAND=(.+)"
    ),
    "invalid": re.compile(
        r"(\w+ \d+ \d+:\d+:\d+).+Failed password for invalid user (\S+) from (\S+)"
    ),
}


def parse_log(filepath: str) -> LogSummary:
    summary = LogSummary()

    with open(filepath, "r") as f:
        lines = f.readlines()

    summary.total_lines = len(lines)

    for line in lines:
        # Invalid user attempts
        m = PATTERNS["invalid"].search(line)
        if m:
            summary.invalid_users.append({
                "time": m.group(1),
                "user": m.group(2),
                "ip": m.group(3),
            })
            # Also count as a failed login
            summary.failed_logins[m.group(3)].append({
                "time": m.group(1),
                "user": m.group(2),
                "ip": m.group(3),
            })
            continue

        # Failed logins
        m = PATTERNS["failed"].search(line)
        if m:
            summary.failed_logins[m.group(3)].append({
                "time": m.group(1),
                "user": m.group(2),
                "ip": m.group(3),
            })
            continue

        # Successful logins
        m = PATTERNS["accepted"].search(line)
        if m:
            summary.successful_logins.append({
                "time": m.group(1),
                "user": m.group(2),
                "ip": m.group(3),
            })
            continue

        # Sudo commands
        m = PATTERNS["sudo"].search(line)
        if m:
            summary.sudo_commands.append({
                "time": m.group(1),
                "as_user": m.group(2),
                "command": m.group(3).strip(),
            })

    return summary


def build_prompt_context(summary: LogSummary) -> str:
    """Converts the parsed summary into a clean text block for the AI prompt."""
    lines = []
    lines.append(f"Total log lines analyzed: {summary.total_lines}")
    lines.append("")

    # Failed logins by IP
    if summary.failed_logins:
        lines.append("=== FAILED LOGIN ATTEMPTS BY IP ===")
        for ip, attempts in summary.failed_logins.items():
            users_targeted = list({a["user"] for a in attempts})
            lines.append(
                f"  IP {ip}: {len(attempts)} failed attempt(s) targeting user(s): {', '.join(users_targeted)}"
                f" | First seen: {attempts[0]['time']} | Last seen: {attempts[-1]['time']}"
            )
        lines.append("")

    # Successful logins
    if summary.successful_logins:
        lines.append("=== SUCCESSFUL LOGINS ===")
        for login in summary.successful_logins:
            lines.append(f"  {login['time']} — user '{login['user']}' from {login['ip']}")
        lines.append("")

    # Sudo commands
    if summary.sudo_commands:
        lines.append("=== SUDO / PRIVILEGE ESCALATION COMMANDS ===")
        for cmd in summary.sudo_commands:
            lines.append(f"  {cmd['time']} — ran as {cmd['as_user']}: {cmd['command']}")
        lines.append("")

    # Invalid user probes
    if summary.invalid_users:
        lines.append("=== PROBES FOR NON-EXISTENT USERS ===")
        for probe in summary.invalid_users:
            lines.append(f"  {probe['time']} — '{probe['user']}' from {probe['ip']}")
        lines.append("")

    return "\n".join(lines)
