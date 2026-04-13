"""
analyzer.py — Sends parsed log data to Claude API and returns threat findings.
"""

import json
import urllib.request


API_URL = "https://api.anthropic.com/v1/messages"
MODEL = "claude-sonnet-4-20250514"

SYSTEM_PROMPT = """You are a senior cybersecurity analyst specializing in log forensics and intrusion detection.
You will be given a summary of Linux auth log data. Your job is to:
1. Identify all suspicious or malicious activity
2. Assign a severity to each finding: LOW, MEDIUM, HIGH, or CRITICAL
3. Explain what each finding means in plain English
4. Provide a concrete recommended action for each finding
5. Give an overall threat assessment for this system

Respond ONLY with a valid JSON object — no preamble, no markdown backticks, no extra text.

Your response must follow this exact structure:
{
  "overall_threat_level": "LOW | MEDIUM | HIGH | CRITICAL",
  "overall_summary": "One paragraph summarizing the overall security situation.",
  "findings": [
    {
      "title": "Short title for the finding",
      "severity": "LOW | MEDIUM | HIGH | CRITICAL",
      "description": "What happened and why it is suspicious.",
      "recommendation": "Specific action the system admin should take."
    }
  ]
}"""


def analyze(log_context: str, api_key: str) -> dict:
    """Sends log context to Claude and returns parsed JSON findings."""

    user_message = f"Please analyze the following auth log summary and return your findings:\n\n{log_context}"

    payload = json.dumps({
        "model": MODEL,
        "max_tokens": 1500,
        "system": SYSTEM_PROMPT,
        "messages": [
            {"role": "user", "content": user_message}
        ]
    }).encode("utf-8")

    req = urllib.request.Request(
        API_URL,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
        method="POST"
    )

    with urllib.request.urlopen(req) as response:
        body = json.loads(response.read().decode("utf-8"))

    raw_text = body["content"][0]["text"].strip()

    # Strip markdown fences if model adds them anyway
    if raw_text.startswith("```"):
        raw_text = raw_text.split("\n", 1)[1]
        raw_text = raw_text.rsplit("```", 1)[0]

    return json.loads(raw_text)
