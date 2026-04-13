# 🔍 AI-Powered Log Anomaly Detector

A Python CLI tool that analyzes Linux auth logs for suspicious activity using the **Claude AI API**. It parses raw log files, extracts key security events, and generates a color-coded terminal threat report with severity ratings and remediation steps.

---

## Features

- **Brute force detection** — flags IPs with high volumes of failed login attempts
- **Privilege escalation detection** — surfaces sudo commands and root-level activity
- **Invalid user probing** — identifies credential stuffing and username enumeration
- **AI-generated threat analysis** — Claude acts as a security analyst, assigning severity levels (LOW / MEDIUM / HIGH / CRITICAL) and recommending actions
- **Color-coded terminal report** — built with the [Rich](https://github.com/Textualize/rich) library
- **JSON export** — optionally save the full report for further processing or documentation

---

## Demo

```
► Parsing log file: sample_auth.log
  35 lines parsed | 20 failed logins | 4 successful logins | 3 sudo commands

┌─────────────────────────────────────────────────────────────┐
│             AI-POWERED LOG ANOMALY DETECTOR                 │
│  Log file: sample_auth.log    Analyzed: 2026-03-15 14:22:01 │
└─────────────────────────────────────────────────────────────┘

🚨 OVERALL THREAT LEVEL: CRITICAL
...
```

---

## Installation

**1. Clone the repo**
```bash
git clone https://github.com/YOUR_USERNAME/log-anomaly-detector.git
cd log-anomaly-detector
```

**2. Create and activate a virtual environment**
```bash
python3 -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
```

**3. Install dependencies**
```bash
pip install -r requirements.txt
```

**4. Set up your API key**
```bash
cp .env.example .env
# Open .env and replace "your_api_key_here" with your key from console.anthropic.com
```

---

## Usage

**Analyze a log file:**
```bash
python detector.py --log sample_auth.log
```

**Analyze and export the report to JSON:**
```bash
python detector.py --log sample_auth.log --export report.json
```

**Analyze a real system log (Linux/macOS):**
```bash
python detector.py --log /var/log/auth.log
```

---

## How It Works

1. **`parser.py`** reads the log file line by line using regex patterns, extracting failed logins, successful logins, sudo commands, and invalid user probes. It groups events by IP and builds a structured summary.

2. **`analyzer.py`** sends the structured summary to the Claude API with a detailed system prompt instructing it to act as a security analyst. The model returns a JSON object with an overall threat level, summary, and individual findings — each with a severity rating and recommendation.

3. **`reporter.py`** renders the AI findings as a formatted terminal report using Rich, with color-coded severity levels and a summary table.

---

## Prompt Engineering

The AI system prompt instructs Claude to:
- Return **only valid JSON** (no markdown, no preamble)
- Follow a strict schema with `overall_threat_level`, `overall_summary`, and `findings[]`
- Assign severity levels: `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`
- Provide plain-English descriptions and concrete remediation steps

---

## Project Structure

```
log-anomaly-detector/
├── detector.py        # CLI entry point
├── parser.py          # Log parsing and summarization
├── analyzer.py        # Claude API integration
├── reporter.py        # Rich terminal report renderer
├── sample_auth.log    # Sample log file for testing
├── requirements.txt
├── .env.example
└── .gitignore
```

---

## Skills Demonstrated

- Python (regex, file I/O, argparse, dataclasses)
- Defensive cybersecurity (log forensics, threat detection, incident triage)
- LLM API integration and prompt engineering
- Structured JSON output from AI models
- Terminal UI design with Rich

---

## Tech Stack

| Tool | Purpose |
|------|---------|
| Python 3.10+ | Core language |
| Claude API (Anthropic) | AI threat analysis |
| Rich | Terminal UI |
| python-dotenv | Secure API key management |

---

## License

MIT
