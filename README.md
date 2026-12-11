# QA-Kit — Daily QA Productivity Toolkit

Enterprise-grade Python 3.11+ CLI & Streamlit toolkit for:
1. **Server Log & Stack Trace Analysis** with automated deduplication and copy-paste **JIRA Bug Ticket Markdown** generation.
2. **Test Data, German-Locale Edge-Case & Safe OWASP Security Payload Generation** (CSV & JSON).

## Virtual Environment & Local Setup

```bash
# Linux / macOS / WSL
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"

# Windows PowerShell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

## Architecture Overview

```text
QAToolKit/
├── samples/
│   └── sample_rhel_app.log        # Realistic RHEL fintech/cybersecurity multi-line log fixture
├── src/
│   └── qakit/
│       ├── __init__.py            # Package metadata & version
│       ├── log_analyzer.py        # Constant-memory generator log parser & error deduplicator
│       ├── jira_formatter.py      # Copy-paste JIRA Markdown bug ticket builder
│       ├── data_generator.py      # Boundary, German umlaut/locale, financial & OWASP generator
│       ├── cli.py                 # Typer + Rich terminal interface
│       └── app.py                 # Streamlit interactive visual dashboard
├── tests/                         # Pytest unit & integration test suite
└── pyproject.toml                 # PEP 621 packaging, Ruff & Pytest configuration
```
