# Contributing to QA-Kit

Thank you for helping improve **QA-Kit**! This guide covers local development setup, architectural conventions, safety rules for OWASP validation payloads, and pull-request checks.

---

## 1. Local Development Setup

**Prerequisites:** Python `>= 3.11` and Git.

```bash
# 1. Fork and clone your fork
git clone https://github.com/<your-username>/QAToolKit.git
cd QAToolKit

# 2. Create and activate a virtual environment
# Linux / macOS / WSL:
python3 -m venv .venv
source .venv/bin/activate

# Windows PowerShell:
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install editable package with dev, test, lint & UI dependencies
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

---

## 2. Architectural Principles

1. **Strict Core vs. Interface Separation:**
   - Core business logic lives in `src/qakit/log_analyzer.py`, `src/qakit/jira_formatter.py`, and `src/qakit/data_generator.py`.
   - Core modules must **never** import `typer`, `rich`, or `streamlit`.
   - `src/qakit/cli.py` and `src/qakit/app.py` must remain thin presentation wrappers around the core modules.
2. **Constant-Memory Log Processing:**
   - Log parsing functions must accept `Iterable[str]` and yield events lazily via iterators/generators (`Iterator[LogEvent]`) so multi-hundred-megabyte log files never cause memory spikes.
3. **Strict Type Hints:**
   - Annotate all function signatures, return types, and `dataclass` fields using modern Python 3.11+ syntax (`str | None`, `list[TestCaseRecord]`, `Literal[...]`).
4. **Non-Destructive Security Probes Only:**
   - Payloads added to the `owasp` profile exist strictly for authorized input-validation and output-encoding sanity checks.
   - Never include destructive SQL statements (`DROP`, `TRUNCATE`, `DELETE`), command-execution payloads, or external network/DNS callbacks.

---

## 3. Running Quality Checks

Every Pull Request is automatically tested on **Ubuntu** and **Windows** across **Python 3.11** and **Python 3.12**. Before pushing, run:

```bash
# 1. Static lint & import sorting check
ruff check src tests scripts

# 2. Unit & CLI integration tests (90%+ branch coverage required)
pytest --cov=qakit --cov-report=term-missing

# 3. End-to-end CLI smoke test
qakit analyze-logs samples/sample_rhel_app.log --output output/test_jira.md
qakit gen-data --profile all --format json --output output/test_data.json
```

---

## 4. Submitting a Pull Request

1. Create a focused branch using conventional prefixes:
   - `feat/<short-description>` for new features or dataset profiles
   - `fix/<short-description>` for bug fixes
   - `docs/<short-description>` for documentation updates
2. Add or update unit tests in `tests/` covering both positive and negative edge cases.
3. Use clear commit messages (e.g., `feat(log-analyzer): support JSONL structured log lines`).
4. Open a Pull Request against `main` describing the problem solved and sample CLI output.
