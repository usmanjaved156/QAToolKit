<div align="center">

# 🛡️ QA-Kit — Daily QA & SDET Productivity Toolkit

**Open-source Python 3.11+ developer & QA productivity toolkit for constant-memory Server Log & Stack Trace Triage, one-click JIRA Bug Ticket Markdown Exporting, German-Locale (`de_DE` / ISO 13616 Mod-97 IBAN) Test Data, and Safe OWASP Top-10 Validation Payloads.**

[![QA-Kit CI](https://github.com/usmanjaved156/QAToolKit/actions/workflows/ci.yml/badge.svg)](https://github.com/usmanjaved156/QAToolKit/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![CLI: Typer + Rich](https://img.shields.io/badge/CLI-Typer%20%2B%20Rich-009485)](https://typer.tiangolo.com/)
[![Web UI: Streamlit](https://img.shields.io/badge/Web_UI-Streamlit-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io/)
[![Coverage: 99%+](https://img.shields.io/badge/Coverage-99.4%25-brightgreen)](./tests)
[![Code Style: Ruff](https://img.shields.io/badge/Linter-Ruff-D7FF64?logo=ruff&logoColor=black)](https://docs.astral.sh/ruff/)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](./CONTRIBUTING.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

</div>

---

## 📋 Agenda / Table of Contents

1. [Abstract](#1-abstract)
2. [Executive Summary](#2-executive-summary)
3. [Problem Statement](#3-problem-statement)
4. [Proposed Solution](#4-proposed-solution)
5. [System Architecture & Repository Structure](#5-system-architecture--repository-structure)
6. [Live Visual Workbench & CLI Screenshots](#6-live-visual-workbench--cli-screenshots)
7. [Quickstart & Usage Instructions](#7-quickstart--usage-instructions)
8. [Release Milestones (Git Tags)](#8-release-milestones-git-tags)
9. [What's for the Future (Roadmap)](#9-whats-for-the-future-roadmap)
10. [Contributing & Community Help](#10-contributing--community-help)
11. [License](#11-license)

---

## 1. Abstract

**QA-Kit** is a lightweight, strictly typed Python 3.11+ engineering utility designed to eliminate repetitive manual log triage and test-data preparation tasks across enterprise backend, fintech, and cybersecurity testing workflows. By decoupling pure core domain engines (`log_analyzer`, `jira_formatter`, and `data_generator`) from thin presentation layers (`Typer` + `Rich` CLI and a `Streamlit` visual workbench), QA-Kit enables engineers to stream-analyze multi-megabyte Linux/JVM/Python server logs into deduplicated JIRA bug reports and synthesize deterministic boundary, `de_DE` localization, ISO 13616 Mod-97 IBAN, and non-destructive OWASP Top-10 validation datasets in seconds.

---

## 2. Executive Summary

| Capability Pillar | What QA-Kit Delivers |
| :--- | :--- |
| **Streaming Log & Stack Trace Triage** | Constant-memory (`O(1)`) Python generator pipeline that parses Linux/RHEL, Python, and Java stack traces (`ERROR`, `CRITICAL`, `FATAL`, `EXCEPTION`) without loading 100MB+ files into RAM. |
| **Root-Cause Deduplication & JIRA Export** | Masks volatile tokens (`tx_id`, `req_id`, UUIDs, IPv4 addresses, hex pointers, customer identifiers), computes deterministic SHA-256 fingerprints, tracks occurrence counts & first/last timestamps, and exports copy-paste **JIRA Bug Ticket Markdown**. |
| **Fintech, `de_DE` & Safe OWASP Datasets** | Generates reproducible CSV and UTF-8 JSON datasets covering mathematically valid & negative **ISO 13616 Mod-97 German IBANs (`DEkk...`)**, SEPA/ISO 20022 boundary values, German Unicode/umlaut edge cases (`ä, ö, ü, Ä, Ö, Ü, ß, ẞ`, NFD/NFC), and inert OWASP Top-10 input-validation probes. |
| **Dual Developer & Visual Interfaces** | Installable via `pip install -e .` as a fast terminal CLI (`qakit analyze-logs`, `qakit gen-data`) or launched as a zero-config browser UI (`qakit ui`). |
| **Production Code Quality** | 99.4%+ Pytest branch coverage, strict PEP 561 type annotations (`py.typed`), Ruff static analysis, and automated Ubuntu + Windows matrix CI via GitHub Actions. |

---

## 3. Problem Statement

In day-to-day backend, payment-gateway, and security quality assurance, engineers repeatedly encounter two high-friction operational bottlenecks:

1. **High-Noise Server Logs Delay Root-Cause Triage:**
   - A single infrastructure fault (such as PostgreSQL connection pool exhaustion, an expired HSM mTLS certificate, or a UTF-8 decoding bug) often produces hundreds or thousands of multi-line stack traces across massive `.log` artifacts.
   - Because each log entry carries unique runtime tokens (`req-88a014`, `tx_id=TX-99481201`, timestamps, or client IPs), naive text searches treat identical failures as separate events, forcing testers to manually count occurrences, identify time windows, and format JIRA tickets by hand.
2. **Fragmented & Inconsistent Edge-Case Test Data:**
   - Manually assembling CSV/JSON payloads for API and UI validation frequently misses critical domain edge cases: ISO 13616 Mod-97 IBAN checksum validation, SEPA Instant `100,000.00 EUR` ceilings, ISO 20022 140-character remittance boundaries, German diacritics (`ä, ö, ü, ß`, capital `ẞ`, macOS NFD decomposed umlauts), and safe OWASP input-sanitization checks.
   - Copy-pasting raw security payloads from untrusted web sources risks introducing destructive statements (`DROP TABLE`) or external callbacks into shared staging environments.

---

## 4. Proposed Solution

**QA-Kit** unifies both workflows under a clean, modular Python package:

- **Generator-Based Log Streaming (`src/qakit/log_analyzer.py`):** Streams log files line-by-line with fault-tolerant UTF-8 decoding, buffers only active target stack traces, normalizes volatile runtime identifiers, and aggregates incidents into deterministic `ErrorCluster` objects ordered by severity and frequency.
- **Automated JIRA Ticket Synthesis (`src/qakit/jira_formatter.py`):** Converts deduplicated clusters directly into structured JIRA Markdown containing issue priority, service/component metadata, occurrence frequency, correlation IDs, reproduction steps, expected vs. actual behavior, and representative stack trace blocks.
- **Deterministic Multi-Profile Data Engine (`src/qakit/data_generator.py`):** Uses seeded PRNGs (`--seed 42`) to produce reproducible positive and negative test records across four specialized profiles (`fintech`, `boundary`, `german_locale`, `owasp`) with strict non-destructive safety guarantees and lossless UTF-8 CSV/JSON serialization.
- **One Core, Two Interfaces (`cli.py` & `app.py`):** Terminal power users and CI pipelines run `qakit` commands directly, while exploratory testers and stakeholders inspect log clusters and download datasets visually through Streamlit.

---

## 5. System Architecture & Repository Structure

Core domain logic (`log_analyzer.py`, `jira_formatter.py`, `data_generator.py`) has **zero coupling** to CLI or Web UI frameworks (`cli.py`, `app.py`), enabling 99%+ unit-test branch coverage and direct Python API import inside automated test suites.

```mermaid
flowchart TB
  subgraph Inputs["Inputs & Triggers"]
    LOG["Linux / RHEL / JVM / Python .log Files\n(100MB+ Constant-Memory Generator Stream)"]
    PRM["Dataset Profile & Deterministic Seed\n(all • fintech • boundary • german_locale • owasp)"]
  end

  subgraph Interfaces["Thin Presentation Interfaces"]
    CLI["Typer + Rich CLI\n(src/qakit/cli.py -> `qakit`)"]
    WEB["Streamlit Visual Dashboard\n(src/qakit/app.py -> `qakit ui`)"]
  end

  subgraph Core["Pure Typed Core Engine (Python 3.11+ Dataclasses)"]
    ANA["Streaming Log & Stack Trace Analyzer\n(src/qakit/log_analyzer.py)\nO(1) Generator • Volatile Token Masking • SHA-256 Fingerprinting"]
    JIR["JIRA Bug Ticket Markdown Exporter\n(src/qakit/jira_formatter.py)\nPriority Mapping • Frequency Window • Repro Steps & Snippets"]
    GEN["Test Data, de_DE & Safe OWASP Generator\n(src/qakit/data_generator.py)\nISO 13616 Mod-97 IBAN • BVA • Umlauts/Eszett • OWASP Top-10"]
  end

  subgraph Outputs["QA & CI Artifacts"]
    MD["Copy-Paste JIRA Bug Ticket (.md)"]
    DAT["Structured API/Manual Datasets (.json / .csv)"]
  end

  Inputs --> Interfaces
  CLI --> ANA
  CLI --> GEN
  WEB --> ANA
  WEB --> GEN
  ANA --> JIR
  JIR --> MD
  GEN --> DAT
```

### Directory Layout

```text
QAToolKit/
├── .github/workflows/
│   └── ci.yml                       # GitHub Actions matrix CI (Ubuntu & Windows × Python 3.11 & 3.12)
├── docs/screenshots/                # Verified high-DPI CLI & Streamlit Web UI screenshots
├── samples/
│   └── sample_rhel_app.log          # Realistic RHEL fintech/cybersecurity multi-line server log
├── scripts/
│   └── render_cli_previews.py       # Automated Rich terminal HTML preview builder
├── src/
│   └── qakit/
│       ├── __init__.py              # Package version & public metadata
│       ├── app.py                   # Streamlit interactive Web UI wrapping core modules
│       ├── cli.py                   # Typer + Rich colored CLI (`analyze-logs`, `gen-data`, `ui`)
│       ├── data_generator.py        # Mod-97 German IBAN, BVA, de_DE Unicode & safe OWASP generator
│       ├── jira_formatter.py        # Structured JIRA Bug Ticket Markdown formatter & exporter
│       ├── log_analyzer.py          # Streaming O(1) log parser & root-cause deduplicator
│       └── py.typed                 # PEP 561 strict typing marker
├── tests/
│   ├── test_cli.py                  # End-to-end CLI integration tests (CliRunner)
│   ├── test_data_generator.py       # Mod-97 IBAN, umlaut/NFD, OWASP safety & CSV/JSON round-trip tests
│   └── test_log_analyzer.py         # Multiline stack trace, deduplication & 50k-line streaming tests
├── CONTRIBUTING.md                  # Contributor setup, coding standards & PR workflow
├── LICENSE                          # MIT License
└── pyproject.toml                   # PEP 621 packaging, `qakit` entrypoint, Ruff & Pytest config
```

---

## 6. Live Visual Workbench & CLI Screenshots

### Streamlit Web UI — Streaming Server Log Triage & Live JIRA Ticket Preview
![Streamlit Server Log Analyzer & JIRA Exporter](docs/screenshots/01-streamlit-log-analyzer.png)

### Streamlit Web UI — German-Locale (`ä, ö, ü, ß`), Mod-97 IBAN & Safe OWASP Generator
![Streamlit Test Data & OWASP Generator](docs/screenshots/02-streamlit-data-generator.png)

### Rich CLI — `qakit analyze-logs` with Inline Copy-Paste JIRA Markdown
![CLI Log Analyzer & JIRA Markdown Preview](docs/screenshots/03-cli-log-analyzer-jira.png)

### Rich CLI — `qakit gen-data` Structured Dataset Preview
![CLI Test Data & OWASP Payload Preview](docs/screenshots/04-cli-test-data-owasp.png)

---

## 7. Quickstart & Usage Instructions

### Prerequisites
- **Python** `>= 3.11` (tested on Python 3.11, 3.12 & 3.13 across Linux, macOS, WSL, and Windows)

### Step 1 — Clone, Create Virtual Environment & Install (`pip install -e .`)

```bash
git clone https://github.com/usmanjaved156/QAToolKit.git
cd QAToolKit

# Linux / macOS / WSL
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"

# Windows PowerShell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

> **Tip:** For a minimal CLI-only installation without Streamlit or test dependencies, run `pip install -e .` (or `pip install -e ".[ui]"` for CLI + Streamlit Web UI).

---

### Step 2 — Analyze Server Logs & Export Copy-Paste JIRA Bug Tickets

```bash
# 1. Analyze the included RHEL fintech/HSM sample log and export JIRA Markdown
qakit analyze-logs samples/sample_rhel_app.log --output output/jira_triage.md

# 2. Filter only CRITICAL incidents, attach release metadata & preview JIRA Markdown in terminal
qakit analyze-logs samples/sample_rhel_app.log \
  --min-severity CRITICAL \
  --env "Production-EU / RHEL 9.4 (Frankfurt)" \
  --build "2026.12.10-rc3" \
  --top 2 \
  --print-jira \
  --output output/critical_blockers.md
```

#### Sample Generated JIRA Bug Ticket Preview (`output/jira_triage.md`)

````markdown
## BUG-01: [CRITICAL] [hsm-crypto-signer] javax.net.ssl.SSLHandshakeException — mTLS PKCS#11 signing session aborted: HSM slot 0x02 unreachable on vault-hsm-fra-01.internal:94...

### 1. Issue Metadata & Environment
| Field | Value |
| :--- | :--- |
| **Issue Type** | Bug |
| **Priority** | Highest (P1 - Blocker) |
| **Severity** | `CRITICAL` |
| **Service / Component** | `hsm-crypto-signer` (Backend Microservices) |
| **Exception Class** | `javax.net.ssl.SSLHandshakeException` |
| **Environment** | Production-EU / RHEL 9.4 (Frankfurt) |
| **Build / Release** | `2026.12.10-rc3` |
| **Source Log Artifact** | `sample_rhel_app.log` (First detected at line `19`) |
| **Deduplication Fingerprint** | `a4a5cdfe7879` |

### 2. Frequency & Impact Window
- **Total Occurrences:** **2** identical root-cause failure(s)
- **First Seen Timestamp:** `2026-12-10 08:14:07,118`
- **Last Seen Timestamp:** `2026-12-10 08:14:19,500`
- **Sample Correlation / Request IDs:** `req-88a024`, `req-88a058`

### 5. Representative Log & Stack Trace Snippet
```text
2026-12-10 08:14:07,118 CRITICAL [hsm-crypto-signer] [req-88a024] mTLS PKCS#11 signing session aborted: HSM slot 0x02 unreachable on vault-hsm-fra-01.internal:9443
java.security.ProviderException: PKCS11 session token timed out after 3000ms (CKR_DEVICE_ERROR)
	at sun.security.pkcs11.Session.checkState(Session.java:148)
	at com.finguard.security.HsmPayloadSigner.signSepaPain001(HsmPayloadSigner.java:217)
Caused by: javax.net.ssl.SSLHandshakeException: Remote host terminated the handshake during mTLS client-cert verification
```
````

---

### Step 3 — Generate Fintech, German-Locale & Safe OWASP Test Datasets

```bash
# 1. Generate all 4 test suites combined (SEPA Fintech + Boundary + German Locale + Safe OWASP) as UTF-8 JSON
qakit gen-data --profile all --format json --count 10 --seed 42 --output output/qa_full_suite.json

# 2. Export German localization edge cases (ä, ö, ü, Ä, Ö, Ü, ß, ẞ, NFD umlauts, € formatting) as CSV
qakit gen-data --profile german_locale --format csv --output output/de_DE_edge_cases.csv

# 3. Export safe, non-destructive OWASP Top-10 API/UI validation probes for Postman / Playwright / Newman
qakit gen-data --profile owasp --format json --output output/owasp_sanity_probes.json

# 4. Generate 250 deterministic SEPA Instant transfer records (valid + negative Mod-97 German IBANs)
qakit gen-data --profile fintech --count 250 --format csv --seed 2026 --output output/sepa_batch_250.csv
```

| Dataset Profile (`--profile`) | Included Test Vectors |
| :--- | :--- |
| `fintech` | Synthetic German SEPA Instant customer records with mathematically valid **ISO 13616 Mod-97 IBANs (`DEkk...`)** plus deterministic negative Mod-97 checksum mutations (`HTTP 422`). |
| `boundary` | Empty string, 1-char minimum, `0.00` / `-0.01` EUR, exact `100000.00` EUR SEPA Instant ceiling & `100000.01` overflow, sub-cent `49.999` scale overflow, `INT32_MAX + 1`, and ISO 20022 140/141-char remittance limits. |
| `german_locale` | Lower/uppercase umlauts (`ä, ö, ü, Ä, Ö, Ü`), Eszett (`ß`) & ISO capital Eszett (`ẞ`), macOS NFD decomposed diaeresis (`U+0308`), German `1.250,75` decimal-comma ambiguity, UTF-8 street addresses, BiDi/zero-width spoof chars, and 4-byte UTF-8 emojis. |
| `owasp` | Non-destructive SQLi boolean/UNION probes (zero `DROP`/`DELETE`), inert XSS tag/attribute/SVG markers (zero external callbacks), POSIX & URL-encoded path traversal, CRLF header injection, NoSQL operator injection, cloud-metadata SSRF check, and 4,096-byte oversized payload boundary. |

---

### Step 4 — Launch Interactive Streamlit Visual Dashboard

```bash
# Launch via the built-in CLI subcommand
qakit ui --port 8501

# Or invoke Streamlit directly
streamlit run src/qakit/app.py
```

---

### Step 5 — Run Unit Tests, Coverage Gate & Static Linting

```bash
# Run Ruff linter
ruff check src tests scripts

# Run Pytest suite with 90%+ branch coverage gate (achieves 99.4%+ coverage)
pytest --cov=qakit --cov-report=term-missing
```

---

## 8. Release Milestones (Git Tags)

- `v0.1.0-phase1` — Package architecture, PEP 621 `pyproject.toml`, typed skeleton & RHEL fintech/HSM sample log
- `v0.2.0-phase2` — Constant-memory generator log analyzer, SHA-256 error deduplicator & JIRA Bug Ticket Markdown exporter
- `v0.3.0-phase3` — ISO 13616 Mod-97 German IBAN, Boundary Value, `de_DE` Unicode/umlaut & safe OWASP payload generator (CSV/JSON)
- `v0.4.0-phase4` — `Typer` + `Rich` CLI, `Streamlit` Web UI dashboard & cross-OS GitHub Actions CI matrix
- `v1.0.0` — Stable public release with CLI/UI screenshots, documentation & contributor guide

---

## 9. What's for the Future (Roadmap)

- **Direct JIRA Cloud & GitHub Issues REST Sync (`--push-jira`):** Optional Atlassian REST API v3 & GitHub Issues integration that queries existing open issue fingerprints to append occurrence spikes instead of filing duplicate tickets.
- **Structured JSONL / OpenTelemetry & Compressed Log Support:** Pluggable parsers for JSON Lines (ELK, Datadog, Grafana Loki), `journald` exports, and direct streaming of `.log.gz` / `.zst` archives.
- **OpenAPI 3.1 Schema-Driven Payload Binding:** Parse an `openapi.yaml` contract and automatically map QA-Kit's `boundary`, `german_locale`, and `owasp` test vectors onto endpoint request bodies and query parameters.
- **GDPR / PII Redaction Mode (`--redact-pii`):** Automatically scrub IBANs, email addresses, JWT bearer tokens, and national tax IDs before exporting log snippets to external bug trackers.
- **CI Quality-Gate Exit Codes & Container Image:** Publish an official `ghcr.io` Docker image and add `--fail-on CRITICAL` exit codes so post-deployment smoke pipelines fail automatically on newly introduced server exceptions.

---

## 10. Contributing & Community Help

Contributions, bug reports, new log-format adapters, and localization/security test profiles are warmly welcome! Please see [CONTRIBUTING.md](./CONTRIBUTING.md) for full details.

### Ways You Can Contribute
- **New Log Adapters:** Add regex/JSONL parsers for Nginx, Envoy, Spring Boot JSON, Kubernetes pod logs, or Windows Event exports in `src/qakit/log_analyzer.py`.
- **Additional Country & IBAN Locales:** Extend `src/qakit/data_generator.py` with ISO 13616 IBAN generators and localization edge cases for `fr_FR`, `nl_NL`, `es_ES`, `pl_PL`, or `ja_JP`.
- **Issue Tracker Exporters:** Add Linear, Azure DevOps Work Item, or GitLab Issue Markdown templates alongside `src/qakit/jira_formatter.py`.

### Quick Contributor Workflow
1. **Fork & Branch:** Fork the repo and create a feature branch (`git checkout -b feat/jsonl-log-adapter`).
2. **Install Dev Environment:** Run `pip install -e ".[dev]"`.
3. **Keep Core & UI Decoupled:** Place domain logic inside `src/qakit/` core modules with full Python 3.11+ type hints, and keep `cli.py` / `app.py` as thin wrappers.
4. **Safety Policy for Security Payloads:** Any new `owasp` probes **must** remain 100% non-destructive (no destructive SQL DDL/DML, no external callbacks, no exploit payloads).
5. **Verify Quality Gates Before Opening a PR:**
   ```bash
   ruff check src tests scripts
   pytest --cov=qakit --cov-report=term-missing
   ```

---

## 11. License

Released under the [MIT License](./LICENSE).
