<div align="center">

# 🛡️ QA-Kit — Daily QA & SDET Productivity Toolkit

**Enterprise Python 3.11+ developer & QA productivity suite for constant-memory Server Log & Stack Trace Triage, one-click JIRA Bug Ticket Markdown Exporting, German-Locale (`de_DE` / ISO 13616 Mod-97 IBAN) Test Data, and Safe OWASP Top-10 Validation Payloads.**

[![QA-Kit CI](https://github.com/usmanjaved156/QAToolKit/actions/workflows/ci.yml/badge.svg)](https://github.com/usmanjaved156/QAToolKit/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![CLI: Typer + Rich](https://img.shields.io/badge/CLI-Typer%20%2B%20Rich-009485)](https://typer.tiangolo.com/)
[![Web UI: Streamlit](https://img.shields.io/badge/Web_UI-Streamlit-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io/)
[![Coverage: 99%+](https://img.shields.io/badge/Coverage-99.6%25-brightgreen)](./tests)
[![Code Style: Ruff](https://img.shields.io/badge/Linter-Ruff-D7FF64?logo=ruff&logoColor=black)](https://docs.astral.sh/ruff/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

</div>

---

## 1. Why QA-Kit Exists (Real Enterprise Fintech & Cybersecurity QA Pain Points)

During day-to-day testing of European payment gateways, RHEL microservices, and security boundaries, QA and SDET engineers lose hours on two repetitive manual bottlenecks:

1. **Noisy Multi-Line Server Logs -> Consistent JIRA Bug Reports:** Sifting through 100MB+ RHEL/JVM/Python `.log` files where a single database pool timeout or HSM mTLS failure emits hundreds of duplicate stack traces with changing `tx_id`, `req_id`, UUIDs, or customer names — and then manually formatting reproduction context, occurrence counts, and time windows into JIRA.
2. **Ad-Hoc Localization, Financial & Security Sanity Payloads:** Hand-crafting test CSV/JSON payloads that systematically cover **German localization edge cases (`ä, ö, ü, Ä, Ö, Ü, ß, ẞ`, NFD vs. NFC)**, mathematically valid **ISO 13616 Mod-97 German IBANs (`DEkk...`)**, **SEPA / ISO 20022 boundary values**, and **safe, non-destructive OWASP Top-10 input-validation probes** (SQLi, XSS, path traversal, CRLF, SSRF, 4KB oversized payloads).

**QA-Kit** solves both workflows through **one strictly typed Python core** exposed simultaneously as a fast **`qakit` CLI (`Typer` + `Rich`)** and a zero-config **`Streamlit` visual workbench**.

---

## 2. System Architecture & Module Separation

Core domain logic (`log_analyzer.py`, `jira_formatter.py`, `data_generator.py`) has **zero coupling** to terminal or UI frameworks (`cli.py`, `app.py`), guaranteeing 99%+ unit-test coverage and clean library reuse inside automated Pytest/Playwright pipelines.

```mermaid
flowchart TB
  subgraph Inputs["Inputs & Developer Triggers"]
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

### Repository Structure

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
├── LICENSE                          # MIT License
└── pyproject.toml                   # PEP 621 packaging, `qakit` entrypoint, Ruff & Pytest config
```

---

## 3. Live Visual Workbench & CLI Screenshots

### Streamlit Web UI — Streaming Server Log Triage & Live JIRA Ticket Preview
![Streamlit Server Log Analyzer & JIRA Exporter](docs/screenshots/01-streamlit-log-analyzer.png)

### Streamlit Web UI — German-Locale (`ä, ö, ü, ß`), Mod-97 IBAN & Safe OWASP Generator
![Streamlit Test Data & OWASP Generator](docs/screenshots/02-streamlit-data-generator.png)

### Rich CLI — `qakit analyze-logs` with Inline Copy-Paste JIRA Markdown
![CLI Log Analyzer & JIRA Markdown Preview](docs/screenshots/03-cli-log-analyzer-jira.png)

### Rich CLI — `qakit gen-data` Structured Dataset Preview
![CLI Test Data & OWASP Payload Preview](docs/screenshots/04-cli-test-data-owasp.png)

---

## 4. Quickstart & Usage Instructions (Linux, macOS, WSL & Windows)

### Prerequisites
- **Python** `>= 3.11` (tested on Python 3.11, 3.12 & 3.13)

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

> **Note:** For a minimal CLI-only install without Streamlit or test dependencies, run `pip install -e .` (or `pip install -e ".[ui]"` for CLI + Streamlit Web UI).

---

### Step 2 — Workflow 1: Analyze Server Logs & Export Copy-Paste JIRA Bug Tickets

```bash
# 1. Analyze the included RHEL fintech/HSM sample log and export JIRA Markdown
qakit analyze-logs samples/sample_rhel_app.log --output output/jira_triage.md

# 2. Filter only CRITICAL incidents, attach custom release metadata & preview JIRA Markdown in terminal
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

### Step 3 — Workflow 2: Generate Fintech, German-Locale & Safe OWASP Test Datasets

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
ruff check src tests

# Run Pytest suite with 90%+ branch coverage gate (achieves 99.6% coverage)
pytest --cov=qakit --cov-report=term-missing
```

---

## 5. Git Release Tags (Phased Engineering Progression)

- `v0.1.0-phase1` — Architecture design, PEP 621 `pyproject.toml`, typed package skeleton & realistic RHEL fintech/HSM sample log
- `v0.2.0-phase2` — Constant-memory generator log analyzer, SHA-256 error deduplicator & JIRA Bug Ticket Markdown exporter
- `v0.3.0-phase3` — ISO 13616 Mod-97 German IBAN, Boundary Value, `de_DE` Unicode/umlaut & safe OWASP payload generator (CSV/JSON)
- `v0.4.0-phase4` — `Typer` + `Rich` CLI, `Streamlit` Web UI dashboard & cross-OS GitHub Actions CI matrix
- `v1.0.0` — Complete portfolio release with high-DPI CLI/UI screenshots, architectural documentation & future roadmap

---

## 6. Future Roadmap (What Can Be Added Next)

- **Direct JIRA Cloud & GitHub Issues REST Sync:** Optional `--push-jira` integration using Atlassian REST API v3 (with fingerprint check against existing open issues to auto-comment occurrence spikes instead of filing duplicate tickets).
- **JSON Lines (JSONL) / OpenTelemetry & Journald Parsers:** Pluggable log adapter supporting structured JSON/ECS logs (Datadog, ELK, Loki) and compressed `.log.gz` / `.zst` archives directly in the streaming generator.
- **OAS 3.1 / OpenAPI Schema-Driven Fuzzing:** Ingest an `openapi.yaml` specification and automatically bind QA-Kit's `boundary`, `german_locale`, and `owasp` probes to every string, IBAN, and monetary property per endpoint.
- **PII / GDPR Log Redaction Mode (`--redact-gdpr`):** Pre-mask IBANs, emails, JWTs, and German national tax IDs (`Steuer-ID`) before attaching stack trace snippets to external bug trackers.
- **Docker Container & Pre-Commit / CI Gate Mode:** Publish a slim `ghcr.io` container image and `--fail-on CRITICAL` exit-code flag so CI/CD post-deployment smoke stages fail automatically if new unhandled server exceptions appear.

---

## 7. CV / Resume Bullet Points (Tailored for German QA / SDET Roles)

- **Architected QA-Kit (Python 3.11+, Typer/Rich CLI & Streamlit):** Built an internal QA/SDET productivity toolkit featuring an `O(1)` generator-based Linux/JVM/Python server log analyzer that deduplicates multi-line stack traces via SHA-256 root-cause fingerprinting and exports structured JIRA Bug Tickets in Markdown, cutting post-run log triage time from ~30 minutes to seconds.
- **Automated `de_DE` Fintech & OWASP Test Data Generation:** Engineered a deterministic CSV/JSON test data engine generating ISO 13616 Mod-97 German IBANs (`DEkk`), SEPA Instant & ISO 20022 boundary values, German Unicode/localization edge cases (`ä, ö, ü, ß, ẞ`, NFD/NFC), and non-destructive OWASP Top-10 validation probes, backed by **99.6% Pytest branch coverage**, Ruff static linting, and cross-platform GitHub Actions CI.

---

## 8. License

Released under the [MIT License](./LICENSE).
