"""End-to-end CLI tests for `qakit.cli` using Typer's `CliRunner`."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from qakit import __version__
from qakit.cli import app

runner = CliRunner()
SAMPLE_LOG_PATH = Path(__file__).resolve().parents[1] / "samples" / "sample_rhel_app.log"


def test_cli_version_flag() -> None:
    """Verify `qakit --version` prints current version cleanly."""
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_cli_analyze_logs_exports_and_prints_jira_markdown(tmp_path: Path) -> None:
    """Verify `qakit analyze-logs` parses sample RHEL log, prints Rich table & writes JIRA .md."""
    out_md = tmp_path / "jira_report.md"
    result = runner.invoke(
        app,
        [
            "analyze-logs",
            str(SAMPLE_LOG_PATH),
            "--output",
            str(out_md),
            "--env",
            "Staging-Frankfurt",
            "--build",
            "v2026.12",
            "--top",
            "3",
            "--print-jira",
        ],
    )
    assert result.exit_code == 0
    assert "hsm-crypto-signer" in result.stdout
    assert "Exported JIRA Bug Ticket Markdown" in result.stdout
    assert out_md.is_file()
    md_body = out_md.read_text(encoding="utf-8")
    assert "Staging-Frankfurt" in md_body
    assert "BUG-01:" in md_body
    assert "BUG-04:" not in md_body


def test_cli_analyze_logs_clean_log_shows_zero_matches(tmp_path: Path) -> None:
    """Verify clean INFO-only log file prints clean message without crashing."""
    clean_log = tmp_path / "healthy.log"
    clean_log.write_text("2026-12-10 08:00:00,000 INFO [gateway] 200 OK\n", encoding="utf-8")

    result = runner.invoke(app, ["analyze-logs", str(clean_log)])
    assert result.exit_code == 0
    assert "No matching ERROR/CRITICAL/EXCEPTION events detected" in result.stdout


def test_cli_gen_data_json_and_csv_exports(tmp_path: Path) -> None:
    """Verify `qakit gen-data` exports valid UTF-8 JSON and CSV datasets."""
    out_json = tmp_path / "dataset.json"
    res_json = runner.invoke(
        app,
        [
            "gen-data",
            "--profile",
            "all",
            "--format",
            "json",
            "--count",
            "6",
            "--seed",
            "99",
            "--preview",
            "5",
            "--output",
            str(out_json),
        ],
    )
    assert res_json.exit_code == 0
    assert out_json.is_file()
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["total_records"] == 36

    out_csv = tmp_path / "owasp_only.csv"
    res_csv = runner.invoke(
        app,
        [
            "gen-data",
            "--profile",
            "owasp",
            "--format",
            "csv",
            "--output",
            str(out_csv),
        ],
    )
    assert res_csv.exit_code == 0
    assert out_csv.is_file()
    assert "sqli_boolean_tautology_probe" in out_csv.read_text(encoding="utf-8")
