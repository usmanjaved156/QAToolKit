"""Generate HTML terminal previews for QA-Kit CLI commands (`analyze-logs` & `gen-data`)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from rich.console import Console
from rich.terminal_theme import MONOKAI
from typer.testing import CliRunner

import qakit.cli as cli_module

ROOT = Path(__file__).resolve().parents[1]
SCRATCH_HTML = ROOT / "output" / "html_previews"
SCRATCH_HTML.mkdir(parents=True, exist_ok=True)


def render_command_to_html(args: list[str], html_filename: str, title: str) -> Path:
    rec_console = Console(record=True, width=128, force_terminal=True)
    runner = CliRunner()
    with patch.object(cli_module, "console", rec_console):
        result = runner.invoke(cli_module.app, args)
        if result.exit_code != 0:
            raise RuntimeError(f"CLI command failed: {args} -> {result.stdout}")

    raw_html = rec_console.export_html(theme=MONOKAI, inline_styles=True)
    dot = "width:12px;height:12px;border-radius:50%;display:inline-block;"
    styled_html = raw_html.replace(
        "<body>",
        (
            "<body style=\"background:#0d1117;margin:0;padding:28px;"
            "font-family:'Cascadia Code','Fira Code',Consolas,monospace;\">"
            "<div style=\"max-width:1180px;margin:0 auto;background:#161b22;"
            "border:1px solid #30363d;border-radius:12px;"
            "box-shadow:0 16px 40px rgba(0,0,0,0.45);overflow:hidden;\">"
            "<div style=\"background:#21262d;padding:10px 16px;border-bottom:1px solid #30363d;"
            "display:flex;align-items:center;gap:8px;\">"
            f"<span style=\"{dot}background:#ff5f56;\"></span>"
            f"<span style=\"{dot}background:#ffbd2e;\"></span>"
            f"<span style=\"{dot}background:#27c93f;\"></span>"
            f"<span style=\"margin-left:12px;color:#8b949e;font-size:13px;\">{title}</span>"
            "</div><div style=\"padding:18px 22px;\">"
        ),
    ).replace("</body>", "</div></div></body>")

    dest = SCRATCH_HTML / html_filename
    dest.write_text(styled_html, encoding="utf-8")
    return dest


if __name__ == "__main__":
    p1 = render_command_to_html(
        [
            "analyze-logs",
            "samples/sample_rhel_app.log",
            "--output",
            "output/jira_triage_sample.md",
            "--env",
            "Production-EU / RHEL 9.4 (Frankfurt)",
            "--build",
            "2026.12.10-rc3",
            "--top",
            "1",
            "--print-jira",
        ],
        "cli_analyze_logs.html",
        (
            "qakit analyze-logs samples/sample_rhel_app.log "
            "-o output/jira_triage_sample.md --top 1 --print-jira"
        ),
    )
    p2 = render_command_to_html(
        [
            "gen-data",
            "--profile",
            "all",
            "--format",
            "json",
            "--count",
            "4",
            "--preview",
            "14",
            "--output",
            "output/qa_dataset_sample.json",
        ],
        "cli_gen_data.html",
        (
            "qakit gen-data --profile all --format json --count 4 "
            "--preview 14 -o output/qa_dataset_sample.json"
        ),
    )
    print(f"Generated HTML previews:\n - {p1}\n - {p2}")
