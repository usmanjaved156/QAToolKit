"""Typer + Rich CLI Interface for QA-Kit (Daily QA Productivity Toolkit).

Commands:
- `qakit analyze-logs <log_file>` — Stream-parse server logs, display Rich severity
  summary & deduplicated error clusters, and optionally export/preview JIRA Markdown.
- `qakit gen-data` — Generate fintech/SEPA, boundary value, German-locale (`ä, ö, ü, ß`),
  and safe OWASP test datasets in JSON or CSV format with Rich terminal preview.
"""

from __future__ import annotations

import contextlib
import subprocess
import sys
from enum import StrEnum
from pathlib import Path

import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from qakit import __version__
from qakit.data_generator import (
    DatasetProfile,
    ExportFormat,
    export_dataset_file,
    generate_dataset,
)
from qakit.jira_formatter import (
    JiraEnvironmentContext,
    export_jira_markdown_file,
    format_report_as_jira_markdown,
)
from qakit.log_analyzer import SeverityLevel, analyze_log_file

app = typer.Typer(
    name="qakit",
    help=(
        "QA-Kit — Enterprise Daily QA Productivity Toolkit for Server Log Triage, "
        "JIRA Bug Ticket Markdown Exporting, German-Locale Data & Safe OWASP Payloads."
    ),
    add_completion=False,
    no_args_is_help=True,
)
def _configure_utf8_stdio() -> None:
    """Ensure Windows legacy cp1252 pipes/consoles emit UTF-8 without crashing on ẞ/emojis."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError, ValueError):
                reconfigure(encoding="utf-8", errors="replace")


_configure_utf8_stdio()
console = Console()


class CliSeverity(StrEnum):
    """CLI choices for minimum log severity filtering."""

    ERROR = "ERROR"
    EXCEPTION = "EXCEPTION"
    CRITICAL = "CRITICAL"


class CliProfile(StrEnum):
    """CLI choices for test data generation profile."""

    ALL = "all"
    FINTECH = "fintech"
    BOUNDARY = "boundary"
    GERMAN_LOCALE = "german_locale"
    OWASP = "owasp"


class CliFormat(StrEnum):
    """CLI choices for dataset export format."""

    JSON = "json"
    CSV = "csv"


SEVERITY_BADGE: dict[str, str] = {
    "CRITICAL": "[bold white on red] CRITICAL [/bold white on red]",
    "EXCEPTION": "[bold black on yellow] EXCEPTION [/bold black on yellow]",
    "ERROR": "[bold red]ERROR[/bold red]",
}


def _version_callback(value: bool) -> None:
    if value:
        console.print(
            f"[bold cyan]QA-Kit[/bold cyan] version [bold green]{__version__}[/bold green]"
        )
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        "-v",
        help="Show QA-Kit version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """QA-Kit root CLI entry point."""


@app.command("analyze-logs")
def analyze_logs_cmd(
    log_file: Path = typer.Argument(
        ...,
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help="Path to the Linux / application `.log` file to stream-analyze.",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Optional path to export copy-paste JIRA Bug Ticket Markdown (e.g. jira_bugs.md).",
    ),
    min_severity: CliSeverity = typer.Option(
        CliSeverity.ERROR,
        "--min-severity",
        "-s",
        case_sensitive=False,
        help="Minimum severity threshold to extract (`ERROR`, `EXCEPTION`, or `CRITICAL`).",
    ),
    environment: str = typer.Option(
        "Staging / RHEL 9.4 (eu-central-1)",
        "--env",
        "-e",
        help="Target environment metadata embedded into exported JIRA bug tickets.",
    ),
    build_version: str = typer.Option(
        "2026.12.1-rc3",
        "--build",
        "-b",
        help="Application build/release version tag for JIRA ticket metadata.",
    ),
    top_n: int | None = typer.Option(
        None,
        "--top",
        "-n",
        min=1,
        help="Limit JIRA export and preview to the top N highest-severity error clusters.",
    ),
    print_jira: bool = typer.Option(
        False,
        "--print-jira",
        help="Render the generated JIRA Markdown preview directly in the terminal.",
    ),
) -> None:
    """Stream-parse a server `.log` file, deduplicate stack traces & export JIRA Markdown."""
    sev_literal: SeverityLevel = min_severity.value  # type: ignore[assignment]
    report = analyze_log_file(log_file, min_severity=sev_literal)

    sev_counts = report.severity_breakdown
    summary_text = (
        f"[bold]Source Artifact:[/bold] [cyan]{report.source_name}[/cyan]   "
        f"[bold]Lines Streamed:[/bold] [green]{report.total_lines_scanned:,}[/green]\n"
        f"[bold]Target Failures:[/bold] [bold yellow]{report.total_error_events:,}[/bold yellow] "
        f"([red]CRITICAL: {sev_counts['CRITICAL']}[/red] | "
        f"[yellow]EXCEPTION: {sev_counts['EXCEPTION']}[/yellow] | "
        f"[bright_red]ERROR: {sev_counts['ERROR']}[/bright_red])   "
        f"[bold]Unique Root-Cause Clusters:[/bold] "
        f"[bold magenta]{report.unique_clusters}[/bold magenta]"
    )
    console.print(
        Panel(
            summary_text,
            title="[bold cyan]QA-Kit • Server Log & Stack Trace Triage[/bold cyan]",
            border_style="cyan",
            expand=False,
        )
    )

    displayed_clusters = report.clusters[:top_n] if top_n else report.clusters
    if displayed_clusters:
        table = Table(
            title="Deduplicated Error & Exception Clusters",
            box=box.ROUNDED,
            header_style="bold cyan",
            show_lines=True,
        )
        table.add_column("#", justify="right", style="dim", width=3)
        table.add_column("Fingerprint", style="cyan", no_wrap=True)
        table.add_column("Severity", justify="center", no_wrap=True)
        table.add_column("Service", style="bold white")
        table.add_column("Exception Class", style="magenta")
        table.add_column("Occurrences", justify="right", style="bold green")
        table.add_column("First Seen -> Last Seen", style="dim")

        for idx, cluster in enumerate(displayed_clusters, start=1):
            table.add_row(
                str(idx),
                cluster.fingerprint,
                SEVERITY_BADGE.get(cluster.severity, cluster.severity),
                cluster.service,
                cluster.exception_type,
                str(cluster.count),
                f"{cluster.first_seen}\n-> {cluster.last_seen}",
            )
        console.print(table)
    else:
        console.print(
            "[bold green]No matching ERROR/CRITICAL/EXCEPTION events detected.[/bold green]"
        )

    ctx = JiraEnvironmentContext(
        environment=environment,
        build_version=build_version,
    )

    if output is not None:
        saved_path = export_jira_markdown_file(
            report=report,
            output_path=output,
            context=ctx,
            top_n=top_n,
        )
        console.print(
            "\n[bold green]✔ Exported JIRA Bug Ticket Markdown:[/bold green] "
            f"[underline]{saved_path}[/underline]"
        )

    if print_jira:
        md_text = format_report_as_jira_markdown(report=report, context=ctx, top_n=top_n)
        console.print(
            Panel(
                Syntax(md_text, "markdown", theme="monokai", word_wrap=True),
                title="[bold magenta]Copy-Paste JIRA Bug Ticket Markdown[/bold magenta]",
                border_style="magenta",
            )
        )


@app.command("gen-data")
def gen_data_cmd(
    profile: CliProfile = typer.Option(
        CliProfile.ALL,
        "--profile",
        "-p",
        case_sensitive=False,
        help="Dataset profile (`all`, `fintech`, `boundary`, `german_locale`, `owasp`).",
    ),
    fmt: CliFormat = typer.Option(
        CliFormat.JSON,
        "--format",
        "-f",
        case_sensitive=False,
        help="Export file format (`json` or `csv`).",
    ),
    output: Path = typer.Option(
        Path("output/qa_test_dataset.json"),
        "--output",
        "-o",
        help="Destination file path for generated CSV or JSON dataset.",
    ),
    count: int = typer.Option(
        10,
        "--count",
        "-c",
        min=1,
        max=10_000,
        help="Number of synthetic SEPA/fintech transaction records to generate.",
    ),
    seed: int = typer.Option(
        42,
        "--seed",
        help="Deterministic random seed for reproducible test runs.",
    ),
    preview_rows: int = typer.Option(
        12,
        "--preview",
        min=1,
        max=100,
        help="Number of sample rows to preview in the Rich terminal table.",
    ),
) -> None:
    """Generate structured Fintech, Boundary, German-Locale & Safe OWASP datasets (CSV/JSON)."""
    prof_literal: DatasetProfile = profile.value  # type: ignore[assignment]
    fmt_literal: ExportFormat = fmt.value  # type: ignore[assignment]

    records = generate_dataset(profile=prof_literal, fintech_count=count, seed=seed)
    saved_path = export_dataset_file(records=records, output_path=output, fmt=fmt_literal)

    cat_counts: dict[str, int] = {}
    for rec in records:
        cat_counts[rec.category] = cat_counts.get(rec.category, 0) + 1
    breakdown = " | ".join(f"[cyan]{k}[/cyan]: [bold]{v}[/bold]" for k, v in cat_counts.items())

    console.print(
        Panel(
            f"[bold]Profile:[/bold] [magenta]{prof_literal}[/magenta]   "
            f"[bold]Format:[/bold] [green]{fmt_literal.upper()}[/green]   "
            f"[bold]Total Records:[/bold] [bold yellow]{len(records)}[/bold yellow]   "
            f"[bold]Seed:[/bold] {seed}\n"
            f"[bold]Category Breakdown:[/bold] {breakdown}",
            title="[bold cyan]QA-Kit • Test Data, German-Locale & Safe OWASP Generator[/bold cyan]",
            border_style="cyan",
            expand=False,
        )
    )

    shown = min(preview_rows, len(records))
    table = Table(
        title=f"Generated Test Dataset Preview (First {shown} of {len(records)} rows)",
        box=box.ROUNDED,
        header_style="bold cyan",
        show_lines=True,
    )
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Category", style="magenta", no_wrap=True)
    table.add_column("Subcategory", style="white")
    table.add_column("Target Field", style="green")
    table.add_column("Sample Test Value / Payload", overflow="fold", max_width=44)
    table.add_column("Neg?", justify="center", no_wrap=True)

    for rec in records[:preview_rows]:
        raw_preview = rec.test_value.replace("\r", "\\r").replace("\n", "\\n")
        clipped_val = f"{raw_preview[:72]}..." if len(raw_preview) > 72 else raw_preview
        neg_badge = "[red]Yes[/red]" if rec.is_negative_case else "[green]No[/green]"
        table.add_row(
            rec.record_id,
            rec.category,
            rec.subcategory,
            rec.field_target,
            clipped_val or "<EMPTY_STRING>",
            neg_badge,
        )

    console.print(table)
    console.print(
        f"\n[bold green]✔ Exported {len(records)} test records "
        f"({fmt_literal.upper()}):[/bold green] [underline]{saved_path}[/underline]"
    )


@app.command("ui")
def launch_ui_cmd(
    port: int = typer.Option(8501, "--port", "-p", help="Port to bind the Streamlit dashboard."),
) -> None:  # pragma: no cover
    """Launch the interactive QA-Kit Streamlit Web UI dashboard."""
    app_script = Path(__file__).resolve().parent / "app.py"
    console.print(
        f"[bold cyan]Launching QA-Kit Streamlit UI on http://localhost:{port} ...[/bold cyan]"
    )
    cmd = [sys.executable, "-m", "streamlit", "run", str(app_script), "--server.port", str(port)]
    raise typer.Exit(code=subprocess.call(cmd))


if __name__ == "__main__":  # pragma: no cover
    app()
