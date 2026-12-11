"""JIRA Bug Ticket Markdown Exporter.

Transforms `LogAnalysisReport` and `ErrorCluster` findings into structured,
copy-paste-ready JIRA Bug Tickets in Markdown with Summary, Priority/Severity mapping,
Environment metadata, Steps/Context, Occurrence Frequency, and clean Log/Stack Trace snippets.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Final

from qakit.log_analyzer import ErrorCluster, LogAnalysisReport, SeverityLevel

JIRA_PRIORITY_MAP: Final[dict[SeverityLevel, str]] = {
    "CRITICAL": "Highest (P1 - Blocker)",
    "EXCEPTION": "High (P2 - Unhandled Exception)",
    "ERROR": "Medium (P3 - Functional Error)",
}


@dataclass(slots=True, frozen=True)
class JiraEnvironmentContext:
    """Metadata block attached to exported JIRA bug tickets."""

    environment: str = "Staging / RHEL 9.4 (eu-central-1)"
    build_version: str = "2026.12.1-rc3"
    reporter: str = "QA Automation / QA-Kit Analyzer"
    component: str = "Backend Microservices"


def format_cluster_as_jira_ticket(
    cluster: ErrorCluster,
    source_name: str,
    context: JiraEnvironmentContext | None = None,
    ticket_index: int | None = None,
) -> str:
    """Render a single deduplicated `ErrorCluster` as a copy-paste JIRA Markdown Bug Ticket."""
    ctx = context or JiraEnvironmentContext()
    priority = JIRA_PRIORITY_MAP[cluster.severity]
    prefix = f"BUG-{ticket_index:02d}: " if ticket_index is not None else ""
    truncated_msg = (
        f"{cluster.sample_message[:95]}..."
        if len(cluster.sample_message) > 95
        else cluster.sample_message
    )
    summary_headline = (
        f"[{cluster.severity}] [{cluster.service}] {cluster.exception_type} — {truncated_msg}"
    )
    corr_ids = (
        ", ".join(f"`{rid}`" for rid in cluster.sample_request_ids)
        if cluster.sample_request_ids
        else "_None captured_"
    )
    source_line_ref = f"`{source_name}` (First detected at line `{cluster.first_line}`)"

    lines = [
        f"## {prefix}{summary_headline}",
        "",
        "### 1. Issue Metadata & Environment",
        "| Field | Value |",
        "| :--- | :--- |",
        "| **Issue Type** | Bug |",
        f"| **Priority** | {priority} |",
        f"| **Severity** | `{cluster.severity}` |",
        f"| **Service / Component** | `{cluster.service}` ({ctx.component}) |",
        f"| **Exception Class** | `{cluster.exception_type}` |",
        f"| **Environment** | {ctx.environment} |",
        f"| **Build / Release** | `{ctx.build_version}` |",
        f"| **Source Log Artifact** | {source_line_ref} |",
        f"| **Deduplication Fingerprint** | `{cluster.fingerprint}` |",
        f"| **Reporter** | {ctx.reporter} |",
        "",
        "### 2. Frequency & Impact Window",
        f"- **Total Occurrences:** **{cluster.count}** identical root-cause failure(s)",
        f"- **First Seen Timestamp:** `{cluster.first_seen}`",
        f"- **Last Seen Timestamp:** `{cluster.last_seen}`",
        f"- **Sample Correlation / Request IDs:** {corr_ids}",
        f"- **Normalized Signature:** `{cluster.normalized_message}`",
        "",
        "### 3. Steps / Context to Reproduce",
        f"1. Deploy build `{ctx.build_version}` in **{ctx.environment}**.",
        (
            f"2. Trigger or replay workload targeting `{cluster.service}` "
            f"(traceable via correlation IDs: {corr_ids})."
        ),
        f"3. Inspect `{source_name}` around `{cluster.first_seen}` (line `{cluster.first_line}`).",
        (
            f"4. Observe `{cluster.exception_type}` thrown {cluster.count} time(s) "
            f"between `{cluster.first_seen}` and `{cluster.last_seen}`."
        ),
        "",
        "### 4. Expected vs. Actual Result",
        (
            f"- **Expected Result:** `{cluster.service}` handles the request gracefully "
            f"without unhandled `{cluster.exception_type}` stack traces or service degradation."
        ),
        (
            f"- **Actual Result:** `{cluster.service}` logged `{cluster.severity}` "
            f"(`{cluster.exception_type}`) **{cluster.count} time(s)**."
        ),
        "",
        "### 5. Representative Log & Stack Trace Snippet",
        "```text",
        cluster.sample_snippet,
        "```",
    ]
    return "\n".join(lines)


def format_report_as_jira_markdown(
    report: LogAnalysisReport,
    context: JiraEnvironmentContext | None = None,
    top_n: int | None = None,
) -> str:
    """Format a complete `LogAnalysisReport` into a multi-ticket JIRA Markdown document."""
    ctx = context or JiraEnvironmentContext()
    selected_clusters = report.clusters[:top_n] if top_n is not None else report.clusters
    sev = report.severity_breakdown
    breakdown_summary = (
        f"`CRITICAL`: {sev['CRITICAL']}, `EXCEPTION`: {sev['EXCEPTION']}, `ERROR`: {sev['ERROR']}"
    )

    header_lines = [
        f"# JIRA Bug Triage Report — `{report.source_name}`",
        "",
        "## Executive Triage Summary",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Log Source** | `{report.source_name}` |",
        f"| **Environment** | {ctx.environment} (`{ctx.build_version}`) |",
        f"| **Total Lines Streamed** | `{report.total_lines_scanned:,}` |",
        f"| **Total Target Failures** | `{report.total_error_events:,}` ({breakdown_summary}) |",
        (
            f"| **Unique Root-Cause Tickets** | **{report.unique_clusters}** "
            f"(Exporting {len(selected_clusters)}) |"
        ),
        "",
    ]

    if not selected_clusters:
        header_lines.append(
            "> No `ERROR`, `CRITICAL`, or `EXCEPTION` events detected in the analyzed log stream."
        )
        return "\n".join(header_lines) + "\n"

    header_lines.extend(
        [
            "### Deduplicated Incident Overview",
            "| # | Fingerprint | Severity | Service | Exception | Count | First Seen | Last Seen |",
            "| :-: | :--- | :--- | :--- | :--- | --: | :--- | :--- |",
        ]
    )

    for idx, cluster in enumerate(selected_clusters, start=1):
        header_lines.append(
            f"| {idx} | `{cluster.fingerprint}` | **{cluster.severity}** | `{cluster.service}` | "
            f"`{cluster.exception_type}` | {cluster.count} | `{cluster.first_seen}` | "
            f"`{cluster.last_seen}` |"
        )

    header_lines.append("\n---\n")

    tickets = [
        format_cluster_as_jira_ticket(
            cluster=cluster,
            source_name=report.source_name,
            context=ctx,
            ticket_index=idx,
        )
        for idx, cluster in enumerate(selected_clusters, start=1)
    ]

    return "\n".join(header_lines) + "\n\n---\n\n".join(tickets) + "\n"


def export_jira_markdown_file(
    report: LogAnalysisReport,
    output_path: str | Path,
    context: JiraEnvironmentContext | None = None,
    top_n: int | None = None,
) -> Path:
    """Write the JIRA Markdown bug report to disk, creating parent directories if needed."""
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    markdown_content = format_report_as_jira_markdown(
        report=report,
        context=context,
        top_n=top_n,
    )
    destination.write_text(markdown_content, encoding="utf-8")
    return destination
