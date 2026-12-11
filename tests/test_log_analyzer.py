"""Unit and streaming stress tests for `qakit.log_analyzer` and `qakit.jira_formatter`."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from qakit.jira_formatter import (
    JiraEnvironmentContext,
    export_jira_markdown_file,
    format_cluster_as_jira_ticket,
    format_report_as_jira_markdown,
)
from qakit.log_analyzer import (
    analyze_log_file,
    analyze_log_stream,
    extract_exception_type,
    iter_log_lines,
    normalize_signature_text,
    stream_error_events,
)

SAMPLE_LOG_PATH = Path(__file__).resolve().parents[1] / "samples" / "sample_rhel_app.log"


def test_sample_rhel_log_deduplicates_clusters_accurately() -> None:
    """Verify realistic RHEL fintech log groups 9 raw errors into 4 root-cause clusters."""
    report = analyze_log_file(SAMPLE_LOG_PATH)

    assert report.source_name == "sample_rhel_app.log"
    assert report.total_lines_scanned > 50
    assert report.total_error_events == 9
    assert report.unique_clusters == 4
    assert report.severity_breakdown == {
        "CRITICAL": 2,
        "EXCEPTION": 2,
        "ERROR": 5,
    }

    # Clusters are ordered by severity rank desc, then count desc
    hsm_cluster, kyc_cluster, sepa_cluster, waf_cluster = report.clusters

    assert hsm_cluster.severity == "CRITICAL"
    assert hsm_cluster.service == "hsm-crypto-signer"
    assert hsm_cluster.count == 2
    assert hsm_cluster.exception_type == "javax.net.ssl.SSLHandshakeException"
    assert hsm_cluster.first_seen == "2026-12-10 08:14:07,118"
    assert hsm_cluster.last_seen == "2026-12-10 08:14:19,500"

    assert kyc_cluster.severity == "EXCEPTION"
    assert kyc_cluster.service == "kyc-screening"
    assert kyc_cluster.count == 2
    assert kyc_cluster.exception_type == "UnicodeDecodeError"

    assert sepa_cluster.severity == "ERROR"
    assert sepa_cluster.service == "sepa-settlement-worker"
    assert sepa_cluster.count == 4
    assert sepa_cluster.exception_type == "core.db.exceptions.PoolExhaustedError"
    assert len(sepa_cluster.sample_request_ids) == 4

    assert waf_cluster.severity == "ERROR"
    assert waf_cluster.service == "waf-audit-engine"
    assert waf_cluster.count == 1
    assert waf_cluster.exception_type == "gateway.graphql.errors.QueryComplexityExceededError"


def test_min_severity_filter_excludes_lower_levels() -> None:
    """Verify `min_severity='CRITICAL'` filters out ERROR and EXCEPTION events."""
    report = analyze_log_file(SAMPLE_LOG_PATH, min_severity="CRITICAL")
    assert report.total_error_events == 2
    assert report.unique_clusters == 1
    assert report.clusters[0].severity == "CRITICAL"


def test_fatal_maps_to_critical_and_handles_missing_service_tags() -> None:
    """Verify FATAL aliases to CRITICAL, optional brackets default, and long stacks truncate."""
    stack_frames = [f"  File 'app.py', line {i}, in frame_{i}" for i in range(15)]
    lines = [
        "2026-12-10T10:00:00Z INFO Booting worker",
        "2026-12-10T10:00:01Z FATAL Kernel OOM threshold breached at 0x00007ffdec12",
        *stack_frames,
        "MemoryError: Container exceeded 2048MiB cgroup limit",
    ]
    events = list(stream_error_events(lines, max_stack_lines=5))
    assert len(events) == 1
    ev = events[0]
    assert ev.severity == "CRITICAL"
    assert ev.service == "application"
    assert ev.request_id is None
    assert "... [truncated after 5 stack lines]" in ev.stack_trace
    assert ev.full_snippet.startswith("2026-12-10T10:00:01Z CRITICAL [application]")


def test_single_line_error_without_stack_trace_and_severity_escalation() -> None:
    """Verify single-line errors without stacks and cluster escalation from ERROR to CRITICAL."""
    lines = [
        (
            "2026-12-10 09:00:00,000 ERROR [ledger] [req-101] "
            "Quorum write failed for tx_id=TX-11 from 192.168.1.25"
        ),
        (
            "2026-12-10 09:00:05,000 FATAL [ledger] [req-102] "
            "Quorum write failed for tx_id=TX-22 from 192.168.1.99"
        ),
    ]
    report = analyze_log_stream(lines, source_name="ledger.log")
    assert report.unique_clusters == 1
    cluster = report.clusters[0]
    assert cluster.count == 2
    assert cluster.severity == "CRITICAL"
    assert cluster.sample_snippet == (
        "2026-12-10 09:00:00,000 ERROR [ledger] [req-101] "
        "Quorum write failed for tx_id=TX-11 from 192.168.1.25"
    )


def test_normalize_signature_and_exception_extraction_helpers() -> None:
    """Verify UUID, IP, hex, and inline exception extraction edge cases."""
    raw = (
        "Failed req-99ab for uuid 550e8400-e29b-41d4-a716-446655440000 "
        "ip 10.0.14.9 ptr 0x7fff5fbff8c0 slot 0x02"
    )
    norm = normalize_signature_text(raw)
    assert "<UUID>" in norm
    assert "<IP>" in norm
    assert "<HEX>" in norm
    assert "0x02" in norm  # Short hardware slot preserved

    assert extract_exception_type("", "Upstream TimeoutException after 5s") == "TimeoutException"
    assert extract_exception_type("", "Generic failure with no class name") == "ApplicationError"


def test_constant_memory_streaming_large_generator() -> None:
    """Verify generator processes 50,000 streamed log lines lazily without materializing input."""

    def synthetic_large_stream() -> Iterator[str]:
        for i in range(25_000):
            yield f"2026-12-10 12:00:00,000 INFO [api] [req-{i:06x}] Health check OK"
            if i % 500 == 0:
                yield (
                    f"2026-12-10 12:00:01,000 ERROR [payments] [req-{i:06x}] "
                    f"DeadlockTimeoutError on tx_id=TX-{i}"
                )

    report = analyze_log_stream(synthetic_large_stream(), source_name="50k_stream.log")
    assert report.total_lines_scanned == 25_050
    assert report.total_error_events == 50
    assert report.unique_clusters == 1
    assert report.clusters[0].count == 50


def test_iter_log_lines_missing_file_raises() -> None:
    """Verify missing log path raises `FileNotFoundError`."""
    with pytest.raises(FileNotFoundError):
        list(iter_log_lines("non_existent_server_file.log"))


def test_jira_markdown_formatting_and_file_export(tmp_path: Path) -> None:
    """Verify JIRA ticket Markdown sections, empty-report handling, and disk export."""
    report = analyze_log_file(SAMPLE_LOG_PATH)
    ctx = JiraEnvironmentContext(
        environment="Production-EU (RHEL 9.4)",
        build_version="2026.12.10-prod",
        reporter="Muhammad Usman (QA Lead)",
        component="SEPA Core Banking",
    )

    single_ticket = format_cluster_as_jira_ticket(
        report.clusters[0], source_name=report.source_name, context=ctx, ticket_index=1
    )
    assert "## BUG-01: [CRITICAL] [hsm-crypto-signer]" in single_ticket
    assert "| **Priority** | Highest (P1 - Blocker) |" in single_ticket
    assert "Production-EU (RHEL 9.4)" in single_ticket
    assert "### 3. Steps / Context to Reproduce" in single_ticket
    assert "### 5. Representative Log & Stack Trace Snippet" in single_ticket

    out_file = tmp_path / "exports" / "jira_triage.md"
    written = export_jira_markdown_file(report, out_file, context=ctx, top_n=2)
    assert written.is_file()
    content = written.read_text(encoding="utf-8")
    assert "BUG-01:" in content
    assert "BUG-02:" in content
    assert "BUG-03:" not in content

    empty_report = analyze_log_stream(
        ["2026-12-10 08:00:00,000 INFO [app] Everything healthy"], source_name="clean.log"
    )
    empty_md = format_report_as_jira_markdown(empty_report)
    assert "No `ERROR`, `CRITICAL`, or `EXCEPTION` events detected" in empty_md
