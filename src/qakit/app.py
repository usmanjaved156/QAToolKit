"""Streamlit Visual Dashboard for QA-Kit (Daily QA Productivity Toolkit).

Wraps the exact core Python modules (`qakit.log_analyzer`, `qakit.jira_formatter`,
and `qakit.data_generator`) with zero duplicated business logic so non-technical testers,
QA leads, and technical recruiters can explore both workflows visually in seconds.
"""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from qakit import __version__
from qakit.data_generator import (
    DatasetProfile,
    generate_dataset,
    serialize_records_to_csv,
    serialize_records_to_json,
)
from qakit.jira_formatter import (
    JiraEnvironmentContext,
    format_cluster_as_jira_ticket,
    format_report_as_jira_markdown,
)
from qakit.log_analyzer import SeverityLevel, analyze_log_stream

SAMPLE_LOG_PATH = Path(__file__).resolve().parents[2] / "samples" / "sample_rhel_app.log"


def _apply_custom_theme() -> None:
    st.markdown(
        """
        <style>
        .block-container { padding-top: 1.5rem; padding-bottom: 2rem; max-width: 1280px; }
        div[data-testid="stMetric"] {
            background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
            border: 1px solid #334155;
            border-radius: 10px;
            padding: 14px 18px;
            color: #f8fafc;
        }
        div[data-testid="stMetricLabel"] p { color: #94a3b8 !important; font-weight: 600; }
        div[data-testid="stMetricValue"] { color: #38bdf8 !important; }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_log_analyzer_tab() -> None:
    st.subheader("1. Streaming Server Log & Stack Trace Analyzer -> JIRA Bug Ticket")
    st.caption(
        "Streams multi-line Linux/RHEL/JVM/Python logs, extracts ERROR/CRITICAL/EXCEPTION "
        "stack traces, clusters duplicate root causes, and generates copy-paste JIRA Markdown."
    )

    col_src, col_cfg1, col_cfg2, col_cfg3 = st.columns([2, 1, 1.4, 1.1])
    with col_src:
        source_mode = st.radio(
            "Log Input Source",
            options=["Built-in RHEL Fintech Sample Log", "Upload Custom .log File"],
            horizontal=True,
        )
    with col_cfg1:
        min_sev = st.selectbox(
            "Minimum Severity",
            options=["ERROR", "EXCEPTION", "CRITICAL"],
            index=0,
        )
    with col_cfg2:
        env_name = st.text_input("JIRA Environment", value="Production-EU / RHEL 9.4 (Frankfurt)")
    with col_cfg3:
        build_ver = st.text_input("Build / Release", value="2026.12.10-rc3")

    lines: list[str] = []
    source_name = "sample_rhel_app.log"

    if source_mode == "Built-in RHEL Fintech Sample Log":
        if SAMPLE_LOG_PATH.is_file():
            lines = SAMPLE_LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
        else:
            st.error(f"Sample log not found at {SAMPLE_LOG_PATH}")
            return
    else:
        uploaded = st.file_uploader(
            "Upload Linux / Application `.log` or `.txt` file", type=["log", "txt"]
        )
        if uploaded is None:
            st.info("Upload a `.log` file above or switch to the built-in RHEL Fintech Sample Log.")
            return
        source_name = uploaded.name
        lines = uploaded.getvalue().decode("utf-8", errors="replace").splitlines()

    sev_literal: SeverityLevel = min_sev  # type: ignore[assignment]
    report = analyze_log_stream(lines=lines, source_name=source_name, min_severity=sev_literal)

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Lines Streamed", f"{report.total_lines_scanned:,}")
    m2.metric("Total Target Errors", f"{report.total_error_events:,}")
    m3.metric("Unique Bug Clusters", f"{report.unique_clusters}")
    m4.metric("CRITICAL Incidents", f"{report.severity_breakdown['CRITICAL']}")
    m5.metric("Unhandled EXCEPTIONS", f"{report.severity_breakdown['EXCEPTION']}")

    if not report.clusters:
        st.success("Zero ERROR / CRITICAL / EXCEPTION stack traces found in this log stream.")
        return

    cluster_rows = [
        {
            "#": idx,
            "Fingerprint": c.fingerprint,
            "Severity": c.severity,
            "Service": c.service,
            "Exception Class": c.exception_type,
            "Occurrences": c.count,
            "First Seen": c.first_seen,
            "Last Seen": c.last_seen,
            "Sample Request IDs": ", ".join(c.sample_request_ids),
        }
        for idx, c in enumerate(report.clusters, start=1)
    ]
    st.markdown("#### Deduplicated Root-Cause Incident Clusters")
    st.dataframe(cluster_rows, use_container_width=True, hide_index=True)

    ctx = JiraEnvironmentContext(environment=env_name, build_version=build_ver)
    full_jira_md = format_report_as_jira_markdown(report=report, context=ctx)

    dl_col, sel_col = st.columns([1.2, 2.8])
    with dl_col:
        st.download_button(
            label="⬇ Download Full JIRA Bug Report (.md)",
            data=full_jira_md.encode("utf-8"),
            file_name=f"jira_triage_{Path(source_name).stem}.md",
            mime="text/markdown",
            type="primary",
            use_container_width=True,
        )
    with sel_col:
        options = [
            f"BUG-{i:02d} | [{c.severity}] {c.service} — {c.exception_type} (x{c.count})"
            for i, c in enumerate(report.clusters, start=1)
        ]
        chosen_label = st.selectbox("Inspect Individual Copy-Paste JIRA Ticket", options=options)

    chosen_idx = options.index(chosen_label)
    chosen_ticket_md = format_cluster_as_jira_ticket(
        report.clusters[chosen_idx],
        source_name=report.source_name,
        context=ctx,
        ticket_index=chosen_idx + 1,
    )

    preview_left, preview_right = st.columns(2)
    with preview_left:
        st.markdown("##### Raw Copy-Paste JIRA Markdown")
        st.code(chosen_ticket_md, language="markdown")
    with preview_right:
        st.markdown("##### Rendered JIRA Ticket Preview")
        with st.container(border=True):
            st.markdown(chosen_ticket_md)


def _render_data_generator_tab() -> None:
    st.subheader("2. Test Data, German-Locale (`ä, ö, ü, ß`) & Safe OWASP Payload Generator")
    st.caption(
        "Generates deterministic ISO 13616 Mod-97 German IBAN records, Boundary Value Analysis "
        "(BVA) cases, German localization edge cases, and non-destructive OWASP Top-10 probes."
    )

    c1, c2, c3 = st.columns([1.6, 1, 1])
    with c1:
        profile_choice = st.selectbox(
            "Dataset Profile",
            options=["all", "fintech", "boundary", "german_locale", "owasp"],
            index=0,
            format_func=lambda p: {
                "all": "All Suites Combined (Fintech + BVA + German Locale + Safe OWASP)",
                "fintech": "SEPA Fintech & ISO 13616 Mod-97 German IBAN Records",
                "boundary": "Boundary Value Analysis (Monetary, ISO 20022 & Integer Limits)",
                "german_locale": "German Localization & Unicode Edge Cases (ä, ö, ü, ß, ẞ, NFD)",
                "owasp": "Safe Non-Destructive OWASP Top-10 Validation Payloads",
            }[p],
        )
    with c2:
        fintech_rows = st.slider(
            "Synthetic Fintech Rows", min_value=4, max_value=100, value=10, step=2
        )
    with c3:
        seed_val = st.number_input(
            "Deterministic PRNG Seed", min_value=1, max_value=999999, value=42
        )

    prof_literal: DatasetProfile = profile_choice  # type: ignore[assignment]
    records = generate_dataset(
        profile=prof_literal, fintech_count=int(fintech_rows), seed=int(seed_val)
    )

    neg_count = sum(1 for r in records if r.is_negative_case)
    pos_count = len(records) - neg_count
    categories_present = len({r.category for r in records})

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Total Generated Records", f"{len(records)}")
    k2.metric("Positive / Valid Cases", f"{pos_count}")
    k3.metric("Negative / Security Probes", f"{neg_count}")
    k4.metric("Active Test Categories", f"{categories_present}")

    table_dicts = [rec.to_dict() for rec in records]
    st.dataframe(table_dicts, use_container_width=True, hide_index=True, height=400)

    json_bytes = serialize_records_to_json(records).encode("utf-8")
    csv_bytes = serialize_records_to_csv(records).encode("utf-8")

    b_json, b_csv = st.columns(2)
    with b_json:
        st.download_button(
            label=f"⬇ Export {len(records)} Records as UTF-8 JSON",
            data=json_bytes,
            file_name=f"qakit_{prof_literal}_dataset.json",
            mime="application/json",
            type="primary",
            use_container_width=True,
        )
    with b_csv:
        st.download_button(
            label=f"⬇ Export {len(records)} Records as RFC 4180 CSV",
            data=csv_bytes,
            file_name=f"qakit_{prof_literal}_dataset.csv",
            mime="text/csv",
            use_container_width=True,
        )


def main() -> None:
    st.set_page_config(
        page_title="QA-Kit • Daily QA Productivity Toolkit",
        page_icon="🛡️",
        layout="wide",
    )
    _apply_custom_theme()

    st.title(f"🛡️ QA-Kit v{__version__} — Daily QA & SDET Productivity Toolkit")
    st.markdown(
        "**Enterprise Fintech & Cybersecurity QA Workbench:** Constant-memory Linux/app log "
        "triage with instant **JIRA Bug Markdown** export + **German-Locale (`de_DE`), Mod-97 "
        "IBAN, Boundary & Safe OWASP** dataset generation."
    )

    tab_logs, tab_data = st.tabs(
        [
            "📋 Server Log & Stack Trace Analyzer (JIRA Exporter)",
            "🧪 Test Data, German-Locale & Safe OWASP Generator",
        ]
    )
    with tab_logs:
        _render_log_analyzer_tab()
    with tab_data:
        _render_data_generator_tab()


if __name__ == "__main__":
    main()
