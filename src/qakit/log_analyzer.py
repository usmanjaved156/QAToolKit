"""Constant-memory streaming Server Log & Stack Trace Analyzer.

Parses multi-line Linux/RHEL/application `.log` files via generators so 100MB+ files
can be processed without loading the entire file into RAM. Extracts ERROR, CRITICAL,
FATAL, and EXCEPTION records, normalizes volatile identifiers (transaction IDs, request
IDs, IPs, customer IDs, hex addresses, UUIDs), and groups duplicate incidents with
accurate occurrence counts and first/last seen timestamps.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal

SeverityLevel = Literal["ERROR", "CRITICAL", "EXCEPTION"]

SEVERITY_RANK: Final[dict[str, int]] = {
    "CRITICAL": 3,
    "EXCEPTION": 2,
    "ERROR": 1,
}

# Matches standard Linux/Python/Java/Spring/systemd application log headers:
# Example: 2026-12-10 08:14:03,210 ERROR [sepa-settlement-worker] [req-88a014] Message...
# Also supports ISO-8601 timestamps with 'T', '.' or ',' fractional seconds, and timezone suffixes.
LOG_HEADER_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{3,6})?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<level>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL|EXCEPTION)\b"
    r"(?:\s+\[(?P<service>[^\]]+)\])?"
    r"(?:\s+\[(?P<request_id>[^\]]+)\])?"
    r"\s*(?P<message>.*)$"
)

TARGET_SEVERITIES: Final[frozenset[str]] = frozenset(
    {"ERROR", "CRITICAL", "FATAL", "EXCEPTION"}
)

# Ordered normalization patterns to mask volatile runtime tokens while keeping root cause intact
_VOLATILE_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    # UUIDs
    (
        re.compile(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
        ),
        "<UUID>",
    ),
    # Key-value dynamic IDs (tx_id, customer_id, req_id, iban_last4, batch_id)
    (
        re.compile(
            r"\b(tx_id|customer_id|req_id|request_id|correlation_id|session_id|iban_last4|batch_id)=([^\s,\)\]]+)"
        ),
        r"\1=<ID>",
    ),
    (
        re.compile(r"\[beneficiary='[^']*'\]"),
        "[beneficiary='<REDACTED>']",
    ),
    # Request tags like [req-88a014]
    (re.compile(r"\breq-[0-9a-fA-F]+\b"), "req-<ID>"),
    # IPv4 addresses (preserve port if not matched, mask host IP)
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<IP>"),
    # Memory / hex object addresses (4+ hex digits, preserves short hardware slots like 0x02)
    (re.compile(r"\b0x[0-9a-fA-F]{4,}\b"), "<HEX>"),
)

_EXCEPTION_LINE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^(?P<exc>[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Fault|Failure)):\s*(?P<detail>.+)$"
)


def _normalize_severity(raw_level: str) -> SeverityLevel | None:
    """Map raw log levels to canonical QA-Kit target severities."""
    upper = raw_level.upper()
    if upper not in TARGET_SEVERITIES:
        return None
    if upper == "FATAL":
        return "CRITICAL"
    if upper in ("CRITICAL", "EXCEPTION", "ERROR"):
        return upper  # type: ignore[return-value]
    return None


def normalize_signature_text(text: str) -> str:
    """Mask volatile tokens (IDs, UUIDs, IPs, beneficiaries) for deterministic error grouping."""
    normalized = text.strip()
    for pattern, replacement in _VOLATILE_PATTERNS:
        normalized = pattern.sub(replacement, normalized)
    return normalized


def extract_exception_type(stack_trace: str, fallback_message: str) -> str:
    """Extract the root exception class name from Python or Java stack traces."""
    caused_by: str | None = None
    detected: str | None = None

    for raw_line in stack_trace.splitlines():
        line = raw_line.strip()
        if line.startswith("Caused by:"):
            after = line.removeprefix("Caused by:").strip()
            caused_by = after.split(":", maxsplit=1)[0].strip()
            continue
        match = _EXCEPTION_LINE_PATTERN.match(line)
        if match:
            detected = match.group("exc")

    if caused_by:
        return caused_by
    if detected:
        return detected

    inline_match = re.search(
        r"\b([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Fault))\b", fallback_message
    )
    return inline_match.group(1) if inline_match else "ApplicationError"


@dataclass(slots=True, frozen=True)
class LogEvent:
    """Single parsed target log event (ERROR / CRITICAL / EXCEPTION) with attached stack trace."""

    line_number: int
    timestamp: str
    severity: SeverityLevel
    service: str
    request_id: str | None
    message: str
    stack_trace: str

    @property
    def exception_type(self) -> str:
        """Detected Python/JVM exception type or fallback category."""
        return extract_exception_type(self.stack_trace, self.message)

    @property
    def full_snippet(self) -> str:
        """Reconstructed log header + multiline stack trace."""
        req_part = f" [{self.request_id}]" if self.request_id else ""
        header = f"{self.timestamp} {self.severity} [{self.service}]{req_part} {self.message}"
        if self.stack_trace:
            return f"{header}\n{self.stack_trace}"
        return header


@dataclass(slots=True)
class ErrorCluster:
    """Deduplicated group of identical root-cause errors with frequency & time window."""

    fingerprint: str
    severity: SeverityLevel
    service: str
    exception_type: str
    normalized_message: str
    sample_message: str
    sample_stack_trace: str
    sample_snippet: str
    count: int = 0
    first_seen: str = ""
    last_seen: str = ""
    first_line: int = 0
    sample_request_ids: list[str] = field(default_factory=list)

    def record_occurrence(self, event: LogEvent, max_request_ids: int = 5) -> None:
        """Update occurrence metrics in O(1) space without storing duplicate raw events."""
        if self.count == 0:
            self.first_seen = event.timestamp
            self.first_line = event.line_number
        self.count += 1
        self.last_seen = event.timestamp
        if SEVERITY_RANK[event.severity] > SEVERITY_RANK[self.severity]:
            self.severity = event.severity
        if (
            event.request_id
            and event.request_id not in self.sample_request_ids
            and len(self.sample_request_ids) < max_request_ids
        ):
            self.sample_request_ids.append(event.request_id)


@dataclass(slots=True, frozen=True)
class LogAnalysisReport:
    """Complete summary produced after streaming a log file or line iterator."""

    source_name: str
    total_lines_scanned: int
    total_error_events: int
    unique_clusters: int
    severity_breakdown: dict[SeverityLevel, int]
    clusters: tuple[ErrorCluster, ...]


def iter_log_lines(
    log_path: str | Path,
    encoding: str = "utf-8",
) -> Iterator[str]:
    """Yield lines lazily from disk using replacement decoding for corrupt bytes."""
    path = Path(log_path)
    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {path}")
    with path.open("r", encoding=encoding, errors="replace") as handle:
        for line in handle:
            yield line.rstrip("\r\n")


def stream_error_events(
    lines: Iterable[str],
    min_severity: SeverityLevel = "ERROR",
    max_stack_lines: int = 60,
) -> Iterator[LogEvent]:
    """Stream `LogEvent` objects from an arbitrary line iterable in O(1) memory.

    Multiline stack traces (Python `Traceback ...`, Java `\tat ...`, `Caused by: ...`)
    are buffered only for the currently active target event and flushed immediately
    when the next timestamped log header arrives.
    """
    min_rank = SEVERITY_RANK[min_severity]

    active_header: dict[str, str | int | None] | None = None
    active_stack: list[str] = []

    def _build_event(
        header: dict[str, str | int | None], stack_lines: list[str]
    ) -> LogEvent:
        return LogEvent(
            line_number=int(header["line_number"]),  # type: ignore[arg-type]
            timestamp=str(header["timestamp"]),
            severity=header["severity"],  # type: ignore[arg-type]
            service=str(header["service"]),
            request_id=str(header["request_id"]) if header["request_id"] else None,
            message=str(header["message"]),
            stack_trace="\n".join(stack_lines).rstrip(),
        )

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")
        match = LOG_HEADER_PATTERN.match(line)

        if match:
            if active_header is not None:
                yield _build_event(active_header, active_stack)
                active_header = None
                active_stack = []

            canonical_severity = _normalize_severity(match.group("level"))
            if (
                canonical_severity is not None
                and SEVERITY_RANK[canonical_severity] >= min_rank
            ):
                active_header = {
                    "line_number": idx,
                    "timestamp": match.group("timestamp"),
                    "severity": canonical_severity,
                    "service": match.group("service") or "application",
                    "request_id": match.group("request_id"),
                    "message": match.group("message").strip(),
                }
        elif active_header is not None and line.strip():
            if len(active_stack) < max_stack_lines:
                active_stack.append(line)
            elif len(active_stack) == max_stack_lines:
                active_stack.append(f"... [truncated after {max_stack_lines} stack lines]")

    if active_header is not None:
        yield _build_event(active_header, active_stack)


def compute_cluster_fingerprint(event: LogEvent) -> tuple[str, str]:
    """Compute a deterministic 12-char SHA-256 fingerprint and normalized message."""
    norm_msg = normalize_signature_text(event.message)
    norm_stack = normalize_signature_text(event.stack_trace)
    raw_key = f"{event.service}|{event.exception_type}|{norm_msg}|{norm_stack}"
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:12]
    return digest, norm_msg


def analyze_log_stream(
    lines: Iterable[str],
    source_name: str = "stream.log",
    min_severity: SeverityLevel = "ERROR",
) -> LogAnalysisReport:
    """Analyze a stream of log lines in a single pass with constant memory per unique error."""
    total_lines = 0

    def _counting_lines(source: Iterable[str]) -> Iterator[str]:
        nonlocal total_lines
        for item in source:
            total_lines += 1
            yield item

    clusters_by_fp: dict[str, ErrorCluster] = {}
    severity_counts: dict[SeverityLevel, int] = {
        "CRITICAL": 0,
        "EXCEPTION": 0,
        "ERROR": 0,
    }
    total_events = 0

    for event in stream_error_events(
        _counting_lines(lines), min_severity=min_severity
    ):
        total_events += 1
        severity_counts[event.severity] += 1
        fp, norm_msg = compute_cluster_fingerprint(event)

        cluster = clusters_by_fp.get(fp)
        if cluster is None:
            cluster = ErrorCluster(
                fingerprint=fp,
                severity=event.severity,
                service=event.service,
                exception_type=event.exception_type,
                normalized_message=norm_msg,
                sample_message=event.message,
                sample_stack_trace=event.stack_trace,
                sample_snippet=event.full_snippet,
            )
            clusters_by_fp[fp] = cluster

        cluster.record_occurrence(event)

    sorted_clusters = tuple(
        sorted(
            clusters_by_fp.values(),
            key=lambda c: (-SEVERITY_RANK[c.severity], -c.count, c.first_line),
        )
    )

    return LogAnalysisReport(
        source_name=source_name,
        total_lines_scanned=total_lines,
        total_error_events=total_events,
        unique_clusters=len(sorted_clusters),
        severity_breakdown=severity_counts,
        clusters=sorted_clusters,
    )


def analyze_log_file(
    log_path: str | Path,
    min_severity: SeverityLevel = "ERROR",
    encoding: str = "utf-8",
) -> LogAnalysisReport:
    """Convenience entry point to stream-analyze a `.log` file from disk."""
    path = Path(log_path)
    return analyze_log_stream(
        lines=iter_log_lines(path, encoding=encoding),
        source_name=path.name,
        min_severity=min_severity,
    )
