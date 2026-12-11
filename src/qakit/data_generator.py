"""Test Data, German-Locale Edge-Case, Fintech Record & Safe OWASP Payload Generator.

Generates deterministic, structured QA datasets (exportable to JSON and CSV) covering:
1. Boundary Value Analysis (BVA) & Equivalence Partitioning edge cases.
2. Unicode & German-locale (`de_DE`) localization edge cases (`ä, ö, ü, Ä, Ö, Ü, ß`, NFC/NFD,
   street addresses, compound surnames, RTL/zero-width markers).
3. Synthetic European Fintech / SEPA customer & transaction records with valid Mod-97
   German IBAN checksums (`DEkk ...`).
4. Safe, non-destructive OWASP Top-10 validation probes (SQLi boolean/syntax probes,
   inert XSS markers without external callbacks, relative path traversal probes,
   header/CRLF probes, and oversized boundary strings) designed strictly for authorized
   input-validation and WAF sanity testing.
"""

from __future__ import annotations

import csv
import io
import json
import random
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final, Literal

DatasetProfile = Literal["all", "fintech", "boundary", "german_locale", "owasp"]
ExportFormat = Literal["json", "csv"]

SUPPORTED_PROFILES: Final[tuple[DatasetProfile, ...]] = (
    "all",
    "fintech",
    "boundary",
    "german_locale",
    "owasp",
)

_GERMAN_FIRST_NAMES: Final[tuple[str, ...]] = (
    "Jürgen",
    "Bärbel",
    "Günther",
    "Käthe",
    "Sören",
    "Björn",
    "Franziska",
    "Maximilian",
    "René",
    "André",
    "Ümit",
    "Özgür",
)

_GERMAN_LAST_NAMES: Final[tuple[str, ...]] = (
    "Großmann-Müller",
    "Schäfer",
    "Köhlmeier",
    "Weißbach",
    "Böhm",
    "Übelhör",
    "Öztürk",
    "Straßburger",
    "Voß",
    "Lüdenscheid",
)

_GERMAN_CITIES: Final[tuple[tuple[str, str, str], ...]] = (
    ("60311", "Frankfurt am Main", "Große Gallusstraße"),
    ("80331", "München", "Schützenstraße"),
    ("10117", "Berlin", "Französische Straße"),
    ("50667", "Köln", "Brückenstraße"),
    ("40213", "Düsseldorf", "Königsallee"),
    ("70173", "Stuttgart", "Königstraße"),
)

_SEPA_PURPOSES: Final[tuple[str, ...]] = (
    "SEPA-Überweisung Gehaltsabrechnung März",
    "Rückerstattung Gebühren & Prämienausgleich",
    "Vermögensverwaltung Sparplan-Rate",
    "Rechnungsausgleich Prüfungsgebühr §14 UStG",
)


@dataclass(slots=True, frozen=True)
class TestCaseRecord:
    """Unified schema for generated QA test records across JSON and CSV exports."""

    record_id: str
    category: str
    subcategory: str
    field_target: str
    test_value: str
    expected_behavior: str
    customer_name: str
    iban: str
    amount_eur: str
    currency: str
    locale: str
    is_negative_case: bool
    notes: str

    def to_dict(self) -> dict[str, Any]:
        """Convert record to a plain JSON-serializable dictionary."""
        return asdict(self)


def generate_german_iban(bank_code: str, account_number: str) -> str:
    """Generate a syntactically & mathematically valid ISO 13616 Mod-97 German IBAN (`DEkk...`).

    German IBAN format: `DE` + 2 check digits + 8-digit BLZ + 10-digit account number (22 chars).
    """
    blz = f"{int(bank_code) % 100_000_000:08d}"
    acct = f"{int(account_number) % 10_000_000_000:010d}"
    bban = f"{blz}{acct}"
    # Move 'DE00' -> '131400' (D=13, E=14) to the end for ISO 7064 Mod-97-10 calculation
    numeric_repr = int(f"{bban}131400")
    check_digits = 98 - (numeric_repr % 97)
    return f"DE{check_digits:02d}{bban}"


def validate_iban_mod97(iban: str) -> bool:
    """Verify an IBAN checksum according to ISO 7064 Mod 97-10."""
    compact = iban.replace(" ", "").upper()
    if len(compact) < 15 or not compact[:2].isalpha() or not compact[2:4].isdigit():
        return False
    rearranged = compact[4:] + compact[:4]
    converted = "".join(
        str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged
    )
    return int(converted) % 97 == 1


def _build_fintech_records(rng: random.Random, count: int, start_idx: int) -> list[TestCaseRecord]:
    """Generate realistic German/SEPA positive & negative financial transaction records."""
    records: list[TestCaseRecord] = []
    bank_codes = ("50010517", "37040044", "70020270", "10070024")

    for offset in range(count):
        seq = start_idx + offset
        first = rng.choice(_GERMAN_FIRST_NAMES)
        last = rng.choice(_GERMAN_LAST_NAMES)
        plz, city, street = rng.choice(_GERMAN_CITIES)
        house_no = rng.randint(1, 180)
        full_name = f"{first} {last}"
        blz = rng.choice(bank_codes)
        acct = str(rng.randint(100_000_000, 9_999_999_999))
        valid_iban = generate_german_iban(blz, acct)
        purpose = rng.choice(_SEPA_PURPOSES)

        if offset % 4 == 3:
            # Deterministic corrupted Mod-97 checksum negative test case
            bad_check = "00" if valid_iban[2:4] != "00" else "01"
            corrupted_iban = f"DE{bad_check}{valid_iban[4:]}"
            amount = f"{rng.uniform(10.0, 4500.0):.2f}"
            records.append(
                TestCaseRecord(
                    record_id=f"QA-{seq:04d}",
                    category="fintech",
                    subcategory="sepa_invalid_iban_checksum",
                    field_target="beneficiary_iban",
                    test_value=corrupted_iban,
                    expected_behavior="HTTP 422 Unprocessable Entity (ISO 13616 Mod-97 mismatch)",
                    customer_name=full_name,
                    iban=corrupted_iban,
                    amount_eur=amount,
                    currency="EUR",
                    locale="de_DE",
                    is_negative_case=True,
                    notes=f"Address: {street} {house_no}, {plz} {city} | Invalid Mod-97 IBAN",
                )
            )
        else:
            amount = f"{rng.uniform(1.50, 49_999.99):.2f}"
            records.append(
                TestCaseRecord(
                    record_id=f"QA-{seq:04d}",
                    category="fintech",
                    subcategory="sepa_instant_valid_transfer",
                    field_target="payment_remittance",
                    test_value=purpose,
                    expected_behavior="HTTP 201 Created (SEPA pain.001 accepted)",
                    customer_name=full_name,
                    iban=valid_iban,
                    amount_eur=amount,
                    currency="EUR",
                    locale="de_DE",
                    is_negative_case=False,
                    notes=f"Address: {street} {house_no}, {plz} {city} | Valid Mod-97 German IBAN",
                )
            )
    return records


def _build_boundary_records(start_idx: int) -> list[TestCaseRecord]:
    """Curated catalogue of fintech & enterprise API Boundary Value Analysis (BVA) cases."""
    specs: tuple[tuple[str, str, str, str, str, bool, str], ...] = (
        (
            "empty_string",
            "customer_reference",
            "",
            "HTTP 400 Bad Request (required non-empty string)",
            "0.00",
            True,
            "Minimum length - 1 (0 chars)",
        ),
        (
            "single_char_min_boundary",
            "customer_reference",
            "A",
            "HTTP 200 OK (minimum allowed 1-char reference)",
            "0.01",
            False,
            "Exact lower length & 1-cent SEPA minimum transfer boundary",
        ),
        (
            "zero_amount_boundary",
            "amount_eur",
            "0.00",
            "HTTP 422 Unprocessable Entity (transfer amount must be >= 0.01 EUR)",
            "0.00",
            True,
            "Zero monetary amount boundary",
        ),
        (
            "negative_amount_boundary",
            "amount_eur",
            "-0.01",
            "HTTP 422 Unprocessable Entity (negative transfer rejected)",
            "-0.01",
            True,
            "Negative 1-cent monetary boundary",
        ),
        (
            "sepa_instant_max_limit",
            "amount_eur",
            "100000.00",
            "HTTP 201 Created (exact EPC SEPA Instant 100,000.00 EUR scheme ceiling)",
            "100000.00",
            False,
            "Exact upper SEPA Instant scheme boundary",
        ),
        (
            "sepa_instant_above_max_limit",
            "amount_eur",
            "100000.01",
            "HTTP 422 Unprocessable Entity (exceeds 100,000.00 EUR instant limit)",
            "100000.01",
            True,
            "Upper SEPA Instant boundary + 0.01 EUR",
        ),
        (
            "sub_cent_precision_overflow",
            "amount_eur",
            "49.999",
            "HTTP 422 Unprocessable Entity (>2 decimal places rejected, no silent rounding)",
            "49.999",
            True,
            "IEEE-754 float rounding vs strict Decimal(12,2) scale check",
        ),
        (
            "int32_max_overflow",
            "pagination_offset",
            "2147483648",
            "HTTP 400 Bad Request (INT32_MAX + 1 handled without integer overflow)",
            "10.00",
            True,
            "32-bit signed integer upper boundary + 1",
        ),
        (
            "whitespace_only_string",
            "beneficiary_name",
            "     \t  ",
            "HTTP 400 Bad Request (trimmed empty input rejected)",
            "15.00",
            True,
            "Whitespace-only string after trim()",
        ),
        (
            "sepa_remittance_140_exact",
            "remittance_info",
            "R" * 140,
            "HTTP 201 Created (exact ISO 20022 Unstructured Remittance 140-char max)",
            "250.00",
            False,
            "ISO 20022 pain.001 remittance max length = 140",
        ),
        (
            "sepa_remittance_141_overflow",
            "remittance_info",
            "R" * 141,
            "HTTP 422 Unprocessable Entity (exceeds ISO 20022 140-char remittance max)",
            "250.00",
            True,
            "ISO 20022 pain.001 remittance max length + 1 (141 chars)",
        ),
    )

    default_iban = generate_german_iban("50010517", "648489890")
    records: list[TestCaseRecord] = []
    for idx, (subcat, target, val, expected, amt, is_neg, note) in enumerate(
        specs, start=start_idx
    ):
        records.append(
            TestCaseRecord(
                record_id=f"QA-{idx:04d}",
                category="boundary",
                subcategory=subcat,
                field_target=target,
                test_value=val,
                expected_behavior=expected,
                customer_name="Maximilian Weißbach",
                iban=default_iban,
                amount_eur=amt,
                currency="EUR",
                locale="de_DE",
                is_negative_case=is_neg,
                notes=note,
            )
        )
    return records


def _build_german_locale_records(start_idx: int) -> list[TestCaseRecord]:
    """Curated Unicode & German (`de_DE`) localization edge cases (`ä, ö, ü, Ä, Ö, Ü, ß`)."""
    specs: tuple[tuple[str, str, str, str, bool, str], ...] = (
        (
            "german_lowercase_umlauts_eszett",
            "beneficiary_name",
            "Jürgen Großmann-Müller",
            "HTTP 200 OK (UTF-8 preserved lossless across DB, JSON & PDF receipts)",
            False,
            "Contains ü, ß, and compound hyphenated German surname",
        ),
        (
            "german_uppercase_eszett_iso_capitals",
            "beneficiary_name",
            "ÄGYPTEN ÖSTERREICH ÜBERWEISUNG GROẞHANDEL",
            "HTTP 200 OK (handles capital Ä, Ö, Ü, and ISO/DIN capital Eszett ẞ U+1E9E)",
            False,
            "Tests case-folding (`casefold()` vs `upper()`) with capital Eszett ẞ",
        ),
        (
            "german_pangram_all_diacritics",
            "remittance_info",
            "Zwölf Boxkämpfer jagen Viktor quer über den großen Sylter Deich (€ 1.234,56)",
            "HTTP 200 OK (preserves ä, ö, ü, ß and Euro symbol U+20AC)",
            False,
            "Classic German pangram containing every umlaut, ß, and Euro currency sign",
        ),
        (
            "unicode_nfd_decomposed_umlauts",
            "beneficiary_name",
            "Ju\u0308rgen Scha\u0308fer-O\u0308ztu\u0308rk",
            "HTTP 200 OK (server normalizes NFD combining diaeresis U+0308 to NFC)",
            False,
            "macOS/iOS NFD decomposed umlauts vs Linux/Windows NFC canonical equivalence",
        ),
        (
            "german_decimal_comma_format",
            "amount_input_raw",
            "1.250,75",
            "HTTP 400/422 on strict JSON API or parsed as 1250.75 in de_DE UI form",
            True,
            "German thousand-dot & decimal-comma locale parsing ambiguity check",
        ),
        (
            "german_street_address_abbreviations",
            "billing_address",
            "König-Heinrich-Straße 42a, Hinterhof 2. OG, 40213 Düsseldorf",
            "HTTP 200 OK (UTF-8 street address stored without Mojibake 'Ã¼' corruption)",
            False,
            "Detects Latin-1 / Windows-1252 vs UTF-8 double-encoding bugs",
        ),
        (
            "zero_width_and_bidi_override_spoof",
            "beneficiary_name",
            "Günther\u200b\u202eMüller",
            "HTTP 400 Bad Request (strips or rejects U+200B zero-width & U+202E RTL override)",
            True,
            "Unicode Trojan-Source / homograph spoofing control characters",
        ),
        (
            "four_byte_utf8_emoji_in_memo",
            "remittance_info",
            "Mietkaution München 🏦✅",
            "HTTP 200 OK or deterministic validation error (never MySQL utf8mb3 500 crash)",
            False,
            "4-byte UTF-8 supplementary plane codepoints alongside German umlaut",
        ),
    )

    default_iban = generate_german_iban("37040044", "532013000")
    records: list[TestCaseRecord] = []
    for idx, (subcat, target, val, expected, is_neg, note) in enumerate(specs, start=start_idx):
        records.append(
            TestCaseRecord(
                record_id=f"QA-{idx:04d}",
                category="german_locale",
                subcategory=subcat,
                field_target=target,
                test_value=val,
                expected_behavior=expected,
                customer_name="Bärbel Schäfer",
                iban=default_iban,
                amount_eur="125.50",
                currency="EUR",
                locale="de_DE",
                is_negative_case=is_neg,
                notes=note,
            )
        )
    return records


def _build_owasp_records(start_idx: int) -> list[TestCaseRecord]:
    """Safe, non-destructive OWASP Top-10 validation payloads for authorized QA sanity testing.

    All payloads avoid destructive DDL/DML (`DROP`, `DELETE`, `TRUNCATE`), avoid external
    network callbacks, and use inert markers (`data-qakit-probe`) to verify parameterized
    queries, context-aware output encoding, path canonicalization, and payload size limits.
    """
    specs: tuple[tuple[str, str, str, str, str], ...] = (
        (
            "sqli_boolean_tautology_probe",
            "search_query",
            "' OR '1'='1' -- qakit_sqli_probe",
            "HTTP 400/422 or literal zero-match search (no auth bypass, zero SQL error leakage)",
            "OWASP A03:2021 Injection — non-destructive boolean SQL tautology check",
        ),
        (
            "sqli_union_null_column_probe",
            "account_filter",
            "' UNION SELECT NULL, 'qakit_probe' -- ",
            "HTTP 400/422 or literal treatment via prepared statements (never HTTP 500)",
            "OWASP A03:2021 Injection — verifies parameterized query binding",
        ),
        (
            "xss_inert_script_tag_probe",
            "beneficiary_name",
            "<script>void('qakit-xss-probe')</script>",
            "HTML-encoded on output (`&lt;script&gt;`) or rejected at API schema boundary",
            "OWASP A03:2021 XSS — inert script tag without alert() popup or external src",
        ),
        (
            "xss_attribute_event_handler_probe",
            "remittance_info",
            '" autofocus onfocus="void(\'qakit-attr-probe\')" data-x="',
            "Attribute-escaped (`&quot;`) or rejected by strict input allowlist",
            "OWASP A03:2021 XSS — HTML attribute breakout probe",
        ),
        (
            "xss_svg_onload_inert_probe",
            "profile_display_name",
            "<svg onload=\"void('qakit-svg-probe')\"></svg>",
            "Sanitized by DOMPurify/CSP or rejected with HTTP 400",
            "OWASP A03:2021 XSS — inline SVG event-handler sanitization check",
        ),
        (
            "path_traversal_posix_dotdot_probe",
            "statement_filename",
            "../../../../etc/hostname",
            "HTTP 400/403 Forbidden (path canonicalized & confined to export directory)",
            "OWASP A01:2021 Broken Access Control — POSIX relative path traversal check",
        ),
        (
            "path_traversal_url_encoded_probe",
            "statement_filename",
            "..%2F..%2F..%2Fvar%2Flog%2Fmessages",
            "HTTP 400/403 Forbidden (decoded before path containment validation)",
            "OWASP A01:2021 Broken Access Control — URL-encoded traversal probe",
        ),
        (
            "crlf_header_injection_probe",
            "redirect_target",
            "/dashboard\r\nX-QAKit-Probe: injected",
            "HTTP 400 Bad Request (CR/LF control bytes rejected in header/redirect inputs)",
            "OWASP A03:2021 HTTP Response Splitting / CRLF header injection check",
        ),
        (
            "nosql_operator_injection_probe",
            "api_token_lookup",
            '{"$ne": null, "$comment": "qakit_nosql_probe"}',
            "HTTP 400/422 Schema Validation Error (strict scalar string type enforced)",
            "OWASP A03:2021 NoSQL operator object-injection sanity check",
        ),
        (
            "ssrf_loopback_metadata_probe",
            "webhook_callback_url",
            "http://169.254.169.254/latest/meta-data/",
            "HTTP 400/422 Rejected (RFC 1918 / link-local / cloud metadata IPs blocked)",
            "OWASP A10:2021 SSRF — cloud metadata link-local address allowlist check",
        ),
        (
            "oversized_payload_4kb_boundary",
            "remittance_info",
            "QAKIT_OVERSIZED_" + ("X" * 4080),
            "HTTP 413 Payload Too Large or HTTP 422 maxLength validation (no DoS/OOM)",
            "OWASP API4:2023 Unrestricted Resource Consumption — 4,096-byte field probe",
        ),
    )

    default_iban = generate_german_iban("70020270", "1234567890")
    records: list[TestCaseRecord] = []
    for idx, (subcat, target, val, expected, note) in enumerate(specs, start=start_idx):
        records.append(
            TestCaseRecord(
                record_id=f"QA-{idx:04d}",
                category="owasp",
                subcategory=subcat,
                field_target=target,
                test_value=val,
                expected_behavior=expected,
                customer_name="Sören Köhlmeier",
                iban=default_iban,
                amount_eur="10.00",
                currency="EUR",
                locale="de_DE",
                is_negative_case=True,
                notes=note,
            )
        )
    return records


def generate_dataset(
    profile: DatasetProfile = "all",
    fintech_count: int = 10,
    seed: int | None = 42,
) -> list[TestCaseRecord]:
    """Generate a structured list of `TestCaseRecord` items for the requested profile.

    Args:
        profile: One of `"all"`, `"fintech"`, `"boundary"`, `"german_locale"`, or `"owasp"`.
        fintech_count: Number of synthetic SEPA/fintech user records to include when
            `profile` is `"all"` or `"fintech"` (must be >= 1 when `"fintech"` is selected).
        seed: Optional PRNG seed (`42` by default) for reproducible CI & regression datasets.
    """
    if profile not in SUPPORTED_PROFILES:
        raise ValueError(
            f"Unsupported profile '{profile}'. Must be one of: {', '.join(SUPPORTED_PROFILES)}"
        )
    if fintech_count < 0 or (profile == "fintech" and fintech_count < 1):
        raise ValueError("fintech_count must be >= 1 for fintech generation.")

    rng = random.Random(seed)
    records: list[TestCaseRecord] = []
    next_id = 1

    if profile in ("all", "fintech") and fintech_count > 0:
        batch = _build_fintech_records(rng, count=fintech_count, start_idx=next_id)
        records.extend(batch)
        next_id += len(batch)

    if profile in ("all", "boundary"):
        batch = _build_boundary_records(start_idx=next_id)
        records.extend(batch)
        next_id += len(batch)

    if profile in ("all", "german_locale"):
        batch = _build_german_locale_records(start_idx=next_id)
        records.extend(batch)
        next_id += len(batch)

    if profile in ("all", "owasp"):
        batch = _build_owasp_records(start_idx=next_id)
        records.extend(batch)
        next_id += len(batch)

    return records


def serialize_records_to_json(records: list[TestCaseRecord], indent: int = 2) -> str:
    """Serialize generated records to UTF-8 JSON (preserving German umlauts unescaped)."""
    payload = {
        "generator": "QA-Kit Data & OWASP Payload Generator",
        "total_records": len(records),
        "records": [rec.to_dict() for rec in records],
    }
    return json.dumps(payload, ensure_ascii=False, indent=indent) + "\n"


def serialize_records_to_csv(records: list[TestCaseRecord]) -> str:
    """Serialize generated records to RFC 4180 CSV with clean LF line endings."""
    fieldnames = [
        "record_id",
        "category",
        "subcategory",
        "field_target",
        "test_value",
        "expected_behavior",
        "customer_name",
        "iban",
        "amount_eur",
        "currency",
        "locale",
        "is_negative_case",
        "notes",
    ]
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    for rec in records:
        writer.writerow(rec.to_dict())
    return buffer.getvalue()


def export_dataset_file(
    records: list[TestCaseRecord],
    output_path: str | Path,
    fmt: ExportFormat = "json",
) -> Path:
    """Export generated `TestCaseRecord` list to disk as UTF-8 JSON or CSV.

    For CSV exports, `utf-8-sig` (UTF-8 with BOM) is available if needed, while standard
    `utf-8` is written cleanly so API runners (Postman, Newman, Playwright, Pytest, k6)
    consume umlauts (`ä, ö, ü, ß`) without BOM artifacts.
    """
    if fmt not in ("json", "csv"):
        raise ValueError(f"Unsupported export format '{fmt}'. Expected 'json' or 'csv'.")

    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    content = (
        serialize_records_to_json(records)
        if fmt == "json"
        else serialize_records_to_csv(records)
    )
    destination.write_text(content, encoding="utf-8")
    return destination
