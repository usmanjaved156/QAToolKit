"""Unit tests for `qakit.data_generator` (IBAN Mod-97, German locale, BVA & safe OWASP probes)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from qakit.data_generator import (
    export_dataset_file,
    generate_dataset,
    generate_german_iban,
    serialize_records_to_csv,
    serialize_records_to_json,
    validate_iban_mod97,
)


def test_german_iban_mod97_generation_and_validation() -> None:
    """Verify generated German IBANs are 22 chars and pass ISO 7064 Mod-97-10 validation."""
    iban = generate_german_iban("37040044", "532013000")
    assert iban == "DE89370400440532013000"
    assert len(iban) == 22
    assert validate_iban_mod97(iban) is True
    assert validate_iban_mod97("DE89 3704 0044 0532 0130 00") is True

    # Corrupted check digits and malformed IBANs must fail
    assert validate_iban_mod97("DE00370400440532013000") is False
    assert validate_iban_mod97("short") is False
    assert validate_iban_mod97("1234567890123456789012") is False


def test_generate_all_profile_is_deterministic_with_seed() -> None:
    """Verify `profile='all'` produces deterministic records across all 4 QA categories."""
    first_run = generate_dataset(profile="all", fintech_count=8, seed=101)
    second_run = generate_dataset(profile="all", fintech_count=8, seed=101)

    assert first_run == second_run
    categories = {rec.category for rec in first_run}
    assert categories == {"fintech", "boundary", "german_locale", "owasp"}
    # 8 fintech + 11 boundary + 8 german_locale + 11 owasp = 38 total records
    assert len(first_run) == 38
    assert first_run[0].record_id == "QA-0001"
    assert first_run[-1].record_id == "QA-0038"


def test_german_locale_contains_all_umlauts_and_eszett() -> None:
    """Verify German localization dataset exercises ä, ö, ü, Ä, Ö, Ü, ß, ẞ, and NFD."""
    records = generate_dataset(profile="german_locale")
    combined_values = " ".join(rec.test_value for rec in records)

    for required_char in ("ä", "ö", "ü", "Ä", "Ö", "Ü", "ß", "ẞ", "€"):
        assert required_char in combined_values, f"Missing German character: {required_char}"

    # Verify NFD combining diaeresis (U+0308) is explicitly included
    assert "\u0308" in combined_values


def test_fintech_profile_includes_valid_and_negative_mod97_cases() -> None:
    """Verify fintech batch includes both valid Mod-97 IBANs and negative checksum cases."""
    records = generate_dataset(profile="fintech", fintech_count=8, seed=7)
    assert len(records) == 8

    positive = [r for r in records if not r.is_negative_case]
    negative = [r for r in records if r.is_negative_case]
    assert len(positive) == 6
    assert len(negative) == 2

    for rec in positive:
        assert validate_iban_mod97(rec.iban) is True
    for rec in negative:
        assert validate_iban_mod97(rec.iban) is False


def test_owasp_payloads_are_non_destructive_and_cover_core_vectors() -> None:
    """Verify OWASP probes cover SQLi, XSS, path traversal, SSRF & oversized inputs safely."""
    records = generate_dataset(profile="owasp")
    subcats = {r.subcategory for r in records}

    assert "sqli_boolean_tautology_probe" in subcats
    assert "xss_inert_script_tag_probe" in subcats
    assert "path_traversal_posix_dotdot_probe" in subcats
    assert "oversized_payload_4kb_boundary" in subcats

    for rec in records:
        assert rec.is_negative_case is True
        upper_val = rec.test_value.upper()
        # Ensure zero destructive SQL DDL/DML commands exist in any payload
        assert "DROP TABLE" not in upper_val
        assert "TRUNCATE " not in upper_val
        assert "DELETE FROM" not in upper_val

    oversized = next(r for r in records if r.subcategory == "oversized_payload_4kb_boundary")
    assert len(oversized.test_value) == 4096


def test_json_and_csv_serialization_and_disk_export(tmp_path: Path) -> None:
    """Verify UTF-8 JSON and RFC 4180 CSV round-trip serialization preserves umlauts & CRLF."""
    records = generate_dataset(profile="all", fintech_count=4, seed=42)

    json_text = serialize_records_to_json(records)
    parsed_json = json.loads(json_text)
    assert parsed_json["total_records"] == len(records)
    assert any("Großmann-Müller" in r["test_value"] for r in parsed_json["records"])

    csv_text = serialize_records_to_csv(records)
    parsed_rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(parsed_rows) == len(records)
    assert parsed_rows[0]["record_id"] == "QA-0001"

    json_path = export_dataset_file(records, tmp_path / "out" / "qa_data.json", fmt="json")
    csv_path = export_dataset_file(records, tmp_path / "out" / "qa_data.csv", fmt="csv")
    assert json_path.is_file()
    assert csv_path.is_file()
    assert "Zwölf Boxkämpfer" in json_path.read_text(encoding="utf-8")
    assert "Zwölf Boxkämpfer" in csv_path.read_text(encoding="utf-8")


def test_invalid_profile_count_and_format_raise_value_error(tmp_path: Path) -> None:
    """Verify input validation errors on unsupported profile, negative count, or bad format."""
    with pytest.raises(ValueError, match="Unsupported profile"):
        generate_dataset(profile="unknown_profile")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="fintech_count"):
        generate_dataset(profile="fintech", fintech_count=0)

    with pytest.raises(ValueError, match="Unsupported export format"):
        export_dataset_file([], tmp_path / "bad.xml", fmt="xml")  # type: ignore[arg-type]
