"""Tests for filename / metadata auto-detection."""

import datetime as dt

from auto_detect import detect_from_path, detect_from_text


def test_detect_filename_names_identifier_and_date():
    detection = detect_from_text("John_Doe_PAN_ABCDE1234F_01011990.pdf")
    assert detection.names == ["John"]
    assert detection.surnames == ["Doe"]
    assert "ABCDE1234F" in detection.identifiers
    assert dt.date(1990, 1, 1) in detection.parsed_dates
    # The letters of the PAN must not leak in as a "name".
    assert "ABCDE" not in detection.tokens


def test_detect_government_document_filename():
    detection = detect_from_text(
        "UTIITSL_ePAN_A123456789_04082026_212546 (2)_090818.pdf"
    )
    assert "A123456789" in detection.identifiers
    assert dt.date(2026, 8, 4) in detection.parsed_dates
    assert not detection.names


def test_detect_email_and_phone():
    detection = detect_from_text("contact jane@example.com or 9876543210")
    assert "jane@example.com" in detection.emails
    assert "9876543210" in detection.phones


def test_detect_from_path_uses_metadata(tmp_path):
    from pypdf import PdfWriter

    path = tmp_path / "Jane_Smith_EPAN_14051996.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    writer.add_metadata({"/Author": "Jane Smith", "/Title": "e-PAN card"})
    with open(path, "wb") as handle:
        writer.write(handle)

    detection = detect_from_path(str(path))
    assert detection.names == ["Jane"]
    assert detection.surnames == ["Smith"]
    assert dt.date(1996, 5, 14) in detection.parsed_dates
    assert detection.metadata.get("author") == "Jane Smith"


def test_detect_from_path_survives_unreadable_pdf(tmp_path):
    path = tmp_path / "Jane_Smith_PAN_01011990.pdf"
    path.write_bytes(b"%PDF-1.4\nnot really a pdf\n")

    detection = detect_from_path(str(path))
    assert detection.names == ["Jane"]
    assert detection.surnames == ["Smith"]
    assert dt.date(1990, 1, 1) in detection.parsed_dates
    assert any("metadata" in note.lower() for note in detection.notes)
