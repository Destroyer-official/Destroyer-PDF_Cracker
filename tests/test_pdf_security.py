"""
Automated Test Suite for Destroyer PDF Security Suite
Verifies security auditing, entropy estimation, and AES-256 encryption.
"""

import os
import pypdf
import pytest
from pdf_auditor import PDFSecurityAuditor
from pdf_encryptor import PDFEncryptor, calculate_entropy


def test_password_entropy_calculation():
    # Weak short passwords
    entropy_weak, label_weak, _ = calculate_entropy("123456")
    assert entropy_weak < 40
    assert "Weak" in label_weak

    # Moderate passwords
    entropy_mod, label_mod, _ = calculate_entropy("Secret12")
    assert entropy_mod >= 40

    # Strong high-entropy passwords
    entropy_strong, label_strong, _ = calculate_entropy("C0mpl3x#P@ssw0rd!2027")
    assert entropy_strong >= 80
    assert "Strong" in label_strong


def test_pdf_security_auditor_encrypted_sample():
    # Audit existing sample encrypted_file.pdf
    sample_pdf = "encrypted_file.pdf"
    assert os.path.exists(sample_pdf), "encrypted_file.pdf should exist in workspace"

    auditor = PDFSecurityAuditor(sample_pdf, password="280194")
    report = auditor.audit()

    assert report.is_encrypted is True
    assert report.encryption_version == 4
    assert report.security_revision == 4
    assert "AES-128" in report.algorithm_name
    assert report.security_grade in ("A", "B", "C")
    assert "copy_extract" in report.permissions
    assert report.active_content["javascript_scripts"] == 0


def test_pdf_encryptor_and_auditor_roundtrip(tmp_path):
    # 1. Create a dummy unencrypted PDF using pypdf
    plain_pdf_path = str(tmp_path / "plain_doc.pdf")
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=200, height=200)
    with open(plain_pdf_path, "wb") as f:
        writer.write(f)

    # 2. Audit unencrypted PDF
    plain_auditor = PDFSecurityAuditor(plain_pdf_path)
    plain_report = plain_auditor.audit()
    assert plain_report.is_encrypted is False
    assert plain_report.security_grade in ("C", "D")

    # 3. Encrypt with AES-256 and restricted permissions
    hardened_pdf_path = str(tmp_path / "hardened_doc.pdf")
    encryptor = PDFEncryptor(
        input_pdf=plain_pdf_path,
        output_pdf=hardened_pdf_path,
        user_password="HardenedUser#2027!",
        owner_password="AdminMaster#2027!",
        allow_printing=False,
        allow_copying=False,
        allow_modifying=False,
        allow_annotations=True,
        allow_form_filling=True,
    )
    result = encryptor.encrypt()
    assert result["status"] == "success"
    assert os.path.exists(hardened_pdf_path)

    # 4. Audit newly encrypted PDF
    hardened_auditor = PDFSecurityAuditor(hardened_pdf_path, password="HardenedUser#2027!")
    hardened_report = hardened_auditor.audit()
    assert hardened_report.is_encrypted is True
    assert hardened_report.key_length_bits == 256
    assert hardened_report.security_grade == "A+"
    assert hardened_report.permissions["copy_extract"] is False
    assert hardened_report.permissions["print_high_res"] is False
    assert hardened_report.permissions["add_annotations"] is True


def test_owner_only_advisory_restriction_detection(tmp_path):
    # Create a PDF with an Owner Password and empty User Password
    doc_path = str(tmp_path / "owner_restricted.pdf")
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.encrypt(user_password="", owner_password="SecretAdminPass123!", algorithm="AES-256")
    with open(doc_path, "wb") as f:
        writer.write(f)

    # Audit the file
    auditor = PDFSecurityAuditor(doc_path)
    report = auditor.audit()

    assert report.is_encrypted is True
    assert report.advisory_only_restrictions is True
    assert any("Advisory Restriction Only" in r for r in report.cve_risk_factors)

