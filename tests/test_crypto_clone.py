"""
Tests for the crypto-handler registry (crypto_handlers), the
structure-preserving decrypt path in pdf_recover.extract_decrypted,
and the algorithm gating / clone path in pdf_encryptor.

All fixtures are synthetic (no real personal data); passwords are
throwaway test values only.
"""

import pypdf
import pytest

from crypto_handlers import HANDLERS, describe_handler, handler_for
from pdf_encryptor import PDFEncryptor
from pdf_recover import extract_decrypted, inspect_encryption

PASSWORD = "testpass123"


def _write_pdf(path, algorithm=None, password=None, attachments=None):
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=200, height=200)
    for name, data in (attachments or {}).items():
        writer.add_attachment(name, data)
    if algorithm is not None:
        writer.encrypt(
            user_password=password or PASSWORD,
            owner_password=password or PASSWORD,
            algorithm=algorithm,
        )
    with open(path, "wb") as handle:
        writer.write(handle)
    return str(path)


def _attachment_names(pdf_path):
    reader = pypdf.PdfReader(pdf_path)
    if reader.is_encrypted:
        reader.decrypt(PASSWORD)
    try:
        attachments = reader.attachments
    except Exception:
        return set()
    try:
        return set(attachments.keys())
    except Exception:
        return set()


# -- crypto_handlers registry --------------------------------------------


def test_registry_known_specs():
    r6 = handler_for(5, 6)
    assert r6.hashcat_mode == 10700
    assert r6.quantum_resistant is True
    assert r6.deprecated is False
    assert r6.key_bits == 256
    assert r6.algorithm_label == "AES-256 (Revision 6 / ISO 32000-2)"

    r5 = handler_for(5, 5)
    assert r5.hashcat_mode == 10600
    assert r5.quantum_resistant is True
    assert r5.deprecated is False
    assert r5.algorithm_label == "AES-256 (Revision 5)"

    r2 = handler_for(1, 2)
    assert r2.hashcat_mode == 10400
    assert r2.deprecated is True
    assert r2.quantum_resistant is False
    assert r2.key_bits == 40
    assert r2.algorithm_label == "RC4 40-bit (Revision 2)"

    r3 = handler_for(2, 3)
    assert r3.hashcat_mode == 10500
    assert r3.deprecated is True
    assert r3.key_bits == 128
    assert r3.algorithm_label == "RC4 128-bit (Revision 3)"

    # Registry tuple covers exactly the five documented combinations.
    assert {(s.v, s.revision) for s in HANDLERS} == {
        (1, 2), (2, 3), (4, 4), (5, 5), (5, 6),
    }
    # Deprecated only for R<=4; quantum-resistant only for AES-256.
    for spec in HANDLERS:
        assert spec.deprecated is (spec.revision <= 4)
        assert spec.quantum_resistant is (spec.key_bits == 256)


def test_registry_v4_cfm_label_switch():
    aes = handler_for(4, 4, cfm="/AESV2")
    assert aes.algorithm_label == "AES-128 CBC (Revision 4)"
    assert aes.hashcat_mode == 10500
    assert aes.deprecated is True
    assert aes.quantum_resistant is False

    rc4 = handler_for(4, 4)
    assert rc4.algorithm_label == "RC4 128-bit (Revision 4)"
    assert rc4.hashcat_mode == 10500

    rc4_other = handler_for(4, 4, cfm="/V2")
    assert rc4_other.algorithm_label == "RC4 128-bit (Revision 4)"


def test_registry_future_handler_graceful():
    spec = handler_for(9, 9)
    assert spec.v == 9
    assert spec.revision == 9
    assert spec.name == "Unknown/Future handler"
    assert spec.hashcat_mode is None
    assert spec.note  # explains the fallback

    described = describe_handler(9, 9)
    assert described["name"] == "Unknown/Future handler"
    assert described["hashcat_mode"] is None
    assert described["v"] == 9

    known = describe_handler(5, 6)
    assert known["hashcat_mode"] == 10700
    assert known["quantum_resistant"] is True


# -- inspect_encryption labels (unchanged canonical strings) --------------


def test_inspect_encryption_labels_aes128(tmp_path):
    pdf_path = _write_pdf(tmp_path / "aes128.pdf", algorithm="AES-128")
    info = inspect_encryption(pdf_path)
    assert info.is_encrypted is True
    assert info.version == 4
    assert info.revision == 4
    assert info.algorithm == "AES-128 CBC (Revision 4)"


def test_inspect_encryption_labels_aes256(tmp_path):
    pdf_path = _write_pdf(tmp_path / "aes256.pdf", algorithm="AES-256")
    info = inspect_encryption(pdf_path)
    assert info.is_encrypted is True
    assert info.key_bits == 256
    assert info.algorithm == "AES-256 (Revision 6 / ISO 32000-2)"


def test_inspect_encryption_labels_rc4(tmp_path):
    pdf_path = _write_pdf(tmp_path / "rc4.pdf", algorithm="RC4-128")
    info = inspect_encryption(pdf_path)
    assert info.is_encrypted is True
    assert info.algorithm == "RC4 128-bit (Revision 3)"


# -- extract_decrypted structure preservation -----------------------------


def test_extract_decrypted_preserves_attachment(tmp_path):
    src = _write_pdf(
        tmp_path / "with_attachment.pdf",
        algorithm="AES-128",
        attachments={"note.txt": b"hello"},
    )
    out = str(tmp_path / "recovered.pdf")
    extract_decrypted(src, PASSWORD, out, preserve_structure=True)

    reader = pypdf.PdfReader(out)
    assert not reader.is_encrypted
    assert len(reader.pages) == 1
    if hasattr(reader, "attachments"):
        assert "note.txt" in _attachment_names(out)
        content = reader.attachments["note.txt"]
        # pypdf may return bytes or a list of bytes-like items.
        if isinstance(content, (bytes, bytearray)):
            assert bytes(content) == b"hello"
        else:
            joined = b"".join(bytes(c) for c in content)
            assert joined == b"hello"


def test_extract_decrypted_page_copy_still_readable(tmp_path):
    src = _write_pdf(
        tmp_path / "with_attachment2.pdf",
        algorithm="AES-128",
        attachments={"note.txt": b"hello"},
    )
    out = str(tmp_path / "recovered_plain.pdf")
    extract_decrypted(src, PASSWORD, out, preserve_structure=False)

    reader = pypdf.PdfReader(out)
    assert not reader.is_encrypted
    assert len(reader.pages) == 1


def test_extract_decrypted_default_preserves_and_wrong_password(tmp_path):
    src = _write_pdf(tmp_path / "default.pdf", algorithm="AES-128")
    out = str(tmp_path / "default_out.pdf")
    # Default argument must be the preserving path and succeed.
    extract_decrypted(src, PASSWORD, out)
    assert len(pypdf.PdfReader(out).pages) == 1

    with pytest.raises(ValueError):
        extract_decrypted(src, "wrong-password", str(tmp_path / "nope.pdf"))


# -- PDFEncryptor algorithm gating / clone path ---------------------------


def test_encryptor_legacy_requires_allow_legacy(tmp_path):
    plain = _write_pdf(tmp_path / "plain.pdf")
    out = str(tmp_path / "legacy.pdf")
    with pytest.raises(ValueError, match="allow_legacy"):
        PDFEncryptor(
            input_pdf=plain,
            output_pdf=out,
            user_password=PASSWORD,
            algorithm="AES-128",
        )


def test_encryptor_legacy_with_allow_legacy(tmp_path):
    plain = _write_pdf(tmp_path / "plain2.pdf")
    out = str(tmp_path / "legacy_out.pdf")
    encryptor = PDFEncryptor(
        input_pdf=plain,
        output_pdf=out,
        user_password=PASSWORD,
        algorithm="AES-128",
        allow_legacy=True,
    )
    try:
        result = encryptor.encrypt()
    except ValueError:
        pytest.skip("pypdf in this environment rejected the legacy algorithm")
    assert result["status"] == "success"
    assert result["algorithm"] == "AES-128"

    reader = pypdf.PdfReader(out)
    assert reader.is_encrypted
    assert reader.decrypt(PASSWORD)


def test_encryptor_default_aes256_still_works(tmp_path):
    plain = _write_pdf(
        tmp_path / "plain3.pdf", attachments={"note.txt": b"hello"}
    )
    out = str(tmp_path / "aes256_out.pdf")
    encryptor = PDFEncryptor(
        input_pdf=plain,
        output_pdf=out,
        user_password=PASSWORD,
    )
    result = encryptor.encrypt()
    assert result["status"] == "success"
    assert result["algorithm"] == "AES-256"

    reader = pypdf.PdfReader(out)
    assert reader.is_encrypted
    assert reader.decrypt(PASSWORD)
    assert len(reader.pages) == 1
    # preserve_structure=True (default): attachment survives the clone.
    if hasattr(reader, "attachments"):
        assert "note.txt" in _attachment_names(out)


def test_encryptor_unsupported_algorithm_rejected(tmp_path):
    plain = _write_pdf(tmp_path / "plain4.pdf")
    with pytest.raises(ValueError):
        PDFEncryptor(
            input_pdf=plain,
            output_pdf=str(tmp_path / "x.pdf"),
            user_password=PASSWORD,
            algorithm="ROT13-9000",
            allow_legacy=True,
        )
