"""
Automated tests for the Password Forge engine and the recovery pipeline.
"""

import datetime

import pypdf
import pytest

from password_forge import (
    PasswordForge,
    identifiers_from_text,
    iter_dates,
    iter_mask,
    iter_numeric_range,
    mask_space,
    mutate_word,
)
from pdf_recover import RecoveryEngine, _make_fast_validator, inspect_encryption


def test_date_sweep_is_complete_and_ordered():
    start = datetime.date(1996, 5, 13)
    end = datetime.date(1996, 5, 15)
    candidates = list(iter_dates(start, end, ["ddmmyyyy"]))
    assert candidates == ["13051996", "14051996", "15051996"]


def test_date_alias_and_strftime_both_supported():
    day = datetime.date(1972, 2, 29)
    assert list(iter_dates(day, day, ["dd-mm-yyyy"])) == ["29-02-1972"]
    assert list(iter_dates(day, day, ["%Y%m%d"])) == ["19720229"]


def test_mask_expansion_and_space_count():
    assert mask_space("19?d?d") == 100
    first_five = list(iter_mask("19?d?d"))[:5]
    assert first_five == ["1900", "1901", "1902", "1903", "1904"]
    assert mask_space("?u?l?l?d") == 26 * 26 * 26 * 10
    assert list(iter_mask("A??B")) == ["A?B"]


def test_numeric_range_padding_and_affixes():
    assert list(iter_numeric_range(0, 3, width=4)) == ["0000", "0001", "0002", "0003"]
    assert list(iter_numeric_range(7, 8, prefix="A", suffix="!")) == ["A7!", "A8!"]


def test_word_mutations_cover_case_leet_and_suffixes():
    variants = set(mutate_word("pan", suffixes=("", "123", "2025")))
    assert {"pan", "PAN", "Pan", "p4n", "pan123", "PAN2025"} <= variants


def test_identifiers_from_filename():
    name = "UTIITSL_ePAN_A123456789_04082026_212546 (2)_090818.pdf"
    assert "A123456789" in identifiers_from_text(name)
    assert "ABCDE1234F" in identifiers_from_text("card ABCDE1234F.pdf")


def test_chain_deduplicates_sources():
    forge = PasswordForge()
    stream = forge.chain(iter(["a", "b"]), iter(["b", "c"]))
    assert list(stream) == ["a", "b", "c"]


def test_random_password_classes_and_length():
    password = PasswordForge.random_password(length=24)
    assert len(password) == 24
    assert any(c.islower() for c in password)
    assert any(c.isupper() for c in password)
    assert any(c.isdigit() for c in password)
    assert any(not c.isalnum() for c in password)
    assert len(set(password)) > 12


def test_passphrase_shape_and_entropy():
    phrase = PasswordForge.random_passphrase(words=4, add_number=False)
    assert len(phrase.split("-")) == 4
    assert PasswordForge.passphrase_entropy(6) > PasswordForge.passphrase_entropy(4)


def _make_encrypted_pdf(path, password):
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.encrypt(user_password=password, algorithm="AES-128")
    with open(path, "wb") as handle:
        writer.write(handle)


def test_encryption_inspection(tmp_path):
    pdf_path = str(tmp_path / "locked.pdf")
    _make_encrypted_pdf(pdf_path, "14051996")

    info = inspect_encryption(pdf_path)
    assert info.is_encrypted is True
    assert info.revision == 4
    assert "AES-128" in info.algorithm


def test_recovery_serial_finds_password_and_writes_output(tmp_path):
    pdf_path = str(tmp_path / "locked.pdf")
    output_path = str(tmp_path / "unlocked.pdf")
    _make_encrypted_pdf(pdf_path, "14051996")

    engine = RecoveryEngine(pdf_path)
    result = engine.recover(
        iter(["00000000", "11111111", "14051996"]),
        workers=1,
        output_path=output_path,
    )
    assert result.success
    assert result.password == "14051996"
    assert result.attempts == 3
    assert result.output_path == output_path
    assert pypdf.PdfReader(output_path).is_encrypted is False


def test_recovery_parallel_misses_report_failure(tmp_path):
    pdf_path = str(tmp_path / "locked.pdf")
    _make_encrypted_pdf(pdf_path, "14051996")

    engine = RecoveryEngine(pdf_path, chunk_size=2)
    result = engine.recover(iter(["aaaa", "bbbb", "cccc"]), workers=2)
    assert not result.success
    assert result.attempts == 3


def test_fast_validator_user_and_owner(tmp_path):
    pdf_path = str(tmp_path / "locked2.pdf")
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.encrypt(user_password="UserPw123", owner_password="OwnerPw456", algorithm="AES-128")
    with open(pdf_path, "wb") as handle:
        writer.write(handle)

    validator = _make_fast_validator(pdf_path)
    assert validator is not None
    assert validator.check_user("UserPw123") is True
    assert validator.check_user("OwnerPw456") is False
    assert validator.check_owner("OwnerPw456") is True
    assert validator.check_owner("OwnerPw457") is False
    assert validator.check_user("wrong") is False


def test_recovery_checkpoint_resume(tmp_path):
    pdf_path = str(tmp_path / "locked.pdf")
    checkpoint = str(tmp_path / "state.json")
    _make_encrypted_pdf(pdf_path, "14051996")

    forge = PasswordForge()
    candidates = forge.chain(
        iter_numeric_range(0, 4, width=8),
        iter(["14051996"]),
    )

    engine = RecoveryEngine(pdf_path, chunk_size=2, checkpoint_path=checkpoint,
                            signature="test-signature")
    result = engine.recover(candidates, workers=1, resume=False)
    assert result.success
    # Successful runs clean up their checkpoint
    import os
    assert not os.path.exists(checkpoint)
