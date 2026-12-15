"""Tests for v3.0 modules: PCFG, mangling, NIST strength, forensics, bridge, R6."""

import datetime as dt
import hashlib
import os

import pytest


# --------------------------------------------------------------------------- #
# PCFG engine
# --------------------------------------------------------------------------- #

def _pcfg():
    from pcfg_engine import train_pcfg

    return train_pcfg([
        "password", "password1", "password123", "Password2024",
        "alex1996", "alex2025", "qwerty", "letmein", "admin123", "secret!",
    ])


def test_pcfg_generates_in_probability_order_and_covers_training():
    from pcfg_engine import train_pcfg

    model = _pcfg()
    candidates = list(model.generate(max_candidates=200))
    assert candidates
    assert "password" in candidates
    assert "alex1996" in candidates
    # De-duplicated
    assert len(candidates) == len(set(candidates))
    assert model.estimate_space() >= len(candidates)


def test_pcfg_contains_fragment_and_knowledge():
    model = _pcfg()
    found = list(model.generate(max_candidates=50, contains=["1996"]))
    assert found and all("1996" in c for c in found)

    model.add_knowledge(["zebra2027"], boost=500)
    candidates = list(model.generate(max_candidates=20))
    assert "zebra2027" in candidates


def test_pcfg_segmentation_types():
    from pcfg_engine import segment_password

    kinds = [seg.kind for seg in segment_password("Monkey2026!")]
    assert kinds == ["L", "Y", "S"]
    kinds = [seg.kind for seg in segment_password("qwerty99")]
    assert kinds == ["K", "D"]


def test_pcfg_training_weighted_and_export(tmp_path):
    from pcfg_engine import train_pcfg

    model = train_pcfg(["10:password", "5:password1"], weighted=True)
    assert model.total == 15
    out = tmp_path / "ruleset"
    written = model.export_hashcat_ruleset(str(out))
    assert "Grammar/grammar.txt" in written
    grammar = (out / "Grammar" / "grammar.txt").read_text(encoding="utf-8")
    assert "C8A8" in grammar
    assert (out / "Alpha" / "8.txt").exists()


def test_pcfg_markov_generates_novel_bounded_candidates():
    model = _pcfg()
    model.markov_train(["password", "password1", "passw0rd", "pass1234"] * 20)
    candidates = list(model.generate_markov(10, seed=42, min_len=4, max_len=16))
    assert len(candidates) == 10
    assert all(4 <= len(c) <= 16 for c in candidates)


def test_pcfg_from_file_errors(tmp_path):
    from pcfg_engine import PCFGError, train_pcfg_from_file

    bad = tmp_path / "empty.txt"
    bad.write_text("\n\n", encoding="utf-8")
    with pytest.raises(PCFGError):
        train_pcfg_from_file(str(bad))


# --------------------------------------------------------------------------- #
# Mangling rules
# --------------------------------------------------------------------------- #

def test_mangling_core_operations():
    from mangling_engine import apply_rule

    assert apply_rule("alex", "c$2$0$2$6") == "Alex2026"
    assert apply_rule("Password", "l") == "password"
    assert apply_rule("alex", "sa4") == "4lex"
    assert apply_rule("alex", "se3") == "al3x"
    assert apply_rule("abc", "r") == "cba"
    assert apply_rule("abc", "d") == "abcabc"
    assert apply_rule("abc", "[") == "bc"
    assert apply_rule("abc", "x02") == "ab"
    assert apply_rule("abc", "^!") == "!abc"
    assert apply_rule("a", "[") is None


def test_mangling_unknown_operation_raises():
    from mangling_engine import ManglingError, parse_rule

    with pytest.raises(ManglingError):
        parse_rule("Z9")
    with pytest.raises(ManglingError):
        parse_rule("$")  # dangling append


def test_mangling_builtin_rulesets_are_valid_and_dynamic():
    from mangling_engine import apply_rules_stream, builtin_ruleset

    for name in ("best66-lite", "rockyou-lite", "years", "minimal"):
        rules = builtin_ruleset(name)
        out = list(apply_rules_stream(["alex"], rules, max_len=64))
        assert out and len(out) == len(set(out))
    year = dt.date.today().year
    encoded = "".join("$" + ch for ch in str(year + 2))
    assert encoded in "".join(builtin_ruleset("years"))
    # every built-in rule parses (no invalid multi-digit appends)
    for name in ("best66-lite", "rockyou-lite"):
        list(apply_rules_stream(["test"], builtin_ruleset(name)))


def test_mangling_parse_rules_text_skips_comments():
    from mangling_engine import parse_rules_text

    assert parse_rules_text("# comment\nc$1\n\nl\n") == ["c$1", "l"]


# --------------------------------------------------------------------------- #
# NIST strength (v2)
# --------------------------------------------------------------------------- #

def test_strength_blocklisted_password_scores_zero():
    from strength_v2 import assess_password

    result = assess_password("password")
    assert result.blocklisted
    assert result.score == 0
    assert not result.nist_compliant


def test_strength_strong_passphrase_scores_high_and_compliant():
    from strength_v2 import assess_password

    result = assess_password("correcthorsebatterystaple")
    assert result.score == 4
    assert result.nist_compliant
    assert result.guesses > 1e12


def test_strength_date_only_is_weak():
    from strength_v2 import assess_password

    result = assess_password("14051996")
    assert result.score <= 1
    assert any("date" in item.lower() for item in result.feedback)


def test_strength_breached_file_and_hibp_injected():
    from strength_v2 import assess_password, hibp_breach_count

    assert assess_password("hunter2-secret", breached_file=None).breached is None

    digest = hashlib.sha1("password".encode()).hexdigest().upper()
    count = hibp_breach_count("password", fetcher=lambda p: f"{digest[5:]}:3057839\nAAAA:1")
    assert count == 3057839
    count0 = hibp_breach_count("password", fetcher=lambda p: "AAAA:1")
    assert count0 == 0


def test_strength_projections_2030_are_faster_than_today():
    from strength_v2 import crack_time_years, project_rate

    today = crack_time_years(1e12, 1e10)
    future = crack_time_years(1e12, project_rate(1e10, 2030))
    assert future < today
    assert project_rate(100.0, 2030) > project_rate(100.0, 2027) > 100.0


# --------------------------------------------------------------------------- #
# Forensics + hashcat bridge + R5/R6 fast validator
# --------------------------------------------------------------------------- #

def _make_aes256_pdf(path, password="testpass123"):
    from pypdf import PdfWriter

    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    writer.encrypt(password, algorithm="AES-256")
    with open(path, "wb") as handle:
        writer.write(handle)
    return str(path)


def test_hashcat_bridge_r6_mode_and_format(tmp_path):
    from hashcat_bridge import extract_pdf_hash, recommend_mode, extract_encryption_fields

    pdf = _make_aes256_pdf(str(tmp_path / "r6.pdf"))
    mode, line, fields = extract_pdf_hash(pdf)
    assert mode == 10700
    assert fields["R"] == 6
    assert recommend_mode(fields) == 10700
    assert line.startswith("$pdf$5*6*256*")
    assert line.count("*") >= 12


def test_hashcat_bridge_r4_mode(tmp_path):
    from pypdf import PdfWriter

    from hashcat_bridge import extract_pdf_hash

    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    writer.encrypt("abc123", algorithm="AES-128")
    path = str(tmp_path / "r4.pdf")
    with open(path, "wb") as handle:
        writer.write(handle)
    mode, line, fields = extract_pdf_hash(path)
    assert mode == 10500
    assert line.startswith("$pdf$")


def test_forensics_encrypted_locked_and_unlocked(tmp_path):
    from pdf_forensics import analyze_pdf

    pdf = _make_aes256_pdf(str(tmp_path / "r6.pdf"))
    locked = analyze_pdf(pdf)
    assert locked.encrypted
    assert any(f.id == "CONTENT-LOCKED" for f in locked.findings)

    unlocked = analyze_pdf(pdf, password="testpass123")
    assert unlocked.page_count == 1
    assert not any(f.id == "CONTENT-LOCKED" for f in unlocked.findings)
    assert 0 <= unlocked.risk_score <= 100


def test_forensics_detects_javascript(tmp_path):
    from pypdf import PdfWriter
    from pypdf.generic import DictionaryObject, NameObject, TextStringObject

    from pdf_forensics import analyze_pdf

    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    # Attach a JavaScript action to the catalog /OpenAction.
    js = DictionaryObject()
    js.update({
        NameObject("/Type"): NameObject("/Action"),
        NameObject("/S"): NameObject("/JavaScript"),
        NameObject("/JS"): TextStringObject("app.alert('x')"),
    })
    root = writer._root_object
    root[NameObject("/OpenAction")] = writer._add_object(js)
    path = str(tmp_path / "js.pdf")
    with open(path, "wb") as handle:
        writer.write(handle)

    report = analyze_pdf(path)
    counts = report.active_content.get("counts", {})
    assert counts.get("/JavaScript", 0) + counts.get("/JS", 0) >= 1
    assert any(f.id.startswith("ACTIVE") for f in report.findings)


def test_auditor_encrypt_metadata_false_not_truthy_bug(tmp_path):
    from pypdf import PdfWriter

    from pdf_auditor import PDFSecurityAuditor

    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    try:
        writer.encrypt("abc12345", algorithm="AES-128", encrypt_metadata=False)
    except TypeError:
        pytest.skip("pypdf version lacks encrypt_metadata argument")
    path = str(tmp_path / "nometa.pdf")
    with open(path, "wb") as handle:
        writer.write(handle)
    report = PDFSecurityAuditor(path).audit()
    assert report.encrypt_metadata is False


def test_r6_fast_validator_and_recovery(tmp_path):
    from pdf_recover import RecoveryEngine, _make_fast_validator

    pdf = _make_aes256_pdf(str(tmp_path / "r6.pdf"))
    validator = _make_fast_validator(pdf)
    assert validator is not None
    assert validator.check_user("testpass123")
    assert not validator.check_user("wrong")

    engine = RecoveryEngine(pdf, checkpoint_path=None)
    result = engine.recover(iter(["wrong1", "testpass123"]), workers=1)
    assert result.password == "testpass123"
    assert result.attempts == 2


def test_dynamic_year_horizon():
    from password_forge import COMMON_SUFFIXES
    from smart_patterns import NUMBER_SUFFIXES, YEAR_END

    year = dt.date.today().year
    assert YEAR_END >= year + 4
    assert str(year + 3) in NUMBER_SUFFIXES
    assert str(year + 3) in COMMON_SUFFIXES


def test_version_is_3():
    import main as cli_main

    assert cli_main.VERSION.startswith("3.")
    assert os.path.exists("pcfg_engine.py")
