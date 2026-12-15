"""
Tests for the smart pattern engine (smart_patterns.py).
Covers default zero-input generation, pattern selection, years 1400-2026,
month forms, composite orders, dedupe, length shaping and file output.
"""

import os

from smart_patterns import (
    PATTERN_GROUPS,
    PATTERN_NAMES,
    YEAR_END,
    YEAR_START,
    SmartProfile,
    SmartWordlist,
)


def _profile():
    return SmartProfile(
        names=["alex"],
        surnames=["mercer"],
        nicknames=["alex_m"],
        pet_names=["tommy"],
        family_names=["bharat"],
        emails=["alex@example.com"],
        phones=["9876543210"],
        company="UTIITSL",
        city="Mumbai",
        custom_tokens=["kqrpm4497j"],
    )


def test_pattern_registry_has_30plus_groups():
    assert len(PATTERN_GROUPS) >= 30
    assert len(PATTERN_NAMES) == len(PATTERN_GROUPS)
    for required in (
        "date_only", "name_only", "number_only", "date_name", "name_number",
        "date_name_number", "full_date", "pin", "phone", "email",
        "company_city", "family_pet", "reverse", "keyboard", "common",
        "case_leet", "date_special", "name_special",
    ):
        assert required in PATTERN_NAMES


def test_year_range_covers_1400_to_dynamic_horizon():
    # v3.0: YEAR_END is dynamic (current year + 4) so it never goes stale;
    # the range must still start at 1400 and include 2026 and today.
    import datetime as _dt

    assert YEAR_START == 1400
    assert YEAR_END >= 2026
    swl = SmartWordlist(SmartProfile(), groups=["date_only"], min_len=1)
    candidates = set(swl.iter_candidates())
    assert "1400" in candidates
    assert "2026" in candidates
    assert str(_dt.date.today().year) in candidates


def test_month_forms_numeric_short_full():
    swl = SmartWordlist(SmartProfile(), groups=["date_only"], min_len=1)
    candidates = set(swl.iter_candidates())
    for expected in ("1", "01", "12", "jan", "Jan", "JAN", "december", "December"):
        assert expected in candidates


def _take(swl, n=2000):
    out = []
    for cand in swl.iter_candidates():
        out.append(cand)
        if len(out) >= n:
            break
    return out


def test_composite_orders_present():
    swl = SmartWordlist(_profile(), groups=["date_name"], min_len=1)
    candidates = set(_take(swl, 20000))
    # Both orders appear early (years start at 1400), proving vice-versa composites.
    assert any("1400" in c and "alex" in c.lower() for c in candidates)
    assert any(c.lower().startswith("alex") and "1400" in c for c in candidates)
    hits = [
        c for c in candidates
        if "alex" in c.lower() and ("1400" in c or "00" in c)
    ]
    assert hits, "expected name+year composites in date_name group"


def test_name_only_includes_case_and_leet():
    swl = SmartWordlist(_profile(), groups=["name_only"], min_len=1)
    candidates = set(swl.iter_candidates())
    assert "alex" in candidates
    assert "ALEX" in candidates
    assert "Alex" in candidates
    assert any("413x" in c or "4@13x" in c or c.startswith("4") for c in candidates)


def test_pin_group():
    swl = SmartWordlist(SmartProfile(), groups=["pin"], min_len=1)
    first = _take(swl, 3)
    assert first == ["0000", "0001", "0002"]


def test_phone_and_email_groups():
    swl = SmartWordlist(_profile(), groups=["phone", "email"], min_len=1)
    candidates = set(swl.iter_candidates())
    assert "9876543210" in candidates
    assert "alex@example.com" in candidates
    assert "alex" in candidates


def test_dedupe_and_length_shaping():
    swl = SmartWordlist(_profile(), groups=["name_only", "case_leet"], min_len=4, max_len=64)
    candidates = list(swl.iter_candidates())
    assert len(candidates) == len(set(candidates))
    assert all(4 <= len(c) <= 64 for c in candidates)


def test_group_selection_and_unknown_group():
    swl = SmartWordlist(_profile(), groups=["common"], min_len=1)
    candidates = set(swl.iter_candidates())
    assert "password" in candidates
    try:
        SmartWordlist(_profile(), groups=["does_not_exist"])
    except ValueError as exc:
        assert "does_not_exist" in str(exc)
    else:
        raise AssertionError("expected ValueError for unknown pattern group")


def test_max_candidates_bounds_generation():
    swl = SmartWordlist(_profile(), groups=["name_only", "common"], min_len=1, max_candidates=5)
    candidates = list(swl.iter_candidates())
    assert len(candidates) == 5


def test_zero_input_defaults_generate():
    """With an empty profile the engine must still produce candidates."""
    swl = SmartWordlist(SmartProfile(), groups=["date_only", "number_only", "common"], min_len=1)
    candidates = _take(swl, 500)
    assert len(candidates) >= 500
    assert "2026" in candidates or "1400" in candidates


def test_write_to_file(tmp_path):
    output = str(tmp_path / "smart.txt")
    swl = SmartWordlist(_profile(), groups=["name_only", "pin"], min_len=1, max_len=10)
    stats = swl.write_to_file(output)
    assert stats["total_words"] > 0
    assert os.path.exists(output)
    with open(output, encoding="utf-8") as handle:
        lines = [line.rstrip("\n") for line in handle]
    assert len(lines) == stats["total_words"]
    assert "alex" in lines


def test_custom_tokens_and_family_pet():
    swl = SmartWordlist(_profile(), groups=["custom", "family_pet"], min_len=1)
    candidates = set(_take(swl, 5000))
    assert "kqrpm4497j" in candidates
    assert any("tommy" in c.lower() for c in candidates)
    assert any("bharat" in c.lower() for c in candidates)
