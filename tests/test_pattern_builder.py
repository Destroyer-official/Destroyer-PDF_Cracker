"""Tests for the explicit pattern composer (tokens, dates, expansion, bounds)."""

import datetime as dt

import pytest

from password_forge import DEFAULT_DATE_FORMATS
from pattern_builder import (
    PatternError,
    PatternOptions,
    estimate_templates,
    expand_templates,
    parse_date_like,
    parse_number_range,
    parts_to_template,
    token_lines,
    write_template_wordlist,
)
from smart_patterns import SmartProfile


def profile(**kwargs):
    return SmartProfile(**kwargs)


DOB = dt.date(1996, 5, 14)


def test_parse_date_like_accepts_every_common_layout():
    assert parse_date_like("14051996") == DOB
    assert parse_date_like("1996-05-14") == DOB
    assert parse_date_like("14-05-1996") == DOB
    assert parse_date_like("14/05/1996") == DOB
    assert parse_date_like("14.05.1996") == DOB
    assert parse_date_like("14 May 1996") == DOB
    assert parse_date_like("May 14, 1996") == DOB
    assert parse_date_like("140596") == DOB
    assert parse_date_like("19960514") == DOB


def test_parse_date_like_honours_explicit_order():
    assert parse_date_like("05/14/1996", order="mdy") == DOB
    assert parse_date_like("1996/05/14", order="ymd") == DOB


def test_parse_date_like_rejects_garbage():
    with pytest.raises(PatternError):
        parse_date_like("not-a-date")
    with pytest.raises(PatternError):
        parse_date_like("99/99/9999")


def test_parts_to_template_handles_tokens_and_literals():
    assert parts_to_template(["name", "dd", "_", "mm", "surname", "yyyy", "special"]) == (
        "{name}{dd}_{mm}{surname}{yyyy}{special}"
    )
    assert parts_to_template(["{name}", "-", "x"]) == "{name}-x"


def test_date_only_template_is_exact():
    options = PatternOptions(date_formats=["ddmmyyyy"])
    candidates = list(expand_templates(["{dd}{mm}{yyyy}"], profile(), [DOB], options))
    assert candidates == ["14051996"]


def test_whole_date_formats_expand():
    options = PatternOptions(date_formats=["ddmmyyyy", "dd-mm-yyyy", "yyyymmdd"])
    candidates = list(expand_templates(["{date}"], profile(), [DOB], options))
    assert candidates == ["14051996", "14-05-1996", "19960514"]


def test_default_date_template_uses_every_default_format():
    candidates = list(expand_templates(["{date}"], profile(), [DOB], PatternOptions()))
    assert len(candidates) == len(DEFAULT_DATE_FORMATS)
    assert "14051996" in candidates
    assert "14/05/1996" in candidates


def test_composite_template_with_literal_separator():
    options = PatternOptions(specials="!")
    candidates = list(expand_templates(
        ["{name}{dd}_{mm}{surname}{yyyy}{special}"],
        profile(names=["alex"], surnames=["mercer"]),
        [DOB],
        options,
    ))
    assert candidates == ["alex14_05mercer1996!"]


def test_separator_slot_expands_without_empty_separator_duplicates():
    options = PatternOptions(separators=["", "_", "-"])
    candidates = list(expand_templates(["{dd}{sep}{mm}"], profile(), [DOB], options))
    assert candidates == ["1405", "14_05", "14-05"]


def test_special_slot_expands_each_character():
    options = PatternOptions(specials="!#")
    candidates = list(expand_templates(["{dd}{special}"], profile(), [DOB], options))
    assert candidates == ["14!", "14#"]


def test_case_variants_flag():
    options = PatternOptions(case_variants=True)
    candidates = list(expand_templates(["{name}"], profile(names=["Alex"]), [DOB], options))
    assert "ALEX" in candidates
    assert "alex" in candidates
    assert "Alex" in candidates


def test_leet_modifier():
    candidates = list(expand_templates(["{name|leet}"], profile(names=["alex"]), [DOB], PatternOptions()))
    assert "alex" in candidates
    assert "413x" in candidates


def test_permute_emits_every_order():
    candidates = list(expand_templates(
        ["{name}{surname}"], profile(names=["alex"], surnames=["mercer"]), [DOB],
        PatternOptions(permute=True),
    ))
    assert candidates == ["alexmercer", "merceralex"]


def test_number_range_and_width_token():
    options = PatternOptions(number_range=(0, 2, None))
    assert list(expand_templates(["{n:4}"], profile(), [DOB], options)) == [
        "0000", "0001", "0002",
    ]


def test_pin_pool_is_streamed_and_bounded():
    options = PatternOptions(max_candidates=3)
    assert list(expand_templates(["{pin}"], profile(), [DOB], options)) == [
        "0000", "0001", "0002",
    ]


def test_max_candidates_bounds_output():
    options = PatternOptions(max_candidates=3, specials="!@#$")
    assert len(list(expand_templates(["{special}"], profile(), [DOB], options))) == 3


def test_literal_braces_are_escaped():
    assert list(expand_templates(["{{name}}"], profile(), [], PatternOptions())) == ["{name}"]


def test_missing_value_is_reported_and_skipped():
    warnings = []
    candidates = list(expand_templates(
        ["{name}{pet}"], profile(names=["alex"]), [DOB], PatternOptions(), warnings,
    ))
    assert candidates == []
    assert warnings and "{pet}" in warnings[0]


def test_date_token_without_date_is_reported():
    warnings = []
    assert list(expand_templates(["{dd}{mm}{yyyy}"], profile(), [], PatternOptions(), warnings)) == []
    assert warnings and "date" in warnings[0].lower()


def test_estimate_matches_expansion_for_small_space():
    options = PatternOptions(separators=["", "_"], specials="!")
    templates = ["{name}{sep}{surname}{dd}{special}"]
    data = profile(names=["alex"], surnames=["mercer"])
    estimated = estimate_templates(templates, data, [DOB], options)
    actual = len(list(expand_templates(templates, data, [DOB], options)))
    assert estimated == actual


def test_unknown_token_raises():
    with pytest.raises(PatternError):
        list(expand_templates(["{nope}"], profile(), [], PatternOptions()))


def test_write_template_wordlist(tmp_path):
    output = tmp_path / "dates.txt"
    stats = write_template_wordlist(
        ["{dd}{mm}{yyyy}"], profile(), [DOB],
        PatternOptions(date_formats=["ddmmyyyy"]), str(output),
    )
    assert stats["total_words"] == 1
    assert output.read_text(encoding="utf-8") == "14051996\n"


def test_parse_number_range():
    assert parse_number_range("0:9") == (0, 9, None)
    assert parse_number_range("10:99:3") == (10, 99, 3)
    with pytest.raises(PatternError):
        parse_number_range("9:0")


def test_token_registry_is_complete():
    lines = "\n".join(token_lines())
    for token in ("name", "surname", "dd", "mm", "yyyy", "sep", "special", "date"):
        assert "{" + token in lines
