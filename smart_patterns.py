"""
Destroyer PDF Security Suite - Smart Pattern Engine
Generates 40+ targeted password patterns by default with zero required input.
Covers: years 1400-(current+4), months (numeric / short / full), days,
names (surname, firstname, nickname, pet, family), special characters,
number patterns, leetspeak, case variations, and every composite order
(date+name+sep+number, name+date+number, number+date+name, etc.).
Designed to be drop-in: run with defaults and it builds every plausible
combination; use --pattern/--no-* to enable or disable groups.
"""

from __future__ import annotations

import datetime as _dt
import itertools
import math
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

YEAR_START = 1400
# Dynamic horizon (v3.0): never hardcode an end year again — the vendored
# destroyer.config already used current_year+5. 2030-safe by construction.
YEAR_END = _dt.date.today().year + 4

SPECIAL_CHARS = "!@#$%^&*()-_=+[]{}|;:,.<>?/~`"
SEPARATORS = "-_@. "
NUMBER_SUFFIXES = ("", "1", "12", "123", "1234", "12345", "007", "01") + tuple(
    str(_y) for _y in range(_dt.date.today().year - 2, YEAR_END + 1)
)

MONTHS_FULL: Tuple[str, ...] = (
    "january", "february", "march", "april", "may", "june",
    "july", "august", "september", "october", "november", "december",
)
MONTHS_SHORT: Tuple[str, ...] = (
    "jan", "feb", "mar", "apr", "may", "jun",
    "jul", "aug", "sep", "oct", "nov", "dec",
)

CASE_FUNCS: Tuple[Callable[[str], str], ...] = (
    str.lower,
    str.upper,
    str.capitalize,
    lambda s: s.title(),
)

LEET_MAP: Dict[str, str] = {
    "a": "4@",
    "e": "3",
    "i": "1!",
    "o": "0",
    "s": "5$",
    "t": "7",
    "g": "9",
    "b": "8",
    "l": "1",
}

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _dedupe(it: Iterable[str]) -> Iterator[str]:
    seen: Set[str] = set()
    for item in it:
        if item and item not in seen:
            seen.add(item)
            yield item


def _cases(token: str) -> Iterator[str]:
    seen: Set[str] = set()
    for func in CASE_FUNCS:
        variant = func(token)
        if variant not in seen:
            seen.add(variant)
            yield variant


def _leet_variants(token: str) -> Iterator[str]:
    """Yield the token plus common leet mutations (one change per variant)."""
    seen: Set[str] = set()
    for variant in _cases(token):
        if variant not in seen:
            seen.add(variant)
            yield variant
    lowered = token.lower()
    # Full leet conversion
    full = "".join(LEET_MAP.get(c, c)[0] if c in LEET_MAP else c for c in lowered)
    if full != lowered and full not in seen:
        seen.add(full)
        yield full
    # Single-position substitutions
    for idx, char in enumerate(lowered):
        repls = LEET_MAP.get(char)
        if not repls:
            continue
        for repl in repls:
            variant = lowered[:idx] + repl + lowered[idx + 1:]
            if variant not in seen:
                seen.add(variant)
                yield variant


def _years(start: int = YEAR_START, end: int = YEAR_END) -> Iterator[str]:
    for y in range(start, end + 1):
        yield str(y)
        yield str(y)[-2:]  # short year


def _months() -> Iterator[str]:
    for m in MONTHS_FULL:
        yield m
        yield m.capitalize()
        yield m.upper()
    for m in MONTHS_SHORT:
        yield m
        yield m.capitalize()
        yield m.upper()
    for i in range(1, 13):
        yield str(i)
        yield f"{i:02d}"


def _days() -> Iterator[str]:
    for d in range(1, 32):
        yield str(d)
        yield f"{d:02d}"


def _separators() -> Iterator[str]:
    for sep in SEPARATORS:
        yield sep
    yield ""  # no separator


def _numbers(limit: int = 9999, width: Optional[int] = None) -> Iterator[str]:
    for n in range(0, limit + 1):
        text = str(n).zfill(width) if width else str(n)
        yield text


def _suffixes() -> Iterator[str]:
    for suf in NUMBER_SUFFIXES:
        yield suf


@dataclass
class SmartProfile:
    """User-supplied identity data. All fields optional; defaults generate anyway."""
    names: List[str] = field(default_factory=list)
    surnames: List[str] = field(default_factory=list)
    nicknames: List[str] = field(default_factory=list)
    pet_names: List[str] = field(default_factory=list)
    family_names: List[str] = field(default_factory=list)
    emails: List[str] = field(default_factory=list)
    phones: List[str] = field(default_factory=list)
    company: Optional[str] = None
    city: Optional[str] = None
    custom_tokens: List[str] = field(default_factory=list)
    identifiers: List[str] = field(default_factory=list)

    def all_name_tokens(self) -> List[str]:
        tokens: List[str] = []
        tokens.extend(self.names)
        tokens.extend(self.surnames)
        tokens.extend(self.nicknames)
        tokens.extend(self.pet_names)
        tokens.extend(self.family_names)
        if self.company:
            tokens.append(self.company)
        if self.city:
            tokens.append(self.city)
        for email in self.emails:
            local = email.split("@")[0] if "@" in email else email
            tokens.append(local)
        for phone in self.phones:
            digits = re.sub(r"\D", "", phone)
            if digits:
                tokens.append(digits)
                if len(digits) >= 4:
                    tokens.append(digits[-4:])
                if len(digits) >= 10:
                    tokens.append(digits[-10:])
        tokens.extend(self.custom_tokens)
        # Dedupe case-insensitively but keep original casing too
        seen: Set[str] = set()
        clean: List[str] = []
        for token in tokens:
            if not token:
                continue
            key = token.lower()
            if key not in seen:
                seen.add(key)
                clean.append(token)
        return clean


# --------------------------------------------------------------------------- #
# Pattern groups (each returns an iterator of candidate strings)
# --------------------------------------------------------------------------- #

class PatternGroup:
    """A named, toggleable group of password patterns."""

    def __init__(
        self,
        name: str,
        generator: Callable[[SmartProfile], Iterator[str]],
        estimate: Callable[[SmartProfile], int],
        description: str = "",
    ):
        self.name = name
        self.generator = generator
        self.estimate = estimate
        self.description = description


# -- Atomic sources ----------------------------------------------------------

def _name_variants(profile: SmartProfile) -> Iterator[str]:
    for token in profile.all_name_tokens():
        yield from _leet_variants(token)


def _date_components(profile: SmartProfile) -> Iterator[str]:
    yield from _years()
    yield from _months()
    yield from _days()


def _special_char_variants(profile: SmartProfile) -> Iterator[str]:
    for ch in SPECIAL_CHARS:
        yield ch


def _number_variants(profile: SmartProfile) -> Iterator[str]:
    yield from _numbers(9999)
    yield from _suffixes()


# -- Composite builders ------------------------------------------------------

def _combine(
    parts_a: Iterator[str],
    parts_b: Iterator[str],
    separators: Iterator[str] = None,
    reverse: bool = True,
) -> Iterator[str]:
    seps = separators or _separators()
    list_b = list(parts_b)
    for a in parts_a:
        for b in list_b:
            for sep in seps:
                yield f"{a}{sep}{b}"
                if reverse:
                    yield f"{b}{sep}{a}"


def _triple(
    a: Iterator[str],
    b: Iterator[str],
    c: Iterator[str],
) -> Iterator[str]:
    list_a = list(a)
    list_b = list(b)
    list_c = list(c)
    orders = [
        (0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0),
    ]
    for order in orders:
        for x in list_a if order[0] == 0 else list_b if order[0] == 1 else list_c:
            for y in list_a if order[1] == 0 else list_b if order[1] == 1 else list_c:
                for z in list_a if order[2] == 0 else list_b if order[2] == 1 else list_c:
                    for sep1 in _separators():
                        for sep2 in _separators():
                            yield f"{x}{sep1}{y}{sep2}{z}"


# -- Pattern group definitions ----------------------------------------------

def _grp_date_only(profile: SmartProfile) -> Iterator[str]:
    yield from _date_components(profile)


def _grp_name_only(profile: SmartProfile) -> Iterator[str]:
    yield from _name_variants(profile)


def _grp_number_only(profile: SmartProfile) -> Iterator[str]:
    yield from _number_variants(profile)


def _grp_date_name(profile: SmartProfile) -> Iterator[str]:
    yield from _combine(_date_components(profile), _name_variants(profile))


def _grp_name_date(profile: SmartProfile) -> Iterator[str]:
    # date_name covers both orders via reverse=True; kept explicit for clarity
    yield from _combine(_name_variants(profile), _date_components(profile))


def _grp_date_number(profile: SmartProfile) -> Iterator[str]:
    yield from _combine(_date_components(profile), _number_variants(profile))


def _grp_number_date(profile: SmartProfile) -> Iterator[str]:
    yield from _combine(_number_variants(profile), _date_components(profile))


def _grp_name_number(profile: SmartProfile) -> Iterator[str]:
    yield from _combine(_name_variants(profile), _number_variants(profile))


def _grp_number_name(profile: SmartProfile) -> Iterator[str]:
    yield from _combine(_number_variants(profile), _name_variants(profile))


def _grp_date_name_number(profile: SmartProfile) -> Iterator[str]:
    yield from _triple(
        _date_components(profile), _name_variants(profile), _number_variants(profile),
    )


def _grp_name_date_number(profile: SmartProfile) -> Iterator[str]:
    yield from _triple(
        _name_variants(profile), _date_components(profile), _number_variants(profile),
    )


def _grp_number_date_name(profile: SmartProfile) -> Iterator[str]:
    yield from _triple(
        _number_variants(profile), _date_components(profile), _name_variants(profile),
    )


def _grp_date_special(profile: SmartProfile) -> Iterator[str]:
    yield from _combine(_date_components(profile), _special_char_variants(profile))


def _grp_name_special(profile: SmartProfile) -> Iterator[str]:
    yield from _combine(_name_variants(profile), _special_char_variants(profile))


def _grp_number_special(profile: SmartProfile) -> Iterator[str]:
    yield from _combine(_number_variants(profile), _special_char_variants(profile))


def _grp_special_date_name(profile: SmartProfile) -> Iterator[str]:
    yield from _triple(
        _special_char_variants(profile), _date_components(profile), _name_variants(profile),
    )


def _grp_full_date(profile: SmartProfile) -> Iterator[str]:
    """Complete date strings like 14051996, 14-05-1996, 14/05/1996, 14 May 1996."""
    for y in range(YEAR_START, YEAR_END + 1):
        y_str = str(y)
        yy = y_str[-2:]
        for m_idx in range(1, 13):
            m_str = str(m_idx)
            m_zero = f"{m_idx:02d}"
            m_full = MONTHS_FULL[m_idx - 1]
            m_short = MONTHS_SHORT[m_idx - 1]
            for d in range(1, 32):
                d_str = str(d)
                d_zero = f"{d:02d}"
                combos = [
                    f"{d_zero}{m_zero}{y_str}",
                    f"{d_zero}{m_zero}{yy}",
                    f"{d_str}{m_str}{y_str}",
                    f"{d_str}{m_str}{yy}",
                    f"{y_str}{m_zero}{d_zero}",
                    f"{yy}{m_zero}{d_zero}",
                    f"{m_zero}{d_zero}{y_str}",
                    f"{m_zero}{d_zero}{yy}",
                    f"{d_zero}-{m_zero}-{y_str}",
                    f"{d_zero}-{m_zero}-{yy}",
                    f"{d_zero}/{m_zero}/{y_str}",
                    f"{d_zero}/{m_zero}/{yy}",
                    f"{d_zero}.{m_zero}.{y_str}",
                    f"{d_zero}.{m_zero}.{yy}",
                    f"{d_zero} {m_full} {y_str}",
                    f"{d_zero} {m_short} {y_str}",
                    f"{m_full} {d_zero}, {y_str}",
                    f"{m_short} {d_zero}, {y_str}",
                    f"{y_str}-{m_zero}-{d_zero}",
                    f"{y_str}/{m_zero}/{d_zero}",
                    f"{y_str}.{m_zero}.{d_zero}",
                ]
                for combo in combos:
                    yield combo


def _grp_pin(profile: SmartProfile) -> Iterator[str]:
    for n in range(0, 10000):
        yield f"{n:04d}"
    for n in range(0, 1000000):
        yield f"{n:06d}"


def _grp_phone(profile: SmartProfile) -> Iterator[str]:
    for phone in profile.phones:
        digits = re.sub(r"\D", "", phone)
        if not digits:
            continue
        yield digits
        if len(digits) >= 4:
            yield digits[-4:]
        if len(digits) >= 7:
            yield digits[-7:]
        if len(digits) >= 10:
            yield digits[-10:]


def _grp_email(profile: SmartProfile) -> Iterator[str]:
    for email in profile.emails:
        yield email
        if "@" in email:
            yield email.split("@")[0]


def _grp_company_city(profile: SmartProfile) -> Iterator[str]:
    for token in (profile.company, profile.city):
        if not token:
            continue
        yield from _leet_variants(token)
        for year in _years(2020, YEAR_END):
            for sep in _separators():
                yield f"{token}{sep}{year}"
                yield f"{year}{sep}{token}"


def _grp_family_pet(profile: SmartProfile) -> Iterator[str]:
    for token in profile.pet_names + profile.family_names:
        yield from _leet_variants(token)
        for year in _years(2020, YEAR_END):
            for sep in _separators():
                yield f"{token}{sep}{year}"
                yield f"{year}{sep}{token}"


def _grp_reverse(profile: SmartProfile) -> Iterator[str]:
    for token in profile.all_name_tokens():
        rev = token[::-1]
        yield rev
        yield rev.capitalize()
        yield rev.upper()


def _grp_keyboard(profile: SmartProfile) -> Iterator[str]:
    walks = ("123456", "12345678", "qweasd", "asdfgh", "zaq12wsx", "!@#$", "!@#$%^")
    for token in profile.all_name_tokens():
        for walk in walks:
            yield f"{token}{walk}"
            yield f"{walk}{token}"
            yield f"{token}!{walk}"


def _grp_common(profile: SmartProfile) -> Iterator[str]:
    for pw in (
        "password", "123456", "qwerty", "abc123", "admin", "letmein",
        "monkey", "dragon", "111111", "123123", "welcome", "sunshine",
        "princess", "football", "charlie", "aa123456", "donald",
        "password1", "test", "guest", "root", "toor", "changeme",
        "pan", "pancard", "aadhaar", "aadhar", "income", "tax",
        "incometax", "nsdl", "utiitsl", "epan", "india", "bharat",
    ):
        yield pw
        yield pw.capitalize()
        yield pw.upper()


def _grp_custom(profile: SmartProfile) -> Iterator[str]:
    for token in profile.custom_tokens:
        yield from _leet_variants(token)


def _grp_case_leet(profile: SmartProfile) -> Iterator[str]:
    """Case + leet mutations applied to all name tokens."""
    for token in profile.all_name_tokens():
        yield from _leet_variants(token)


def _grp_year_only(profile: SmartProfile) -> Iterator[str]:
    yield from _years()


def _grp_month_only(profile: SmartProfile) -> Iterator[str]:
    yield from _months()


def _grp_day_only(profile: SmartProfile) -> Iterator[str]:
    yield from _days()


def _grp_special_only(profile: SmartProfile) -> Iterator[str]:
    yield from _special_char_variants(profile)


def _grp_surname_only(profile: SmartProfile) -> Iterator[str]:
    for token in profile.surnames:
        yield from _leet_variants(token)


def _grp_pet_only(profile: SmartProfile) -> Iterator[str]:
    for token in profile.pet_names:
        yield from _leet_variants(token)


def _grp_nickname_only(profile: SmartProfile) -> Iterator[str]:
    for token in profile.nicknames:
        yield from _leet_variants(token)


# 33 pattern groups (40+ distinct sub-patterns inside composites)
PATTERN_GROUPS: List[PatternGroup] = [
    PatternGroup("date_only", _grp_date_only, lambda p: 627 * 2 + 12 * 3 + 31 * 2, "Raw year/month/day components"),
    PatternGroup("name_only", _grp_name_only, lambda p: max(len(p.all_name_tokens()), 1) * 6, "Name tokens with case + leet"),
    PatternGroup("number_only", _grp_number_only, lambda p: 10000 + 30, "Numbers 0-9999 + common suffixes"),
    PatternGroup("date_name", _grp_date_name, lambda p: 2000 * max(len(p.all_name_tokens()), 1) * 4, "Date + name (both orders)"),
    PatternGroup("name_date", _grp_name_date, lambda p: 2000 * max(len(p.all_name_tokens()), 1) * 4, "Name + date (both orders)"),
    PatternGroup("date_number", _grp_date_number, lambda p: 2000 * 10030 * 4, "Date + number"),
    PatternGroup("number_date", _grp_number_date, lambda p: 10030 * 2000 * 4, "Number + date"),
    PatternGroup("name_number", _grp_name_number, lambda p: max(len(p.all_name_tokens()), 1) * 10030 * 4, "Name + number"),
    PatternGroup("number_name", _grp_number_name, lambda p: 10030 * max(len(p.all_name_tokens()), 1) * 4, "Number + name"),
    PatternGroup("date_name_number", _grp_date_name_number, lambda p: 2000 * max(len(p.all_name_tokens()), 1) * 10030 * 16, "Date + name + number (6 orders)"),
    PatternGroup("name_date_number", _grp_name_date_number, lambda p: max(len(p.all_name_tokens()), 1) * 2000 * 10030 * 16, "Name + date + number"),
    PatternGroup("number_date_name", _grp_number_date_name, lambda p: 10030 * 2000 * max(len(p.all_name_tokens()), 1) * 16, "Number + date + name"),
    PatternGroup("date_special", _grp_date_special, lambda p: 2000 * len(SPECIAL_CHARS) * 2, "Date + special char"),
    PatternGroup("name_special", _grp_name_special, lambda p: max(len(p.all_name_tokens()), 1) * len(SPECIAL_CHARS) * 2, "Name + special char"),
    PatternGroup("number_special", _grp_number_special, lambda p: 10030 * len(SPECIAL_CHARS) * 2, "Number + special char"),
    PatternGroup("special_date_name", _grp_special_date_name, lambda p: len(SPECIAL_CHARS) * 2000 * max(len(p.all_name_tokens()), 1) * 16, "Special + date + name"),
    PatternGroup("full_date", _grp_full_date, lambda p: 627 * 12 * 31 * 22, "Full date strings (DDMMYYYY, 14-05-1996, etc.)"),
    PatternGroup("pin", _grp_pin, lambda p: 10000 + 1000000, "4-digit and 6-digit PINs"),
    PatternGroup("phone", _grp_phone, lambda p: (len(p.phones) * 4) if p.phones else 0, "Phone number fragments"),
    PatternGroup("email", _grp_email, lambda p: len(p.emails) * 2, "Email addresses and local parts"),
    PatternGroup("company_city", _grp_company_city, lambda p: (2 if p.company or p.city else 0) * 627 * 4, "Company/city + year"),
    PatternGroup("family_pet", _grp_family_pet, lambda p: (len(p.pet_names) + len(p.family_names)) * 6 * 627 * 4, "Pet/family names + year"),
    PatternGroup("reverse", _grp_reverse, lambda p: max(len(p.all_name_tokens()), 1) * 3, "Reversed names"),
    PatternGroup("keyboard", _grp_keyboard, lambda p: max(len(p.all_name_tokens()), 1) * 7 * 3, "Name + keyboard walks"),
    PatternGroup("common", _grp_common, lambda p: 40 * 3, "Common weak passwords"),
    PatternGroup("custom", _grp_custom, lambda p: len(p.custom_tokens) * 6, "User-provided custom tokens"),
    PatternGroup("case_leet", _grp_case_leet, lambda p: max(len(p.all_name_tokens()), 1) * 6, "Case + leet mutations"),
    PatternGroup("year_only", _grp_year_only, lambda p: 627 * 2, "Years 1400-(current+4) standalone"),
    PatternGroup("month_only", _grp_month_only, lambda p: 12 * 3 + 12 * 3 + 24, "Months 1-12 / jan-dec / january-december standalone"),
    PatternGroup("day_only", _grp_day_only, lambda p: 31 * 2, "Days 1-31 standalone"),
    PatternGroup("special_only", _grp_special_only, lambda p: len(SPECIAL_CHARS), "Special characters standalone"),
    PatternGroup("surname_only", _grp_surname_only, lambda p: len(p.surnames) * 6, "Surnames with case + leet"),
    PatternGroup("pet_only", _grp_pet_only, lambda p: len(p.pet_names) * 6, "Pet names with case + leet"),
    PatternGroup("nickname_only", _grp_nickname_only, lambda p: len(p.nicknames) * 6, "Nicknames with case + leet"),
]

PATTERN_NAMES = {g.name for g in PATTERN_GROUPS}


# --------------------------------------------------------------------------- #
# Smart engine
# --------------------------------------------------------------------------- #

class SmartWordlist:
    """
    Builds the full candidate space from pattern groups with deduplication,
    length shaping, and optional output streaming.
    """

    def __init__(
        self,
        profile: SmartProfile,
        groups: Optional[Sequence[str]] = None,
        min_len: int = 1,
        max_len: int = 64,
        dedupe: bool = True,
        dedupe_capacity: int = 3_000_000,
        max_candidates: Optional[int] = None,
    ):
        self.profile = profile
        self.groups = list(groups) if groups else [g.name for g in PATTERN_GROUPS]
        self.min_len = max(1, min_len)
        self.max_len = max(self.min_len, max_len)
        self.dedupe = dedupe
        self.dedupe_capacity = dedupe_capacity
        self.max_candidates = max_candidates if max_candidates and max_candidates > 0 else None

        self._group_map = {g.name: g for g in PATTERN_GROUPS}
        invalid = [g for g in self.groups if g not in self._group_map]
        if invalid:
            raise ValueError(f"Unknown pattern groups: {', '.join(invalid)}")

    def estimate(self) -> int:
        total = 0
        for name in self.groups:
            total += self._group_map[name].estimate(self.profile)
        return total

    def iter_candidates(self) -> Iterator[str]:
        """Yields deduplicated, length-shaped candidates (bounded by max_candidates)."""
        yielded = 0
        if self.dedupe:
            seen: Set[str] = set()
            count = 0
            for name in self.groups:
                for candidate in self._group_map[name].generator(self.profile):
                    if not (self.min_len <= len(candidate) <= self.max_len):
                        continue
                    if candidate in seen:
                        continue
                    seen.add(candidate)
                    count += 1
                    yielded += 1
                    if count >= self.dedupe_capacity:
                        # Safety valve: stop deduping on truly massive runs.
                        self.dedupe = False
                    yield candidate
                    if self.max_candidates is not None and yielded >= self.max_candidates:
                        return
        else:
            for name in self.groups:
                for candidate in self._group_map[name].generator(self.profile):
                    if self.min_len <= len(candidate) <= self.max_len:
                        yielded += 1
                        yield candidate
                        if self.max_candidates is not None and yielded >= self.max_candidates:
                            return

    def write_to_file(self, output_path: str, buffer_size: int = 1 << 16) -> Dict[str, Any]:
        """Stream candidates to disk and return metrics."""
        import os
        import time

        start = time.perf_counter()
        total = 0
        total_entropy = 0.0

        target_dir = os.path.dirname(os.path.abspath(output_path))
        if target_dir and not os.path.exists(target_dir):
            os.makedirs(target_dir, exist_ok=True)

        seen: Set[str] = set() if self.dedupe else None

        with open(output_path, "w", encoding="utf-8", buffering=buffer_size) as handle:
            for candidate in self.iter_candidates():
                handle.write(candidate + "\n")
                total += 1
                total_entropy += len(candidate) * math.log2(62)

        elapsed = time.perf_counter() - start
        avg_entropy = total_entropy / total if total else 0.0
        return {
            "total_words": total,
            "elapsed_seconds": elapsed,
            "avg_entropy": avg_entropy,
            "output_path": os.path.abspath(output_path),
            "file_size_bytes": os.path.getsize(output_path),
        }


# --------------------------------------------------------------------------- #
# Convenience: build a default profile from CLI-ish fields
# --------------------------------------------------------------------------- #

def profile_from_fields(**kwargs: Any) -> SmartProfile:
    return SmartProfile(
        names=list(kwargs.get("names") or []),
        surnames=list(kwargs.get("surnames") or []),
        nicknames=list(kwargs.get("nicknames") or []),
        pet_names=list(kwargs.get("pet_names") or []),
        family_names=list(kwargs.get("family_names") or []),
        emails=list(kwargs.get("emails") or []),
        phones=list(kwargs.get("phones") or []),
        company=kwargs.get("company"),
        city=kwargs.get("city"),
        custom_tokens=list(kwargs.get("custom_tokens") or []),
        identifiers=list(kwargs.get("identifiers") or []),
    )
