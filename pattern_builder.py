"""
Destroyer PDF Security Suite - Pattern Composer
================================================

Full, explicit control over candidate composition.

Where ``smart_patterns.py`` sweeps *everything* by default, this module lets the
operator describe exactly the shape of the password they are looking for:

    {name}{dd}{sep}{mm}{sep}{surname}{yyyy}{special}

Every ``{token}`` expands to a pool of values (all supplied names, every
separator, every special character, ...), and the template is expanded as a
cartesian product.  Modifiers change a token's shape::

    {name|upper}          ALEX
    {surname|title}       Mercer
    {name|leet}           a13x
    {date:ddmmyyyy}       14051996
    {date:ddmmyyyy,dd-mm-yyyy}

Escaped braces (``{{`` and ``}}``) are emitted literally, so a password that
contains braces can still be targeted.

The engine is streaming (no full list is held in memory), de-duplicated and
bounded by ``--max``.  It is used by ``main.py smart --template ...`` and by the
TUI pattern composer (menu option 9).
"""

from __future__ import annotations

import datetime as dt
import itertools
import math
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from password_forge import DEFAULT_DATE_FORMATS, resolve_date_format
from smart_patterns import SmartProfile

# --------------------------------------------------------------------------- #
# Defaults
# --------------------------------------------------------------------------- #

DEFAULT_SEPARATORS: Tuple[str, ...] = ("", "_", "-", ".", "@")
DEFAULT_SPECIALS: Tuple[str, ...] = tuple("!@#$%^&*()_-+=?.")
import datetime as _dt  # noqa: E402  (v3.0: dynamic year horizon)

DEFAULT_NUMBERS: Tuple[str, ...] = (
    "", "1", "12", "123", "1234", "12345", "123456", "007", "01",
    *tuple(str(_y) for _y in range(_dt.date.today().year - 2, _dt.date.today().year + 5)),
)

MONTHS_SHORT: Tuple[str, ...] = (
    "jan", "feb", "mar", "apr", "may", "jun",
    "jul", "aug", "sep", "oct", "nov", "dec",
)
MONTHS_FULL: Tuple[str, ...] = (
    "january", "february", "march", "april", "may", "june",
    "july", "august", "september", "october", "november", "december",
)

# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


class PatternError(ValueError):
    """Raised for malformed templates, unknown tokens or missing values."""


class MissingTokenError(PatternError):
    """A template needs a token that has no values (e.g. {pet} with no pet)."""

    def __init__(self, token: str, hint: str):
        super().__init__(f"template uses {{{token}}} but {hint}")
        self.token = token
        self.hint = hint


# --------------------------------------------------------------------------- #
# Token registry
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class TokenSpec:
    """Public description of one template token."""

    name: str
    description: str
    example: str = ""


TOKEN_SPECS: Tuple[TokenSpec, ...] = (
    # Identity tokens
    TokenSpec("name", "First name(s)", "alex"),
    TokenSpec("surname", "Surname / family name", "mercer"),
    TokenSpec("nick", "Nickname / alias", "lex"),
    TokenSpec("pet", "Pet name(s)", "rex"),
    TokenSpec("child", "Child / family name(s)", "sam"),
    TokenSpec("company", "Company / organisation", "cybercorp"),
    TokenSpec("city", "City / location", "delhi"),
    TokenSpec("email", "Email address", "alex@example.com"),
    TokenSpec("phone", "Phone number (and last 4/7/10 digits)", "9876543210"),
    TokenSpec("custom", "Custom token(s) from --custom / auto-detect", "myToken"),
    TokenSpec("id", "Detected identifiers (PAN, coupon, IDs)", "ABCDE1234F"),
    TokenSpec("initial", "First initial of every name and surname", "a"),
    TokenSpec("ninitial", "First initial of every first name", "a"),
    TokenSpec("sinitial", "First initial of every surname", "m"),
    # Date component tokens (need --date / --dob)
    TokenSpec("d", "Day of month, unpadded (1-31)", "18"),
    TokenSpec("dd", "Day of month, zero-padded (01-31)", "18"),
    TokenSpec("m", "Month number, unpadded (1-12)", "6"),
    TokenSpec("mm", "Month number, zero-padded (01-12)", "06"),
    TokenSpec("mon", "Short month name (jan/Jan/JAN)", "jun"),
    TokenSpec("month", "Full month name (june/June/JUNE)", "june"),
    TokenSpec("yyyy", "Four-digit year", "1985"),
    TokenSpec("yy", "Two-digit year", "85"),
    TokenSpec("date", "Whole date in selected --date-format layouts", "14051996"),
    # Composition slots
    TokenSpec("sep", "Separator slot: '', _, -, ., @", "_"),
    TokenSpec("special", "Special-character slot", "!"),
    TokenSpec("num", "Common numeric suffix (1, 123, 2026, ...)", "123"),
    TokenSpec("n", "Number from --number-range (default 0-9999)", "42"),
    TokenSpec("pin", "Four-digit PIN 0000-9999", "0420"),
    TokenSpec("pin6", "Six-digit PIN 000000-999999", "042000"),
)

TOKEN_MAP: Dict[str, TokenSpec] = {spec.name: spec for spec in TOKEN_SPECS}

TOKEN_ALIASES: Dict[str, str] = {
    # name
    "first": "name",
    "firstname": "name",
    "fname": "name",
    "given": "name",
    "givenname": "name",
    # surname
    "last": "surname",
    "lastname": "surname",
    "lname": "surname",
    "family": "surname",
    # nickname
    "alias": "nick",
    "nickname": "nick",
    # dates
    "day": "dd",
    "day2": "dd",
    "monthnum": "mm",
    "mn": "mm",
    "year": "yyyy",
    "yr": "yy",
    "yob": "yyyy",
    "dob": "date",
    "birthdate": "date",
    "birthday": "date",
    "fulldate": "date",
    # composition
    "separator": "sep",
    "delimiter": "sep",
    "specials": "special",
    "symbol": "special",
    "sym": "special",
    "char": "special",
    "number": "num",
    "numbers": "num",
    "suffix": "num",
    "range": "n",
    "numberrange": "n",
    "digits": "n",
    "initials": "initial",
    "fi": "initial",
    "identifier": "id",
    "identifiers": "id",
    "token": "custom",
    "customs": "custom",
}

ALL_TOKEN_NAMES: Tuple[str, ...] = tuple(
    sorted(set(TOKEN_MAP) | set(TOKEN_ALIASES))
)

DATE_TOKENS: Set[str] = {"d", "dd", "m", "mm", "mon", "month", "yyyy", "yy", "date"}

IDENTITY_TOKENS: Set[str] = {
    "name", "surname", "nick", "pet", "child", "company", "city", "email",
    "phone", "custom", "id", "initial", "ninitial", "sinitial",
}


def canonical_token(name: str) -> Optional[str]:
    """Return the canonical token name for ``name`` (case-insensitive)."""
    key = name.strip().lower()
    if key in TOKEN_MAP:
        return key
    return TOKEN_ALIASES.get(key)


# --------------------------------------------------------------------------- #
# Token parsing
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Token:
    """A parsed ``{token|modifier:format}`` placeholder."""

    raw: str
    name: str
    modifiers: Tuple[str, ...] = ()
    fmt: Optional[str] = None


def _parse_token_body(body: str) -> Token:
    pieces = body.split("|")
    head = pieces[0].strip()
    modifiers = tuple(p.strip().lower() for p in pieces[1:] if p.strip())
    fmt: Optional[str] = None
    if ":" in head:
        head, fmt = head.split(":", 1)
        head = head.strip()
        fmt = fmt.strip() or None
    name = canonical_token(head)
    if name is None:
        raise PatternError(
            f"unknown token {{{head}}}. Use --list-tokens to see every token."
        )
    if head.isupper() and len(head) > 1 and "upper" not in modifiers:
        modifiers = modifiers + ("upper",)
    return Token(raw=body, name=name, modifiers=modifiers, fmt=fmt)


def parse_template(template: str) -> List[Any]:
    """
    Split a template into literal strings and :class:`Token` objects.

    ``{{`` / ``}}`` produce literal braces.  Malformed braces raise
    :class:`PatternError`.
    """
    parts: List[Any] = []
    buffer: List[str] = []
    index = 0
    length = len(template)

    while index < length:
        char = template[index]
        if char == "{" and index + 1 < length and template[index + 1] == "{":
            buffer.append("{")
            index += 2
            continue
        if char == "}" and index + 1 < length and template[index + 1] == "}":
            buffer.append("}")
            index += 2
            continue
        if char == "{":
            closing = template.find("}", index + 1)
            if closing == -1:
                raise PatternError(f"unclosed '{{' in template {template!r}")
            if buffer:
                parts.append("".join(buffer))
                buffer = []
            parts.append(_parse_token_body(template[index + 1 : closing]))
            index = closing + 1
            continue
        if char == "}":
            raise PatternError(f"unexpected '}}' in template {template!r}")
        buffer.append(char)
        index += 1

    if buffer:
        parts.append("".join(buffer))
    if not parts:
        parts.append("")
    return parts


# --------------------------------------------------------------------------- #
# Flexible date parsing
# --------------------------------------------------------------------------- #

_MONTH_NAMES: Dict[str, int] = {name: i + 1 for i, name in enumerate(MONTHS_FULL)}
_MONTH_NAMES.update({name: i + 1 for i, name in enumerate(MONTHS_SHORT)})
_MONTH_PATTERN = "|".join(sorted(_MONTH_NAMES, key=len, reverse=True))


def _expand_year(year: int) -> int:
    if year >= 100:
        return year
    return 2000 + year if year <= 29 else 1900 + year


def _make_date(year: int, month: int, day: int) -> Optional[dt.date]:
    try:
        return dt.date(year, month, day)
    except ValueError:
        return None


def _candidates_from_parts(
    numbers: Sequence[int], order: str
) -> List[dt.date]:
    """Turn three numeric components into plausible dates."""
    if len(numbers) != 3:
        return []
    a, b, c = numbers
    results: List[dt.date] = []

    def add(year: int, month: int, day: int) -> None:
        year = _expand_year(year) if year < 100 else year
        candidate = _make_date(year, month, day)
        if candidate is not None and candidate not in results:
            results.append(candidate)

    if order == "ymd":
        add(a, b, c)
        return results
    if order == "dmy":
        add(c, b, a)
        return results
    if order == "mdy":
        add(c, a, b)
        return results

    # auto: prefer YMD when the first component is clearly a year,
    # otherwise prefer DMY (e-PAN / India-first), then MDY.
    if a >= 1000 or (a >= 100 and c < 100):
        add(a, b, c)
    add(c, b, a)
    add(c, a, b)
    return results


def parse_date_like(value: str, order: str = "auto") -> dt.date:
    """
    Parse almost any human date format into a :class:`datetime.date`.

    Accepts ``DDMMYYYY``, ``YYYYMMDD``, ``DD-MM-YYYY``, ``DD/MM/YYYY``,
    ``YYYY-MM-DD``, ``14 May 1996``, ``18-Jun-1985``, ``May 14, 1996``,
    ``DDMMYY`` and friends.  ``order`` may be ``auto`` (default), ``dmy``,
    ``mdy`` or ``ymd``.
    """
    raw = (value or "").strip()
    if not raw:
        raise PatternError("empty date value")
    order = (order or "auto").lower()
    if order not in ("auto", "dmy", "mdy", "ymd"):
        raise PatternError("date order must be auto, dmy, mdy or ymd")

    # Month-name formats (strptime is case-insensitive for %b/%B).
    if re.search(rf"(?i)\b({_MONTH_PATTERN})\b", raw):
        cleaned = re.sub(r"(?i)(\d)(st|nd|rd|th)\b", r"\1", raw.strip())
        cleaned = cleaned.replace(",", " ")
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        formats = (
            "%d %B %Y", "%d %b %Y", "%B %d %Y", "%b %d %Y",
            "%d-%B-%Y", "%d-%b-%Y", "%B-%d-%Y", "%b-%d-%Y",
            "%d/%B/%Y", "%d/%b/%Y", "%Y %B %d", "%Y %b %d",
            "%d %B %y", "%d %b %y",
        )
        for fmt in formats:
            try:
                return dt.datetime.strptime(cleaned, fmt).date()
            except ValueError:
                continue
        raise PatternError(
            f"unrecognised date {value!r}. Try DDMMYYYY, DD-MM-YYYY, "
            f"YYYY-MM-DD, 14 May 1996 or pass --date-order."
        )

    stripped = raw.strip()

    # Pure digits
    if re.fullmatch(r"\d+", stripped):
        digits = stripped
        if len(digits) == 8:
            numbers = [int(digits[0:2]), int(digits[2:4]), int(digits[4:8])]
            candidates = _candidates_from_parts(numbers, order)
            # YMD needs a different split.
            if order in ("auto", "ymd"):
                ymd = _make_date(int(digits[0:4]), int(digits[4:6]), int(digits[6:8]))
                if ymd is not None and ymd not in candidates and (
                    order == "ymd" or int(digits[0:4]) >= 1900
                ):
                    candidates.insert(0, ymd)
            if candidates:
                return candidates[0]
        elif len(digits) == 6:
            numbers = [int(digits[0:2]), int(digits[2:4]), int(digits[4:6])]
            candidates = _candidates_from_parts(numbers, order)
            if order in ("auto", "ymd"):
                ymd = _make_date(
                    _expand_year(int(digits[0:2])),
                    int(digits[2:4]),
                    int(digits[4:6]),
                )
                if ymd is not None and ymd not in candidates:
                    candidates.append(ymd)
            if candidates:
                return candidates[0]
        elif len(digits) == 4 and order == "ymd":
            # A bare year is not a date; keep the error explicit.
            pass
        raise PatternError(
            f"unrecognised date {value!r}. Use DDMMYYYY (14051996), "
            f"DD-MM-YYYY (14-05-1996) or YYYY-MM-DD (1996-05-14)."
        )

    # Separated numeric values
    chunks = [c for c in re.split(r"[^0-9]+", stripped) if c]
    if len(chunks) == 3:
        numbers = [int(c) for c in chunks]
        candidates = _candidates_from_parts(numbers, order)
        if candidates:
            return candidates[0]

    raise PatternError(
        f"unrecognised date {value!r}. Use DDMMYYYY (14051996), "
        f"DD-MM-YYYY (14-05-1996), YYYY-MM-DD (1996-05-14) or 14 May 1996."
    )


def parse_dates(values: Iterable[str], order: str = "auto") -> List[dt.date]:
    """Parse every value, de-duplicating while preserving order."""
    dates: List[dt.date] = []
    for value in values:
        parsed = parse_date_like(value, order)
        if parsed not in dates:
            dates.append(parsed)
    return dates


# --------------------------------------------------------------------------- #
# Value pools
# --------------------------------------------------------------------------- #


class _Pool:
    """A re-iterable pool, used for huge ranges without materialising them."""

    def __init__(self, factory):
        self._factory = factory

    def __iter__(self) -> Iterator[str]:
        return iter(self._factory())


def _unique(values: Iterable[str]) -> List[str]:
    """De-duplicate while preserving order.  Empty strings are meaningful
    (they represent "no separator" and "no numeric suffix")."""
    seen: Set[str] = set()
    result: List[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _case_forms(value: str) -> List[str]:
    return _unique([
        value,
        value.lower(),
        value.upper(),
        value[:1].upper() + value[1:],
        value.title(),
        value.swapcase(),
    ])


_LEET_MAP: Dict[str, str] = {
    "a": "4@", "e": "3", "i": "1!", "o": "0", "s": "5$",
    "t": "7", "g": "9", "b": "8", "l": "1",
}


def _leet_forms(value: str) -> List[str]:
    forms: List[str] = []
    for base in _case_forms(value):
        forms.append(base)
    lowered = value.lower()
    full = "".join(_LEET_MAP.get(c, c)[0] if c in _LEET_MAP else c for c in lowered)
    forms.append(full)
    for index, char in enumerate(lowered):
        replacements = _LEET_MAP.get(char)
        if not replacements:
            continue
        for replacement in replacements:
            forms.append(lowered[:index] + replacement + lowered[index + 1:])
    return _unique(forms)


def _cap(value: str) -> str:
    return value[:1].upper() + value[1:]


_MODIFIERS = {
    "lower": str.lower,
    "upper": str.upper,
    "cap": _cap,
    "capitalize": _cap,
    "title": str.title,
    "swap": str.swapcase,
    "rev": lambda value: value[::-1],
    "reverse": lambda value: value[::-1],
    "first": lambda value: value[:1],
    "last": lambda value: value[-1:],
    "nospace": lambda value: re.sub(r"\s+", "", value),
    "trim": lambda value: value.strip(),
    "underscore": lambda value: re.sub(r"[\s-]+", "_", value),
}

_EXPANDING_MODIFIERS = {"cases", "leet"}


def _apply_modifiers(values: Sequence[str], modifiers: Sequence[str]) -> List[str]:
    result = list(values)
    normalized = [m.strip().lower() for m in modifiers if m.strip()]
    for modifier in normalized:
        if modifier not in _EXPANDING_MODIFIERS and modifier not in _MODIFIERS:
            raise PatternError(
                f"unknown modifier '|{modifier}'. Valid modifiers: "
                f"cases, leet, lower, upper, cap, title, swap, rev, first, last, "
                f"nospace, trim, underscore"
            )
    if "cases" in normalized:
        result = [form for value in result for form in _case_forms(value)]
    if "leet" in normalized:
        result = [form for value in result for form in _leet_forms(value)]
    for modifier in normalized:
        if modifier in _EXPANDING_MODIFIERS:
            continue
        func = _MODIFIERS[modifier]
        result = [func(value) for value in result]
    return _unique(result)


def _phone_values(phones: Sequence[str]) -> List[str]:
    values: List[str] = []
    for phone in phones:
        digits = re.sub(r"\D", "", phone or "")
        if not digits:
            continue
        values.append(digits)
        if len(digits) >= 4:
            values.append(digits[-4:])
        if len(digits) >= 7:
            values.append(digits[-7:])
        if len(digits) >= 10:
            values.append(digits[-10:])
    return _unique(values)


def _identity_values(profile: SmartProfile, token: str) -> List[str]:
    if token == "name":
        return list(profile.names)
    if token == "surname":
        return list(profile.surnames)
    if token == "nick":
        return list(profile.nicknames)
    if token == "pet":
        return list(profile.pet_names)
    if token == "child":
        return list(profile.family_names)
    if token == "company":
        return [profile.company] if profile.company else []
    if token == "city":
        return [profile.city] if profile.city else []
    if token == "email":
        values: List[str] = []
        for email in profile.emails:
            values.append(email)
            if "@" in email:
                values.append(email.split("@", 1)[0])
        return _unique(values)
    if token == "phone":
        return _phone_values(profile.phones)
    if token == "custom":
        return list(profile.custom_tokens)
    if token == "id":
        identifiers = list(getattr(profile, "identifiers", []) or [])
        return identifiers or list(profile.custom_tokens)
    if token == "initial":
        return _unique([
            value[0]
            for value in list(profile.names) + list(profile.surnames)
            if value
        ])
    if token == "ninitial":
        return _unique([value[0] for value in profile.names if value])
    if token == "sinitial":
        return _unique([value[0] for value in profile.surnames if value])
    return []


_MISSING_HINTS = {
    "name": "no first name was supplied (use --name)",
    "surname": "no surname was supplied (use --surname)",
    "nick": "no nickname was supplied (use --nick)",
    "pet": "no pet name was supplied (use --pet)",
    "child": "no child/family name was supplied (use --child)",
    "company": "no company was supplied (use --company)",
    "city": "no city was supplied (use --city)",
    "email": "no email was supplied (use --email)",
    "phone": "no phone number was supplied (use --phone)",
    "custom": "no custom token was supplied (use --custom)",
    "id": "no identifier was supplied (use --custom or --auto-detect)",
    "initial": "no name/surname was supplied (use --name / --surname)",
    "ninitial": "no first name was supplied (use --name)",
    "sinitial": "no surname was supplied (use --surname)",
}


def _identity_pool(token: Token, profile: SmartProfile, options: "PatternOptions") -> List[str]:
    values = [value for value in _identity_values(profile, token.name) if value]
    if not values:
        raise MissingTokenError(
            token.name,
            _MISSING_HINTS.get(token.name, "no value was supplied"),
        )
    modifiers = list(token.modifiers)
    if options.case_variants:
        modifiers.insert(0, "cases")
    if options.leet:
        modifiers.append("leet")
    return _apply_modifiers(values, modifiers)


def _date_pool(token: Token, date: Optional[dt.date], options: "PatternOptions") -> List[str]:
    if date is None:
        raise MissingTokenError(
            token.name,
            "no date was supplied (use --date or --dob)",
        )

    if token.name == "date":
        specs = _split_values(token.fmt) if token.fmt else list(options.date_formats)
        values: List[str] = []
        for spec in specs:
            try:
                values.append(date.strftime(resolve_date_format(spec)))
            except (ValueError, TypeError) as error:
                raise PatternError(f"invalid date format {spec!r}: {error}")
        return _apply_modifiers(_unique(values), token.modifiers)

    if token.name == "d":
        values = [str(date.day)]
    elif token.name == "dd":
        values = [f"{date.day:02d}"]
    elif token.name == "m":
        values = [str(date.month)]
    elif token.name == "mm":
        values = [f"{date.month:02d}"]
    elif token.name == "yyyy":
        values = [f"{date.year:04d}"]
    elif token.name == "yy":
        values = [f"{date.year % 100:02d}"]
    elif token.name == "mon":
        base = MONTHS_SHORT[date.month - 1]
        values = [base, _cap(base), base.upper()]
    elif token.name == "month":
        base = MONTHS_FULL[date.month - 1]
        values = [base, _cap(base), base.upper()]
    else:  # pragma: no cover - guarded by DATE_TOKENS
        values = []

    return _apply_modifiers(values, token.modifiers)


def _range_bounds(options: "PatternOptions", fmt: Optional[str]) -> Tuple[int, int, Optional[int]]:
    start, end, width = options.number_range
    if fmt:
        try:
            width = int(fmt)
        except ValueError:
            raise PatternError(
                f"invalid number width '{fmt}' in token; use a number, e.g. {{n:4}}"
            )
    return start, end, width


def _token_pool(
    token: Token,
    options: "PatternOptions",
    profile: SmartProfile,
    date: Optional[dt.date] = None,
):
    if token.name in IDENTITY_TOKENS:
        return _identity_pool(token, profile, options)

    if token.name in DATE_TOKENS:
        return _date_pool(token, date, options)

    if token.name == "sep":
        return _apply_modifiers(options.separators, token.modifiers)
    if token.name == "special":
        return _apply_modifiers(options.specials, token.modifiers)
    if token.name == "num":
        return _apply_modifiers(options.numbers, token.modifiers)

    if token.name in ("n", "pin", "pin6"):
        if token.name == "pin":
            start, end, width = 0, 9999, 4
        elif token.name == "pin6":
            start, end, width = 0, 999999, 6
        else:
            start, end, width = _range_bounds(options, token.fmt)
        modifiers = token.modifiers

        def factory(start=start, end=end, width=width, modifiers=modifiers):
            for number in range(start, end + 1):
                text = f"{number:0{width}d}" if width else str(number)
                yield from _apply_modifiers([text], modifiers)

        return _Pool(factory)

    raise PatternError(f"unsupported token {{{token.name}}}")  # pragma: no cover


def _token_size(
    token: Token,
    options: "PatternOptions",
    profile: SmartProfile,
    dates: Sequence[dt.date],
) -> int:
    """Best-effort cardinality of a token's pool (no materialisation)."""
    if token.name == "pin":
        return 10_000
    if token.name == "pin6":
        return 1_000_000
    if token.name == "n":
        start, end, _ = _range_bounds(options, token.fmt)
        return max(0, end - start + 1)
    if token.name == "date":
        specs = _split_values(token.fmt) if token.fmt else list(options.date_formats)
        return len(_unique(specs))
    if token.name in DATE_TOKENS:
        if not dates:
            return 0
        base = 3 if token.name in ("mon", "month") else 1
        # case/leet modifiers can expand values; use the real pool for the
        # first date so estimates stay honest.  The number of dates is
        # applied once by estimate_templates(), not per token.
        try:
            return len(_date_pool(token, dates[0], options))
        except PatternError:
            return base
    try:
        pool = _token_pool(token, options, profile)
    except MissingTokenError:
        return 0
    return len(list(pool))


# --------------------------------------------------------------------------- #
# Pattern options
# --------------------------------------------------------------------------- #


@dataclass
class PatternOptions:
    """Everything that controls template expansion."""

    date_formats: Sequence[str] = DEFAULT_DATE_FORMATS
    separators: Sequence[str] = DEFAULT_SEPARATORS
    specials: Sequence[str] = DEFAULT_SPECIALS
    numbers: Sequence[str] = DEFAULT_NUMBERS
    number_range: Tuple[int, int, Optional[int]] = (0, 9999, None)
    case_variants: bool = False
    leet: bool = False
    permute: bool = False
    dedupe: bool = True
    dedupe_capacity: int = 3_000_000
    max_candidates: Optional[int] = None
    min_len: int = 1
    max_len: int = 64
    # v3.1: every emitted candidate must contain all fragments (hashcat
    # PCFG 'contains=' parity). Empty tuple = no filtering.
    contains: Sequence[str] = ()


def _split_values(raw: Optional[str]) -> List[str]:
    if not raw:
        return []
    return [value.strip() for value in str(raw).split(",") if value.strip()]


def _parse_separators(raw: Optional[str]) -> List[str]:
    if raw is None:
        return list(DEFAULT_SEPARATORS)
    if raw.strip().lower() in ("none", "no", "empty"):
        return [""]
    values: List[str] = [""]
    for char in raw:
        if char == " ":
            values.append(" ")
        elif char:
            values.append(char)
    return _unique(values)


def _parse_specials(raw: Optional[str]) -> List[str]:
    if raw is None:
        return list(DEFAULT_SPECIALS)
    return _unique(list(raw))


def _parse_numbers(raw: Optional[str]) -> List[str]:
    if raw is None:
        return list(DEFAULT_NUMBERS)
    # The empty suffix is always meaningful ("name" as well as "name123").
    return _unique([""] + _split_values(raw))


def parse_number_range(raw: Optional[str]) -> Tuple[int, int, Optional[int]]:
    """Parse ``START:END`` or ``START:END:WIDTH``."""
    if not raw:
        return (0, 9999, None)
    pieces = raw.split(":")
    if len(pieces) not in (2, 3):
        raise PatternError("--number-range must be START:END or START:END:WIDTH")
    try:
        start = int(pieces[0])
        end = int(pieces[1])
        width = int(pieces[2]) if len(pieces) == 3 and pieces[2] else None
    except ValueError:
        raise PatternError("--number-range values must be integers")
    if end < start:
        raise PatternError("--number-range END must be >= START")
    return start, end, width


def build_options(args: Any) -> PatternOptions:
    """Create :class:`PatternOptions` from parsed CLI arguments."""
    formats: List[str] = []
    for raw in getattr(args, "date_format", None) or []:
        formats.extend(_split_values(raw))
    if not formats:
        formats = list(DEFAULT_DATE_FORMATS)
    return PatternOptions(
        date_formats=_unique(formats),
        separators=_parse_separators(getattr(args, "separators", None)),
        specials=_parse_specials(getattr(args, "specials", None)),
        numbers=_parse_numbers(getattr(args, "numbers", None)),
        number_range=parse_number_range(getattr(args, "number_range", None)),
        case_variants=bool(getattr(args, "case_variants", False)),
        leet=bool(getattr(args, "leet", False)),
        permute=bool(getattr(args, "permute", False)),
        max_candidates=getattr(args, "max_candidates", 0) or None,
        min_len=max(1, getattr(args, "min_len", 1) or 1),
        max_len=max(1, getattr(args, "max_len", 64) or 64),
        contains=tuple(_split_values(",".join(getattr(args, "contains", None) or []))),
    )


# --------------------------------------------------------------------------- #
# Expansion
# --------------------------------------------------------------------------- #


def _tokens_in(parts: Sequence[Any]) -> List[Token]:
    return [part for part in parts if isinstance(part, Token)]


def _needs_date(parts: Sequence[Any]) -> bool:
    return any(token.name in DATE_TOKENS for token in _tokens_in(parts))


def _permutations(parts: Sequence[Any], permute: bool) -> Iterator[Tuple[Any, ...]]:
    if not permute:
        yield tuple(parts)
        return
    if len(parts) > 6:
        raise PatternError(
            "--permute supports at most 6 template parts; split the pattern "
            "into separate --template values instead."
        )
    yield from itertools.permutations(parts)


def _product(pools: Sequence[Iterable[str]]) -> Iterator[Tuple[str, ...]]:
    if not pools:
        yield ()
        return
    head, rest = pools[0], pools[1:]
    for value in head:
        for tail in _product(rest):
            yield (value,) + tail


def _assemble(parts: Sequence[Any], combo: Sequence[str]) -> str:
    output: List[str] = []
    index = 0
    for part in parts:
        if isinstance(part, Token):
            output.append(combo[index])
            index += 1
        else:
            output.append(part)
    return "".join(output)


def _warn(bucket: Optional[List[str]], message: str) -> None:
    if bucket is not None:
        bucket.append(message)


def estimate_templates(
    templates: Sequence[str],
    profile: SmartProfile,
    dates: Sequence[dt.date],
    options: PatternOptions,
) -> int:
    """Upper-bound candidate count for the given templates."""
    total = 0
    for template in templates:
        parts = parse_template(template)
        for variant in _permutations(parts, options.permute):
            tokens = _tokens_in(variant)
            if _needs_date(variant) and not dates:
                continue
            count = 1
            for token in tokens:
                count *= _token_size(token, options, profile, dates)
            if _needs_date(variant):
                count *= len(dates)
            total += max(0, count)
    return total


def expand_templates(
    templates: Sequence[str],
    profile: SmartProfile,
    dates: Sequence[dt.date],
    options: PatternOptions,
    warnings: Optional[List[str]] = None,
) -> Iterator[str]:
    """
    Stream candidates for every template.

    Templates that reference missing identity values or dates are skipped and
    reported through ``warnings``.  Output is de-duplicated and capped by
    ``options.max_candidates``.
    """
    seen: Set[str] = set()
    dedupe = options.dedupe
    emitted = 0

    for template in templates:
        # Malformed templates / unknown tokens are hard errors: a typo should
        # never silently produce a wordlist that cannot match.
        parts = parse_template(template)

        for variant in _permutations(parts, options.permute):
            tokens = _tokens_in(variant)
            needs_date = _needs_date(variant)
            if needs_date and not dates:
                _warn(warnings, f"{template}: needs a date (use --date or --dob)")
                continue

            # Validate identity tokens once (date tokens are validated per date).
            try:
                for token in tokens:
                    if token.name not in DATE_TOKENS:
                        _token_pool(token, options, profile, None)
            except PatternError as error:
                _warn(warnings, f"{template}: {error}")
                continue

            date_context: Sequence[Optional[dt.date]] = list(dates) if needs_date else [None]
            for date in date_context:
                try:
                    pools = [
                        _token_pool(token, options, profile, date)
                        for token in tokens
                    ]
                except PatternError as error:
                    _warn(warnings, f"{template}: {error}")
                    break

                for combo in _product(pools):
                    candidate = _assemble(variant, combo)
                    if not (options.min_len <= len(candidate) <= options.max_len):
                        continue
                    if options.contains and not all(
                        frag in candidate for frag in options.contains
                    ):
                        continue
                    if dedupe:
                        if candidate in seen:
                            continue
                        seen.add(candidate)
                        if len(seen) >= options.dedupe_capacity:
                            dedupe = False
                            seen.clear()
                    emitted += 1
                    yield candidate
                    if options.max_candidates and emitted >= options.max_candidates:
                        return


def write_template_wordlist(
    templates: Sequence[str],
    profile: SmartProfile,
    dates: Sequence[dt.date],
    options: PatternOptions,
    output_path: str,
    buffer_size: int = 1 << 16,
) -> Dict[str, Any]:
    """Stream template candidates to disk and return generation metrics."""
    start = time.perf_counter()
    total = 0
    total_entropy = 0.0
    warnings: List[str] = []

    target_dir = os.path.dirname(os.path.abspath(output_path))
    if target_dir and not os.path.exists(target_dir):
        os.makedirs(target_dir, exist_ok=True)

    with open(output_path, "w", encoding="utf-8", buffering=buffer_size) as handle:
        for candidate in expand_templates(templates, profile, dates, options, warnings):
            handle.write(candidate + "\n")
            total += 1
            total_entropy += len(candidate) * math.log2(62)

    if total == 0 and warnings:
        raise PatternError("; ".join(warnings[:5]))

    elapsed = time.perf_counter() - start
    return {
        "total_words": total,
        "elapsed_seconds": elapsed,
        "avg_entropy": total_entropy / total if total else 0.0,
        "output_path": os.path.abspath(output_path),
        "file_size_bytes": os.path.getsize(output_path),
        "estimated": estimate_templates(templates, profile, dates, options),
        "templates": list(templates),
        "warnings": warnings,
    }


# --------------------------------------------------------------------------- #
# Presets
# --------------------------------------------------------------------------- #

PRESET_TEMPLATES: Dict[str, List[str]] = {
    "date": [
        "{date}",
    ],
    "date-components": [
        "{dd}{mm}{yyyy}",
        "{d}{m}{yyyy}",
        "{yyyy}{mm}{dd}",
        "{dd}{mm}{yy}",
        "{dd}{sep}{mm}{sep}{yyyy}",
        "{d}{sep}{m}{sep}{yyyy}",
        "{mon}{sep}{dd}{yyyy}",
        "{dd}{sep}{mon}{yyyy}",
        "{month}{sep}{dd}{yyyy}",
    ],
    "name-date": [
        "{name}{date}",
        "{name}{sep}{date}",
        "{date}{sep}{name}",
        "{name}{sep}{surname}{sep}{date}",
        "{date}{sep}{name}{sep}{surname}",
    ],
    "name-date-special": [
        "{name}{sep}{date}{special}",
        "{name}{sep}{surname}{sep}{date}{special}",
        "{name}{dd}{sep}{mm}{sep}{surname}{yyyy}{special}",
    ],
    "initials": [
        "{initial}{surname}{date}",
        "{initial}{sep}{surname}{sep}{date}",
        "{ninitial}{sep}{surname}{sep}{date}{special}",
    ],
}

PRESET_DESCRIPTIONS: Dict[str, str] = {
    "date": "Whole date strings only, in the selected --date-format layouts.",
    "date-components": "Date components in every common order (DDMMYYYY, YYYYMMDD, ...).",
    "name-date": "Name + date, surname + date, and both orders.",
    "name-date-special": "Name/date/surname composites with a trailing special character.",
    "initials": "Initial + surname + date, with optional special character.",
}


# --------------------------------------------------------------------------- #
# Presentation helpers
# --------------------------------------------------------------------------- #


def token_lines() -> List[str]:
    """Human-readable token registry (used by --list-tokens and the TUI)."""
    lines = []
    for spec in TOKEN_SPECS:
        example = f"  e.g. {spec.example}" if spec.example else ""
        lines.append(f"  {{{spec.name:9s}}} {spec.description}{example}")
    lines.append("")
    lines.append("  Aliases: " + ", ".join(
        f"{alias}->{target}" for alias, target in sorted(TOKEN_ALIASES.items())
    ))
    lines.append("  Modifiers: |cases |leet |lower |upper |cap |title |swap |rev |first |last |nospace |trim |underscore")
    lines.append("  Date formats: " + ", ".join(DEFAULT_DATE_FORMATS))
    lines.append("  Escape literal braces as {{ and }}.")
    return lines


def parts_to_template(parts: Iterable[str]) -> str:
    """Convert ``name,dd,_,mm`` into ``{name}{dd}_{mm}``."""
    output: List[str] = []
    for raw in parts:
        part = str(raw).strip()
        if not part:
            continue
        if part.startswith("{") and part.endswith("}"):
            output.append(part)
            continue
        if canonical_token(part):
            output.append("{" + canonical_token(part) + "}")
        else:
            output.append(part.replace("{", "{{").replace("}", "}}"))
    if not output:
        raise PatternError("the pattern is empty; add at least one part")
    return "".join(output)


def describe_templates(templates: Sequence[str]) -> str:
    return ", ".join(templates)


# --------------------------------------------------------------------------- #
# Interactive composer (CLI --compose)
# --------------------------------------------------------------------------- #


def _prompt(console, label: str, default: str = "") -> str:
    try:
        from rich.prompt import Prompt
    except ImportError:  # pragma: no cover
        Prompt = None
    if console is not None and Prompt is not None:
        value = Prompt.ask(label, default=default or None)
    else:
        suffix = f" [{default}]" if default else ""
        value = input(f"{label}{suffix}: ")
        if not value.strip() and default:
            value = default
    value = (value or "").strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1].strip()
    return value


def _confirm(console, label: str, default: bool = False) -> bool:
    try:
        from rich.prompt import Confirm
    except ImportError:  # pragma: no cover
        Confirm = None
    if console is not None and Confirm is not None:
        return Confirm.ask(label, default=default)
    suffix = " [Y/n]" if default else " [y/N]"
    answer = input(f"{label}{suffix}: ").strip().lower()
    if not answer:
        return default
    return answer in ("y", "yes", "1", "true")


def compose_template(console=None, defaults: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Interactive pattern builder used by ``smart --compose``.

    Returns a dict with ``template``, ``date_formats``, ``case_variants``,
    ``leet``, ``permute`` and optional identity overrides (``names``,
    ``surnames``, ``nicknames``, ``dates``).
    """
    defaults = defaults or {}

    if console is not None:
        console.print("\n[bold cyan]Pattern composer[/bold cyan] — build the exact shape you need.\n")
        console.print("[bold]Tokens[/bold]")
        for line in token_lines():
            console.print(line)
        console.print("")

    names = _prompt(console, "First name(s), comma-separated (empty=skip)",
                    ", ".join(defaults.get("names") or []))
    surnames = _prompt(console, "Surname(s), comma-separated (empty=skip)",
                       ", ".join(defaults.get("surnames") or []))
    nicknames = _prompt(console, "Nickname(s), comma-separated (empty=skip)",
                        ", ".join(defaults.get("nicknames") or []))
    dates = _prompt(console, "Date(s), any format, comma-separated (empty=skip)",
                    ", ".join(defaults.get("dates") or []))

    console and console.print(
        "\n[bold]Ordered pattern parts[/bold] — tokens or literal text, separated by commas."
    )
    console and console.print(
        "Example: [yellow]name,dd,_,mm,surname,yyyy,special[/yellow]"
    )
    raw_parts = _prompt(console, "Pattern parts")
    if not raw_parts:
        raise PatternError("no pattern parts supplied")
    template = parts_to_template(raw_parts.split(","))

    formats = ""
    if "{date" in template:
        formats = _prompt(
            console,
            "Date formats for {date} (comma-separated aliases or strftime)",
            "ddmmyyyy,dd-mm-yyyy,yyyymmdd",
        )

    return {
        "template": template,
        "date_formats": _split_values(formats),
        "case_variants": _confirm(console, "Add lower/UPPER/Cap case variants?", False),
        "leet": _confirm(console, "Add leet-speak variants (a->4, e->3, ...)?", False),
        "permute": _confirm(console, "Permute the part order (all combinations)?", False),
        "names": _split_values(names),
        "surnames": _split_values(surnames),
        "nicknames": _split_values(nicknames),
        "dates": _split_values(dates),
    }
