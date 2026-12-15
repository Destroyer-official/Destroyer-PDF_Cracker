"""
Destroyer PDF Security Suite - Password Forge & Candidate Generation Engine
Builds targeted password candidates (dates, masks, numeric ranges, wordlist
mutations, templates) and generates high-entropy random passwords.

The generator is designed for authorized document recovery: it produces
candidates lazily so multi-million spaces can be streamed to workers without
exhausting memory.
"""

from __future__ import annotations

import datetime as _dt
import itertools
import math
import os
import re
import secrets
import string
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

# --------------------------------------------------------------------------- #
# Date format handling
# --------------------------------------------------------------------------- #

DATE_FORMAT_ALIASES: Dict[str, str] = {
    # Common DOB / incorporation layouts (India-first ordering)
    "ddmmyyyy": "%d%m%Y",
    "ddmmyy": "%d%m%y",
    "yyyymmdd": "%Y%m%d",
    "yymmdd": "%y%m%d",
    "mmddyyyy": "%m%d%Y",
    "mmddyy": "%m%d%y",
    "dd-mm-yyyy": "%d-%m-%Y",
    "dd/mm/yyyy": "%d/%m/%Y",
    "dd.mm.yyyy": "%d.%m.%Y",
    "dd-mm-yy": "%d-%m-%y",
    "dd/mm/yy": "%d/%m/%y",
    "dd.mm.yy": "%d.%m.%y",
    "yyyy-mm-dd": "%Y-%m-%d",
    "yyyy/mm/dd": "%Y/%m/%d",
    "ddmonyyyy": "%d%b%Y",
    "ddmonthyyyy": "%d%B%Y",
    "yyyymm": "%Y%m",
    "mmmyyyy": "%b%Y",
    "dmyyyy": "%d%m%Y",
}

DEFAULT_DATE_FORMATS: Tuple[str, ...] = (
    "ddmmyyyy",
    "ddmmyy",
    "yyyymmdd",
    "dd-mm-yyyy",
    "dd/mm/yyyy",
    "dd.mm.yyyy",
    "dd-mm-yy",
    "dd/mm/yy",
)

# PAN identifiers look like ABCDE1234F; coupon numbers like A123456789
PAN_PATTERN = re.compile(r"(?<![A-Z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Z0-9])")
COUPON_PATTERN = re.compile(r"(?<![A-Z0-9])[A-Z]\d{9}(?![A-Z0-9])")

# --------------------------------------------------------------------------- #
# Character sets for mask mode
# --------------------------------------------------------------------------- #

MASK_CHARSETS: Dict[str, str] = {
    "d": string.digits,
    "l": string.ascii_lowercase,
    "u": string.ascii_uppercase,
    "a": string.ascii_letters + string.digits,
    "s": "!@#$%^&*()-_=+[]{};:,.?/",
    "h": "0123456789abcdef",
    "p": string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{};:,.?/",
}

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

COMMON_SUFFIXES: Tuple[str, ...] = (
    "",
    "1",
    "12",
    "123",
    "1234",
    "12345",
    "007",
    "01",
    "!",
    "@",
    "#",
    # v3.0: years appended dynamically (current-2 .. current+4) — no hardcoded
    # end year, so suffixes stay correct through 2030 without edits.
    *tuple(str(_y) for _y in range(_dt.date.today().year - 2, _dt.date.today().year + 5)),
    "123!",
    "@123",
)

# Small embedded corpus for the "common passwords" and passphrase modes.
COMMON_PASSWORDS: Tuple[str, ...] = (
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234",
    "111111", "1234567", "dragon", "123123", "abc123", "000000", "iloveyou",
    "admin", "letmein", "monkey", "password1", "welcome", "sunshine",
    "princess", "football", "charlie", "aa123456", "donald", "password123",
    "qwerty123", "1q2w3e4r", "qwertyuiop", "asdfghjkl", "zxcvbnm", "987654321",
    "1234567890", "0987654321", "112233", "121212", "654321", "666666",
    "888888", "999999", "147258369", "test", "test123", "user", "guest",
    "root", "toor", "pass", "pass123", "mypassword", "secret", "changeme",
    "india", "bharat", "indian", "pan", "pan123", "pan@123", "pancard",
    "aadhaar", "aadhar", "uidai", "income", "tax", "incometax", "nsdl",
    "utiitsl", "epan", "myPan", "mydob", "dob", "dob@123",
    "january", "february", "march", "april", "may", "june", "july",
    "august", "september", "october", "november", "december",
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday",
    "sunday", "summer", "winter", "spring", "autumn", "krishna", "shiva",
    "ganesh", "rama", "radha", "sita", "amit", "rahul", "priya", "pooja",
    "anita", "sunita", "ravi", "rakesh", "sanjay", "deepak", "arjun",
)

PASSPHRASE_WORDS: Tuple[str, ...] = (
    "acorn", "amber", "anchor", "apple", "arrow", "atlas", "autumn", "badge",
    "bamboo", "beacon", "berry", "bison", "blaze", "bloom", "bolt", "breeze",
    "bridge", "bronze", "brook", "cabin", "cactus", "candle", "canyon",
    "cedar", "chalk", "cherry", "cobalt", "comet", "copper", "coral", "crane",
    "crystal", "crimson", "dawn", "delta", "denim", "desert", "dolphin",
    "dragon", "dune", "eagle", "echo", "ember", "falcon", "feather", "fern",
    "flint", "forest", "frost", "galaxy", "garnet", "glacier", "glade",
    "granite", "grape", "harbor", "hazel", "heron", "hollow", "honey",
    "indigo", "island", "ivory", "jade", "jasmine", "jungle", "kettle",
    "koala", "lagoon", "lantern", "lemon", "lilac", "linen", "lunar",
    "magnet", "maple", "marble", "meadow", "meteor", "mint", "mist",
    "monsoon", "moss", "nebula", "nectar", "nickel", "north", "oak", "oasis",
    "ocean", "olive", "onyx", "opal", "orchid", "otter", "pearl", "pebble",
    "pepper", "pine", "planet", "plum", "prairie", "quartz", "quill",
    "raven", "reef", "river", "robin", "rocket", "saffron", "sage", "sail",
    "sapphire", "scarlet", "shadow", "silver", "sky", "slate", "snow",
    "solar", "sparrow", "spruce", "star", "stone", "storm", "summit",
    "sunset", "thunder", "tiger", "timber", "topaz", "trail", "tulip",
    "tundra", "turquoise", "valley", "velvet", "violet", "vortex", "walnut",
    "willow", "winter", "wolf", "zephyr", "zinc",
)


def resolve_date_format(spec: str) -> str:
    """Accepts an alias ("ddmmyyyy") or a raw strftime pattern ("%d%m%Y")."""
    key = spec.strip()
    return DATE_FORMAT_ALIASES.get(key.lower(), key)


def parse_iso_date(value: str) -> _dt.date:
    return _dt.datetime.strptime(value.strip(), "%Y-%m-%d").date()


def iter_dates(
    start: _dt.date,
    end: _dt.date,
    formats: Sequence[str] = DEFAULT_DATE_FORMATS,
) -> Iterator[str]:
    """Yields every calendar date rendered in every requested format."""
    resolved = [resolve_date_format(f) for f in formats]
    day = start
    one_day = _dt.timedelta(days=1)
    while day <= end:
        for fmt in resolved:
            yield day.strftime(fmt)
        day += one_day


def iter_templates(
    templates: Sequence[str],
    values: Dict[str, Sequence[str]],
) -> Iterator[str]:
    """
    Expands templates such as "{name}{dd}{mm}{yyyy}".

    Every placeholder must resolve to a list of values; the cartesian product
    across the template's placeholders is emitted.
    """
    for template in templates:
        keys = re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", template)
        if not keys:
            yield template
            continue
        pools = []
        for key in keys:
            pool = values.get(key)
            if not pool:
                raise ValueError(f"Template placeholder '{{{key}}}' has no values")
            pools.append(list(pool))
        for combo in itertools.product(*pools):
            yield template.format(**dict(zip(keys, combo)))


def iter_mask(pattern: str) -> Iterator[str]:
    """
    Expands a mask like "?u?l?l?l?d?d?d?d" or "19?d?d" into candidate strings.

    Tokens: ?d digits, ?l lowercase, ?u uppercase, ?a alphanumeric,
    ?s symbols, ?h hex, ?p printable, ?? a literal question mark.
    """
    positions: List[Sequence[str]] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            positions.append((pattern[i + 1],))
            i += 2
            continue
        if ch == "?":
            if i + 1 >= len(pattern):
                positions.append(("?",))
                i += 1
                continue
            token = pattern[i + 1]
            if token == "?":
                positions.append(("?",))
            elif token in MASK_CHARSETS:
                positions.append(MASK_CHARSETS[token])
            else:
                raise ValueError(f"Unknown mask token '?{token}'")
            i += 2
            continue
        positions.append((ch,))
        i += 1
    for combo in itertools.product(*positions):
        yield "".join(combo)


def mask_space(pattern: str) -> int:
    """Number of candidates a mask expands to."""
    total = 1
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            i += 2
            continue
        if ch == "?" and i + 1 < len(pattern):
            token = pattern[i + 1]
            if token == "?":
                pass
            elif token in MASK_CHARSETS:
                total *= len(MASK_CHARSETS[token])
            else:
                raise ValueError(f"Unknown mask token '?{token}'")
            i += 2
            continue
        i += 1
    return total


def iter_numeric_range(
    start: int,
    end: int,
    width: Optional[int] = None,
    prefix: str = "",
    suffix: str = "",
) -> Iterator[str]:
    """Yields zero-padded numbers in [start, end] with optional affixes."""
    for value in range(start, end + 1):
        text = str(value).zfill(width) if width else str(value)
        yield f"{prefix}{text}{suffix}"


def leet_variants(word: str) -> Iterator[str]:
    """Yields the word plus common 1337 substitutions (one per variant)."""
    yield word
    lowered = word.lower()
    full = "".join(LEET_MAP.get(c, [c])[0] for c in lowered)
    if full != lowered:
        yield full
    for index, char in enumerate(lowered):
        replacements = LEET_MAP.get(char)
        if not replacements:
            continue
        for replacement in replacements:
            yield lowered[:index] + replacement + lowered[index + 1:]


def mutate_word(word: str, suffixes: Sequence[str] = COMMON_SUFFIXES) -> Iterator[str]:
    """Yields case, leet and suffix mutations for a base word."""
    base = word.strip()
    if not base:
        return
    forms = {base, base.lower(), base.upper(), base.capitalize(), base.swapcase()}
    for form in list(forms):
        forms.update(leet_variants(form))
    for form in forms:
        for suffix in suffixes:
            yield f"{form}{suffix}"


def iter_wordlist(
    path: str,
    mutate: bool = True,
    suffixes: Sequence[str] = COMMON_SUFFIXES,
) -> Iterator[str]:
    """Streams a wordlist, optionally applying mutation rules."""
    with open(path, "r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            word = line.strip()
            if not word or word.startswith("#"):
                continue
            if mutate:
                yield from mutate_word(word, suffixes)
            else:
                yield word


def iter_seed_variants(seeds: Iterable[str]) -> Iterator[str]:
    """Case and separator variants for identifiers such as PAN or coupon IDs."""
    for seed in seeds:
        clean = seed.strip()
        if not clean:
            continue
        yield clean
        yield clean.lower()
        yield clean.upper()
        yield clean.capitalize()
        yield clean.replace("-", "")
        yield clean.replace(" ", "")
        yield re.sub(r"[^A-Za-z0-9]", "", clean)


def identifiers_from_text(text: str) -> List[str]:
    """Extracts PAN / coupon-like tokens from a filename or note."""
    found = PAN_PATTERN.findall(text.upper()) + COUPON_PATTERN.findall(text.upper())
    # Preserve order, drop duplicates
    return list(dict.fromkeys(found))


class PasswordForge:
    """
    Streaming candidate builder with optional de-duplication.

    Each generator method returns an iterator; feed several of them into
    :meth:`chain` to obtain a single de-duplicated candidate stream.
    """

    def __init__(self, dedupe: bool = True, dedupe_limit: int = 2_000_000):
        self.dedupe = dedupe
        self.dedupe_limit = dedupe_limit

    # -- individual sources --------------------------------------------------

    def dates(
        self,
        start: _dt.date,
        end: _dt.date,
        formats: Sequence[str] = DEFAULT_DATE_FORMATS,
    ) -> Iterator[str]:
        return iter_dates(start, end, formats)

    def mask(self, pattern: str) -> Iterator[str]:
        return iter_mask(pattern)

    def numbers(
        self,
        start: int,
        end: int,
        width: Optional[int] = None,
        prefix: str = "",
        suffix: str = "",
    ) -> Iterator[str]:
        return iter_numeric_range(start, end, width, prefix, suffix)

    def templates(self, templates: Sequence[str], values: Dict[str, Sequence[str]]) -> Iterator[str]:
        return iter_templates(templates, values)

    def wordlist(
        self,
        path: str,
        mutate: bool = True,
        suffixes: Sequence[str] = COMMON_SUFFIXES,
    ) -> Iterator[str]:
        return iter_wordlist(path, mutate, suffixes)

    def common(self) -> Iterator[str]:
        for entry in COMMON_PASSWORDS:
            yield entry
            yield entry.capitalize()
            yield entry.upper()

    def seeds(self, seeds: Iterable[str]) -> Iterator[str]:
        return iter_seed_variants(seeds)

    # -- composition ---------------------------------------------------------

    def chain(self, *sources: Iterator[str]) -> Iterator[str]:
        """Yields sources in order, removing duplicates when enabled."""
        seen: set[str] = set()
        for source in sources:
            for candidate in source:
                if not candidate:
                    continue
                if not self.dedupe:
                    yield candidate
                    continue
                if len(seen) >= self.dedupe_limit:
                    # Safety valve: stop paying for de-duplication on huge runs.
                    seen.clear()
                    self.dedupe = False
                    yield candidate
                    continue
                if candidate in seen:
                    continue
                seen.add(candidate)
                yield candidate

    # -- strong random generation -------------------------------------------

    @staticmethod
    def random_password(
        length: int = 20,
        symbols: bool = True,
        allow_ambiguous: bool = False,
    ) -> str:
        """Cryptographically strong random password with every class present."""
        lower = string.ascii_lowercase
        upper = string.ascii_uppercase
        digits = string.digits
        specials = "!@#$%^&*()-_=+[]{};:,.?/"
        if not allow_ambiguous:
            for chars in ("O0Il1|`'\"{}[]"):
                lower = lower.translate({ord(c): None for c in chars})
                upper = upper.translate({ord(c): None for c in chars})
                digits = digits.translate({ord(c): None for c in chars})
                specials = specials.translate({ord(c): None for c in chars})
        pool = lower + upper + digits + (specials if symbols else "")
        if length < 4:
            raise ValueError("Password length must be at least 4")
        chars = [
            secrets.choice(lower),
            secrets.choice(upper),
            secrets.choice(digits),
        ]
        if symbols:
            chars.append(secrets.choice(specials))
        chars.extend(secrets.choice(pool) for _ in range(length - len(chars)))
        secrets.SystemRandom().shuffle(chars)
        return "".join(chars)

    @staticmethod
    def random_passphrase(
        words: int = 5,
        separator: str = "-",
        capitalize: bool = True,
        add_number: bool = True,
    ) -> str:
        """Diceware-style passphrase built from the embedded word corpus."""
        if words < 2:
            raise ValueError("Passphrase needs at least 2 words")
        picks = [secrets.choice(PASSPHRASE_WORDS) for _ in range(words)]
        if capitalize:
            picks = [word.capitalize() for word in picks]
        if add_number:
            picks.append(str(secrets.randbelow(100)))
        return separator.join(picks)

    @staticmethod
    def passphrase_entropy(words: int, separator: str = "-", capitalize: bool = False,
                           add_number: bool = False) -> float:
        bits = words * math.log2(len(PASSPHRASE_WORDS))
        if capitalize:
            bits += words  # ~1 bit per capitalisation choice
        if add_number:
            bits += math.log2(100)
        return bits

    @staticmethod
    def random_entropy(length: int, symbols: bool = True) -> float:
        pool = 62 + (len("!@#$%^&*()-_=+[]{};:,.?/") if symbols else 0)
        return length * math.log2(pool)
