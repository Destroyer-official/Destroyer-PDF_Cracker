"""Multilingual keyboard-walk terminals (hashcat 8.1 parity, approximated).

Each layout is a tuple of four row strings with the *same physical
column counts* as the US layout -- (10, 9, 7, 10) for
``qwertyuiop`` / ``asdfghjkl`` / ``zxcvbnm`` / ``1234567890`` -- so a
character can be remapped between layouts by its physical
 ``(row, col)`` position (for example US ``y`` sits in the DE ``z``
position).

Non-US rows are **approximate standard rows, truncated to the US
column counts**: real keyboards have extra keys (e.g. the DE
``ü``/``ö``, the FR ``m``/``ù`` home-row keys, the extra Arabic/Thai
columns), which are omitted here so positions stay comparable.
Characters are the unshifted legends for each physical key; shifted
symbols are not represented and therefore report as unmappable in
:func:`remap_word`.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

__all__ = [
    "LAYOUTS",
    "layout_rows",
    "generate_walks",
    "remap_word",
    "walks_by_length",
    "walk_terminal_pool",
]

# Row lengths are (10, 9, 7, 10) for every layout: the US physical
# columns.  See module docstring for the truncation note.
LAYOUTS: Dict[str, Tuple[str, ...]] = {
    # US QWERTY (reference layout).
    "us": (
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
        "1234567890",
    ),
    # German QWERTZ: y/z swapped relative to US.
    "de": (
        "qwertzuiop",
        "asdfghjkl",
        "yxcvbnm",
        "1234567890",
    ),
    # French AZERTY (truncated: home-row m/ù and trailing keys omitted).
    "fr": (
        "azertyuiop",
        "qsdfghjkl",
        "wxcvbn,",
        "1234567890",
    ),
    # Czech QWERTZ-like layout (diacritic/dead keys omitted by truncation).
    "cz": (
        "qwertzuiop",
        "asdfghjkl",
        "yxcvbnm",
        "1234567890",
    ),
    # Russian ЙЦУКЕН.
    "ru": (
        "йцукенгшщз",
        "фывапролд",
        "ячсмить",
        "1234567890",
    ),
    # Arabic (approximate standard rows).
    "ar": (
        "ضصثقفغعهخح",
        "شسيبلاتنم",
        "ئءؤرزظط",
        "1234567890",
    ),
    # Greek (approximate; final top-row key is the tonos legend).
    "el": (
        "ςερτυθιοπ΄",
        "ασδφγηξκλ",
        "ζβνμχψω",
        "1234567890",
    ),
    # Hebrew (approximate standard rows).
    "he": (
        "קראטותןםפץ",
        "שדגכעיחלך",
        "זסבהנמצ",
        "1234567890",
    ),
    # Persian (approximate; Persian-specific گچپژ included).
    "fa": (
        "ضصثقگفعحخچ",
        "شسیبلاتنم",
        "پژکورآء",
        "1234567890",
    ),
    # Thai Kedmanee (approximate standard rows).
    "th": (
        "ๆไำพะัีรนย",
        "าวสฟกหงดบ",
        "มขคฃจชซ",
        "1234567890",
    ),
    # Vietnamese: QWERTY-based with ăâêôơưđ diacritic vowels folded
    # onto their base-letter keys (approximate; real boards use dead keys).
    "vi": (
        "qwêrtyưiôp",
        "ăâdfghjkl",
        "zxcvbơđ",
        "1234567890",
    ),
}


def _normalise(name: str) -> str:
    return str(name).strip().lower()


def layout_rows(name: str) -> Tuple[str, ...]:
    """Return the row tuple for ``name``.

    Raises ``ValueError`` (listing the available layouts) for an
    unknown layout name.
    """
    key = _normalise(name)
    if key not in LAYOUTS:
        available = ", ".join(sorted(LAYOUTS))
        raise ValueError(
            f"unknown keyboard layout {name!r}; available layouts: {available}"
        )
    return LAYOUTS[key]


def generate_walks(
    layout: str = "us", min_len: int = 4, max_len: int = 8
) -> List[str]:
    """All keyboard-row substrings of ``layout`` with lengths in range.

    Every row (including the digit row) contributes its substrings in
    both directions.  The result is deterministic and de-duplicated
    preserving first-seen order.
    """
    rows = layout_rows(layout)
    if min_len < 1:
        raise ValueError("min_len must be >= 1")
    if max_len < min_len:
        raise ValueError("max_len must be >= min_len")

    seen = set()
    walks: List[str] = []

    def _add(candidate: str) -> None:
        if candidate not in seen:
            seen.add(candidate)
            walks.append(candidate)

    for row in rows:
        for length in range(int(min_len), int(max_len) + 1):
            if length > len(row):
                continue
            for start in range(0, len(row) - length + 1):
                forward = row[start : start + length]
                _add(forward)
                _add(forward[::-1])
    return walks


def walks_by_length(
    layout: str = "us", min_len: int = 4, max_len: int = 8
) -> Dict[int, List[str]]:
    """Keyboard walks grouped by length: ``{length: [walks...]}``."""
    grouped: Dict[int, List[str]] = {}
    for walk in generate_walks(layout, min_len=min_len, max_len=max_len):
        grouped.setdefault(len(walk), []).append(walk)
    return grouped


def walk_terminal_pool(
    layout: str = "us", min_len: int = 4, max_len: int = 8
) -> Dict[int, List[str]]:
    """Alias for :func:`walks_by_length` (dict of length -> walks)."""
    return walks_by_length(layout, min_len=min_len, max_len=max_len)


def remap_word(
    word: str, from_layout: str, to_layout: str
) -> Optional[str]:
    """Remap ``word`` between layouts by physical (row, col) position.

    Returns ``None`` if any character is unmappable (not present in
    ``from_layout``, or its column does not exist in ``to_layout``).
    Letters are matched case-insensitively and the case is preserved
    when the target character has case.
    """
    source_rows = layout_rows(from_layout)
    target_rows = layout_rows(to_layout)

    position: Dict[str, Tuple[int, int]] = {}
    for r, row in enumerate(source_rows):
        for c, ch in enumerate(row):
            if ch not in position:
                position[ch] = (r, c)

    out: List[str] = []
    for ch in str(word):
        lookup = ch
        if lookup not in position:
            lowered = lookup.lower()
            if len(lowered) == 1 and lowered in position:
                lookup = lowered
            else:
                return None
        r, c = position[lookup]
        if r >= len(target_rows) or c >= len(target_rows[r]):
            return None
        mapped = target_rows[r][c]
        if lookup != ch and ch.isupper():
            mapped = mapped.upper()
        out.append(mapped)
    return "".join(out)
