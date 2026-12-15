"""Hashcat-style mangling-rule engine (v3.0).

Implements the widely deployed hashcat / John rule language used by
best66, rockyou and dive rulesets, so existing ``.rule`` files work
unchanged with Destroyer's own recovery engine instead of requiring an
external cracker.  Rules are parsed once into callables; application is
streaming and de-duplicated (order = rule order, then word order).

Supported operations (hashcat rule syntax):
``: l u t c C r d f [ ] $ X ^ X sXY SXY @X k K iXN oXN T N D N xNM pN``
plus ``{``/``}`` (rotate left/right) and ``q`` (duplicate first character,
hashcat ``q`` duplicates).  Unknown operations raise :class:`ManglingError`
at parse time so a typo never silently degrades an attack.
"""

from __future__ import annotations

import datetime as _dt
from typing import Callable, Iterable, Iterator, List, Sequence

__all__ = [
    "BUILTIN_RULESETS",
    "ManglingError",
    "apply_rule",
    "apply_rules",
    "apply_rules_stream",
    "builtin_ruleset",
    "parse_rule",
    "parse_rules_file",
    "parse_rules_text",
]

RuleFn = Callable[[str], "str | None"]


class ManglingError(ValueError):
    """Raised for malformed or unsupported rule operations."""


def _toggle(text: str) -> str:
    return "".join(ch.upper() if ch.islower() else ch.lower() if ch.isupper() else ch for ch in text)


def parse_rule(rule: str) -> List[RuleFn]:
    """Parse one rule string into a list of single-operation functions."""
    ops: List[RuleFn] = []
    i = 0
    src = rule.strip()
    while i < len(src):
        op = src[i]
        i += 1
        if op == ":":
            ops.append(lambda w: w)
        elif op == "l":
            ops.append(lambda w: w.lower())
        elif op == "u":
            ops.append(lambda w: w.upper())
        elif op == "t":
            ops.append(_toggle)
        elif op == "c":
            ops.append(lambda w: w[:1].upper() + w[1:] if w else w)
        elif op == "C":
            ops.append(lambda w: w[:1].upper() + w[1:].lower() if w else w)
        elif op == "r":
            ops.append(lambda w: w[::-1])
        elif op == "d":
            ops.append(lambda w: w + w)
        elif op == "f":
            ops.append(lambda w: w + w[::-1])
        elif op == "[":
            ops.append(lambda w: w[1:] if len(w) > 1 else None)
        elif op == "]":
            ops.append(lambda w: w[:-1] if len(w) > 1 else None)
        elif op == "{":
            ops.append(lambda w: w[1:] + w[:1] if len(w) > 1 else w)
        elif op == "}":
            ops.append(lambda w: w[-1:] + w[:-1] if len(w) > 1 else w)
        elif op == "k":
            ops.append(lambda w: w[1] + w[0] + w[2:] if len(w) >= 2 else None)
        elif op == "K":
            ops.append(lambda w: w[:-2] + w[-1] + w[-2] if len(w) >= 2 else None)
        elif op == "q":
            ops.append(lambda w: w[0] + w if w else None)
        elif op == "$":
            if i >= len(src):
                raise ManglingError(f"rule {rule!r}: '$' needs a character")
            char = src[i]
            i += 1
            ops.append(lambda w, ch=char: w + ch)
        elif op == "^":
            if i >= len(src):
                raise ManglingError(f"rule {rule!r}: '^' needs a character")
            char = src[i]
            i += 1
            ops.append(lambda w, ch=char: ch + w)
        elif op in ("s", "S"):
            if i + 1 >= len(src):
                raise ManglingError(f"rule {rule!r}: '{op}' needs two characters")
            old, new = src[i], src[i + 1]
            i += 2
            if op == "s":
                ops.append(lambda w, o=old, n=new: w.replace(o, n) if o in w else None)
            else:
                ops.append(lambda w, o=old, n=new: w.replace(o, n, 1) if o in w else None)
        elif op == "@":
            if i >= len(src):
                raise ManglingError(f"rule {rule!r}: '@' needs a character")
            char = src[i]
            i += 1
            ops.append(lambda w, ch=char: w.replace(ch, "") if ch in w else None)
        elif op in ("D", "T"):
            if i >= len(src) or not src[i].isdigit():
                raise ManglingError(f"rule {rule!r}: '{op}' needs a position digit")
            pos = int(src[i])
            i += 1
            if op == "D":
                ops.append(lambda w, p=pos: w[:p] + w[p + 1:] if 0 <= p < len(w) else None)
            else:
                def _toggle_at(w, p=pos):
                    if not (0 <= p < len(w)):
                        return None
                    ch = w[p]
                    flipped = ch.upper() if ch.islower() else ch.lower()
                    return w[:p] + flipped + w[p + 1:]
                ops.append(_toggle_at)
        elif op == "x":
            if i + 1 >= len(src) or not src[i:i + 2].isdigit():
                raise ManglingError(f"rule {rule!r}: 'x' needs start+length digits")
            start, length = int(src[i]), int(src[i + 1])
            i += 2
            ops.append(lambda w, s=start, n=length: w[s:s + n] if len(w) >= s + 1 else None)
        elif op == "p":
            if i >= len(src) or not src[i].isdigit():
                raise ManglingError(f"rule {rule!r}: 'p' needs a count digit")
            count = int(src[i])
            i += 1
            ops.append(lambda w, n=count: w * n if n else None)
        elif op in ("i", "o"):
            if i + 1 >= len(src) or not src[i + 1].isdigit():
                raise ManglingError(f"rule {rule!r}: '{op}' needs char+position")
            char, pos = src[i], int(src[i + 1])
            i += 2
            if op == "i":
                ops.append(lambda w, ch=char, p=pos: w[:p] + ch + w[p:] if 0 <= p <= len(w) else None)
            else:
                ops.append(lambda w, ch=char, p=pos: w[:p] + ch + w[p + 1:] if 0 <= p < len(w) else None)
        else:
            raise ManglingError(f"rule {rule!r}: unsupported operation {op!r}")
    return ops


def apply_rule(word: str, rule: str) -> "str | None":
    """Apply one parsed rule; ``None`` means the rule rejects this word."""
    current: str | None = word
    for fn in parse_rule(rule):
        if current is None:
            return None
        current = fn(current)
    return current


def compile_rules(rules: Sequence[str]) -> List[List[RuleFn]]:
    return [parse_rule(rule) for rule in rules]


def apply_rules(word: str, rules: Sequence[str]) -> Iterator[str]:
    """Yield every output of ``rules`` applied to ``word`` (deduped, in order)."""
    seen = set()
    for ops in compile_rules(rules):
        current: "str | None" = word
        for fn in ops:
            if current is None:
                break
            current = fn(current)
        if current is not None and current not in seen:
            seen.add(current)
            yield current


def apply_rules_stream(
    words: Iterable[str],
    rules: Sequence[str],
    min_len: int = 1,
    max_len: int = 64,
    dedupe: bool = True,
) -> Iterator[str]:
    compiled = compile_rules(rules)
    seen: set = set()
    for word in words:
        base = str(word).rstrip("\n")
        if not base:
            continue
        for ops in compiled:
            current: "str | None" = base
            for fn in ops:
                if current is None:
                    break
                current = fn(current)
            if current is None or not (min_len <= len(current) <= max_len):
                continue
            if dedupe:
                if current in seen:
                    continue
                seen.add(current)
            yield current


def _current_year() -> int:
    return _dt.date.today().year


def builtin_ruleset(name: str = "best66-lite") -> List[str]:
    """Built-in rulesets modelled on hashcat's best66 / rockyou rules.

    Years are generated dynamically (current year -2 .. +4) so the set stays
    correct through 2030 without editing constants (v2 hardcoded 2025-2028).
    """
    key = name.strip().lower()
    year = _current_year()

    def app(suffix: str, prefix: str = "c") -> str:
        """Hashcat append syntax: each '$' takes exactly ONE character."""
        return prefix + "".join("$" + ch for ch in suffix)

    year_rules = [app(str(yy)) for yy in range(year - 2, year + 5)]
    if key in ("best66-lite", "best66"):
        rules = [
            ":", "l", "c", "u", "C",
            app("1"), app("12"), app("123"), app("1234"), "c$$",
            "c$!", app("!!", "c"), "c$#", "c$@",  # c$!! -> append '!' twice below via app
            "l$!", "l$1", app("123", "l"), "u$1", "u$!",
            app("2024"),
            "se3", "sa4", "so0", "si1", "sl1", "ss5", "st7", "s4a",
            "r", "d", "c$", "t",
            *year_rules,
        ]
        # de-duplicate preserving order ("c$!!" is not valid; drop bare multi-char appends)
        rules = [r for r in rules if r not in ("c$", "c$!!")]
        return list(dict.fromkeys(rules))
    if key in ("years", "year"):
        rules = [":", "c", "l", *year_rules]
        rules += [app(f"{y % 100:02d}") for y in range(year - 2, year + 5)]
        return list(dict.fromkeys(rules))
    if key in ("minimal",):
        return [":", "l", "c", "u"]
    if key in ("rockyou-lite", "rockyou"):
        rules = [
            ":", "l", "c", "C", "u", "t",
            app("1"), app("12"), app("123"), app("1234"), app("12345"), app("123456"),
            "c$0", app("007"), "c$$", "c$!", app("!!"), "c$@", "c$#",
            "sa4", "se3", "si1", "so0", "sl1",
            "r", "d", "f", "[", "]",
            *year_rules,
        ]
        return list(dict.fromkeys(rules))
    raise ManglingError(
        f"unknown built-in ruleset {name!r}; available: {', '.join(BUILTIN_RULESETS)}"
    )


BUILTIN_RULESETS: Sequence[str] = ("best66-lite", "rockyou-lite", "years", "minimal")


def parse_rules_text(text: str) -> List[str]:
    rules = []
    for line in text.splitlines():
        line = line.rstrip("\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        rules.append(line.strip())
    return rules


def parse_rules_file(path: str) -> List[str]:
    with open(path, "r", encoding="utf-8", errors="ignore") as handle:
        return parse_rules_text(handle.read())
