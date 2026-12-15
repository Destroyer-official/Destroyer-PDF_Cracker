"""Trainable PCFG + Markov password-guessing engine (v3.0).

Research basis (see RESEARCH_2027_2030.md):
  * Weir et al. PCFG segmentation (L/D/S structures + terminal probabilities),
    as productised by hashcat 8.x's PCFG attack (``-a 4``): candidates are
    emitted in descending probability order instead of file order.
  * KAPG (arXiv:2510.23036, 2025): a 4th-order Markov generator with backoff
    plus *external knowledge* injection.  Here that is simplified to a
    second-order Markov model with backoff, and knowledge terms (trending
    words, profile tokens such as names/dates) injected as terminals with a
    probability boost instead of retraining.
  * Semantically-enhanced PCFG (IEEE TDSC 2025): years and keyboard walks are
    first-class segment types (``Y`` / ``K``), matching hashcat's ruleset
    layout so a trained model exports directly to ``hashcat -a 4``.

The model is trained from any text corpus (one password per line, optionally
``count:password`` when ``weighted=True``).  Generation is best-first: a heap
merges per-structure combinations ordered by ``P(structure) * prod P(terminal)``
so the most likely guesses always come first.
"""

from __future__ import annotations

import heapq
import math
import os
import random
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

__all__ = [
    "KEYBOARD_ROWS",
    "PCFGError",
    "PCFGModel",
    "Segment",
    "segment_password",
    "train_pcfg",
    "train_pcfg_from_file",
    "write_wordlist",
]

_KEYBOARD_ROWS = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "qazwsxedc",
    "1qaz2wsx",
    "!@#$%^&*()",
)
KEYBOARD_ROWS = _KEYBOARD_ROWS

_YEAR_RE = re.compile(r"(?:19|20)\d\d")


class PCFGError(ValueError):
    """Raised for training / generation problems."""


@dataclass(frozen=True)
class Segment:
    """One typed run inside a segmented password."""

    kind: str  # L (alpha), D (digits), S (symbols), Y (year), K (keyboard walk)
    text: str  # as seen in training (original case preserved for L)

    @property
    def length(self) -> int:
        return len(self.text)

    @property
    def key(self) -> Tuple[str, int]:
        return (self.kind, len(self.text))

    @property
    def lower(self) -> str:
        return self.text.lower()

    @property
    def cap_pattern(self) -> str:
        """U/L mask for alphabetic segments (other kinds: empty)."""
        if self.kind != "L":
            return ""
        return "".join("U" if ch.isupper() else "L" for ch in self.text)


def _is_keyboard_walk(text: str) -> bool:
    lowered = text.lower()
    if len(lowered) < 4:
        return False
    for row in _KEYBOARD_ROWS:
        if lowered in row or lowered in row[::-1]:
            return True
    return False


def segment_password(password: str) -> Tuple[Segment, ...]:
    """Split a password into typed runs: years, keyboard walks, alpha/digit/symbol."""
    segments: List[Segment] = []
    index = 0
    text = password
    while index < len(text):
        remainder = text[index:]
        year = _YEAR_RE.match(remainder)
        if year and (len(remainder) == 4 or not remainder[4].isdigit()):
            segments.append(Segment("Y", year.group(0)))
            index += 4
            continue
        ch = text[index]
        if ch.isalpha():
            end = index + 1
            while end < len(text) and text[end].isalpha():
                end += 1
            run = text[index:end]
            kind = "K" if _is_keyboard_walk(run) else "L"
            segments.append(Segment(kind, run))
            index = end
        elif ch.isdigit():
            end = index + 1
            while end < len(text) and text[end].isdigit():
                end += 1
            segments.append(Segment("D", text[index:end]))
            index = end
        else:
            end = index + 1
            while end < len(text) and not text[end].isalnum():
                end += 1
            segments.append(Segment("S", text[index:end]))
            index = end
    return tuple(segments)


def _apply_cap(word_lower: str, pattern: str) -> str:
    if not pattern or len(pattern) != len(word_lower):
        return word_lower
    return "".join(
        ch.upper() if mark == "U" else ch.lower()
        for ch, mark in zip(word_lower, pattern)
    )


@dataclass
class PCFGModel:
    """Trained structure + terminal probabilities."""

    structure_counts: Counter = field(default_factory=Counter)
    # (kind, length) -> Counter of terminal values.  For L the value is
    # (lower_word, cap_pattern); other kinds store the raw text.
    terminals: Dict[Tuple[str, int], Counter] = field(default_factory=lambda: defaultdict(Counter))
    total: int = 0
    source_passwords: int = 0

    # -- training ------------------------------------------------------------

    def train_one(self, password: str, weight: int = 1) -> None:
        if not password or weight <= 0:
            return
        segments = segment_password(password)
        if not segments:
            return
        self.source_passwords += 1
        self.total += weight
        self.structure_counts[tuple(seg.key for seg in segments)] += weight
        for seg in segments:
            value = (seg.lower, seg.cap_pattern) if seg.kind == "L" else seg.text
            self.terminals[seg.key][value] += weight

    def train(self, passwords: Iterable[str], weighted: bool = False) -> "PCFGModel":
        for line in passwords:
            password = str(line).rstrip("\n")
            if not password and not weighted:
                continue
            weight = 1
            if weighted:
                head, sep, tail = password.partition(":")
                if sep and head.isdigit() and tail:
                    weight, password = int(head), tail
            self.train_one(password, weight)
        return self

    @classmethod
    def from_file(cls, path: str, weighted: bool = False) -> "PCFGModel":
        model = cls()
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            model.train(handle, weighted=weighted)
        if not model.total:
            raise PCFGError(f"no usable passwords found in {path}")
        return model

    # -- knowledge augmentation (KAPG-style external terms) -------------------

    def add_knowledge(self, terms: Iterable[str], boost: int = 50) -> int:
        """Inject external/profile knowledge as terminals and whole structures.

        ``boost`` is a pseudo-count: large enough that profile names/dates and
        trending terms surface early, small enough not to swamp trained mass.
        Returns the number of terms added.
        """
        added = 0
        for term in terms:
            term = str(term).strip()
            if not term:
                continue
            added += 1
            segments = segment_password(term)
            if not segments:
                continue
            self.structure_counts[tuple(seg.key for seg in segments)] += boost
            self.total += boost
            for seg in segments:
                value = (seg.lower, seg.cap_pattern) if seg.kind == "L" else seg.text
                self.terminals[seg.key][value] += boost
        return added

    # -- probabilities --------------------------------------------------------

    def structure_probability(self, structure) -> float:
        return self.structure_counts[structure] / self.total if self.total else 0.0

    def terminal_choices(self, key: Tuple[str, int]) -> List[Tuple[object, float]]:
        counter = self.terminals.get(key)
        if not counter:
            return []
        total = sum(counter.values())
        choices = [(value, count / total) for value, count in counter.items()]
        choices.sort(key=lambda item: -item[1])
        return choices

    def estimate_space(self) -> int:
        """Total distinct candidates (structure x terminal combinations)."""
        space = 0
        for structure, _count in self.structure_counts.items():
            combos = 1
            for key in structure:
                combos *= max(1, len(self.terminals.get(key, {})))
            space += combos
        return space

    # -- generation -----------------------------------------------------------

    def _structure_candidates(self, structure, choices_per_segment):
        """Yield (logprob, candidate) for one structure, best first (no cap)."""
        if any(not choices for choices in choices_per_segment):
            return
        base_log = math.log(self.structure_probability(structure) or 1e-300)
        start = tuple(0 for _ in structure)

        def render(indices) -> str:
            parts = []
            for pos, idx in enumerate(indices):
                value = choices_per_segment[pos][idx][0]
                if structure[pos][0] == "L":
                    word, pattern = value  # type: ignore[misc]
                    parts.append(_apply_cap(word, pattern))
                else:
                    parts.append(str(value))
            return "".join(parts)

        def logprob(indices) -> float:
            total = base_log
            for pos, idx in enumerate(indices):
                total += math.log(choices_per_segment[pos][idx][1] or 1e-300)
            return total

        heap: List[Tuple[float, int, Tuple[int, ...]]] = []
        counter = 0
        heapq.heappush(heap, (-logprob(start), counter, start))
        seen = {start}
        while heap:
            neg_log, _n, indices = heapq.heappop(heap)
            yield -neg_log, render(indices)
            for pos in range(len(indices)):
                if indices[pos] + 1 < len(choices_per_segment[pos]):
                    nxt = list(indices)
                    nxt[pos] += 1
                    nxt_t = tuple(nxt)
                    if nxt_t not in seen:
                        seen.add(nxt_t)
                        counter += 1
                        heapq.heappush(heap, (-logprob(nxt_t), counter, nxt_t))

    def generate(
        self,
        max_candidates: int = 0,
        contains: Sequence[str] = (),
        min_len: int = 1,
        max_len: int = 64,
    ) -> Iterator[str]:
        """Yield candidates in descending probability order (streaming)."""
        if not self.total:
            raise PCFGError("model is not trained")
        fragments = [str(f) for f in contains if str(f)]
        produced = 0
        seen: set = set()

        # One lazy iterator per structure, merged by a global heap on logprob.
        iterators = []
        heap: List[Tuple[float, int, str, Iterator]] = []
        ticket = 0
        for structure in self.structure_counts:
            choices = [self.terminal_choices(key) for key in structure]
            if any(not c for c in choices):
                continue
            iterator = self._structure_candidates(structure, choices)
            iterators.append(iterator)
            try:
                logp, candidate = next(iterator)
            except StopIteration:
                continue
            ticket += 1
            heapq.heappush(heap, (-logp, ticket, candidate, iterator))

        while heap:
            _neg, _t, candidate, iterator = heapq.heappop(heap)
            try:
                logp, nxt = next(iterator)
                ticket += 1
                heapq.heappush(heap, (-logp, ticket, nxt, iterator))
            except StopIteration:
                pass
            if candidate in seen:
                continue
            seen.add(candidate)
            if not (min_len <= len(candidate) <= max_len):
                continue
            if fragments and not all(frag in candidate for frag in fragments):
                continue
            yield candidate
            produced += 1
            if max_candidates and produced >= max_candidates:
                return

    # -- Markov fallback (novel strings, KAPG generator role) -----------------

    def markov_train(self, passwords: Iterable[str]) -> Dict[str, Counter]:
        """Second-order character transitions with start padding."""
        transitions: Dict[str, Counter] = defaultdict(Counter)
        self._markov = transitions  # type: ignore[attr-defined]
        for password in passwords:
            text = "##" + str(password).rstrip("\n")
            for index in range(2, len(text)):
                transitions[text[index - 2:index]][text[index]] += 1
            transitions[text[-2:]]["\n"] += 1  # end marker under padding key
        return transitions

    def generate_markov(
        self,
        count: int,
        seed: int = 0,
        min_len: int = 4,
        max_len: int = 20,
    ) -> Iterator[str]:
        transitions = getattr(self, "_markov", None)
        if not transitions:
            raise PCFGError("call markov_train() before generate_markov()")
        rng = random.Random(seed)
        emitted = 0
        attempts = 0
        while emitted < count and attempts < count * 50 + 100:
            attempts += 1
            context = "##"
            chars: List[str] = []
            while len(chars) < max_len:
                counter = transitions.get(context)
                if not counter:
                    # Back off one character, then to start context.
                    counter = transitions.get("#" + context[-1:])
                    if not counter:
                        break
                pool = list(counter.items())
                total = sum(c for _ch, c in pool)
                roll = rng.random() * total
                chosen = pool[-1][0]
                for ch, weight in pool:
                    roll -= weight
                    if roll <= 0:
                        chosen = ch
                        break
                if chosen == "\n":
                    break
                chars.append(chosen)
                context = (context + chosen)[-2:]
            candidate = "".join(chars)
            if min_len <= len(candidate) <= max_len:
                yield candidate
                emitted += 1

    # -- hashcat PCFG ruleset export -------------------------------------------

    def export_hashcat_ruleset(self, directory: str) -> Dict[str, int]:
        """Write a hashcat ``-a 4`` compatible ruleset directory.

        Layout: ``Grammar/grammar.txt`` plus ``Alpha/``, ``Capitalization/``,
        ``Digits/``, ``Years/``, ``Keyboard/``, ``Other/`` terminal files with
        ``value<TAB>probability`` lines (hashcat wiki, PCFG attack page).
        """
        os.makedirs(directory, exist_ok=True)
        dir_for = {"L": "Alpha", "D": "Digits", "Y": "Years", "K": "Keyboard", "S": "Other"}
        written: Dict[str, int] = {}

        for kind_dir in set(dir_for.values()) | {"Capitalization", "Grammar"}:
            os.makedirs(os.path.join(directory, kind_dir), exist_ok=True)

        grammar_lines: List[Tuple[str, float]] = []
        for structure, count in self.structure_counts.items():
            token = ""
            valid = True
            for kind, length in structure:
                if kind == "L":
                    token += f"C{length}A{length}"
                elif kind in dir_for:
                    token += f"{kind if kind != 'S' else 'O'}{length}"
                else:
                    valid = False
                    break
                if (kind, length) not in self.terminals:
                    valid = False
                    break
            if valid:
                grammar_lines.append((token, count / self.total))
        grammar_lines.sort(key=lambda item: -item[1])
        with open(os.path.join(directory, "Grammar", "grammar.txt"), "w", encoding="utf-8") as handle:
            for token, prob in grammar_lines:
                handle.write(f"{token}\t{prob:.17g}\n")
        written["Grammar/grammar.txt"] = len(grammar_lines)

        for (kind, length), counter in self.terminals.items():
            total = sum(counter.values())
            if kind == "L":
                words: Counter = Counter()
                caps: Counter = Counter()
                for (word, pattern), cnt in counter.items():
                    words[word] += cnt
                    caps[pattern or ("L" * length)] += cnt
                _write_terminal(directory, "Alpha", length, words, total)
                _write_terminal(directory, "Capitalization", length, caps, total)
                written[f"Alpha/{length}.txt"] = len(words)
                written[f"Capitalization/{length}.txt"] = len(caps)
            elif kind in dir_for:
                _write_terminal(directory, dir_for[kind], length, counter, total)
                written[f"{dir_for[kind]}/{length}.txt"] = len(counter)
        return written


def _write_terminal(directory: str, kind_dir: str, length: int, counter: Counter, total: int) -> None:
    path = os.path.join(directory, kind_dir, f"{length}.txt")
    total = total or sum(counter.values()) or 1
    with open(path, "w", encoding="utf-8") as handle:
        for value, count in counter.most_common():
            handle.write(f"{value}\t{count / total:.17g}\n")


def train_pcfg(passwords: Iterable[str], weighted: bool = False) -> PCFGModel:
    return PCFGModel().train(passwords, weighted=weighted)


def train_pcfg_from_file(path: str, weighted: bool = False) -> PCFGModel:
    return PCFGModel.from_file(path, weighted=weighted)


def write_wordlist(candidates: Iterable[str], output: str) -> int:
    count = 0
    with open(output, "w", encoding="utf-8", newline="\n") as handle:
        for candidate in candidates:
            handle.write(candidate + "\n")
            count += 1
    return count
