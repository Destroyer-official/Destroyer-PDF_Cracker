"""Guess-number ordered merging of candidate streams (KAPSM-style).

Several generators (wordlists, PCFG/mangling output, profile variants,
...) each emit candidates in roughly ascending order of estimated
guessability.  A heap merge over the *heads* of those streams yields a
single stream ordered best-first -- weakest/most-likely passwords first --
without materialising any source in memory.

Exact global ordering assumes each source is itself roughly ascending in
``estimator(candidate) + source_offset``.  If a source is not sorted, the
merge still yields a valid, de-duplicated stream (it simply may not be in
perfect global order, because a candidate buried behind weaker items in
its own source cannot be seen until those items have been emitted).

No network access and no third-party dependencies are used here:
scoring is delegated to :mod:`strength_v2`.
"""

from __future__ import annotations

import hashlib
import heapq
import math
from dataclasses import dataclass
from functools import lru_cache
from typing import Callable, Iterable, Iterator, Mapping, Optional, Union

from strength_v2 import estimate_guesses

__all__ = [
    "EMPTY_CANDIDATE_GUESSES_LOG10",
    "RankedCandidate",
    "estimate_candidate_guesses",
    "merge_ranked_streams",
    "write_ranked",
]

#: log10-guesses assigned to the empty candidate.  ``estimate_guesses``
#: returns 1.0 guess for ``""`` (log10 == 0), which would incorrectly sort
#: an empty string first; instead an empty candidate is pushed to the very
#: end of the stream, at the maximum finite log10 range we report.
EMPTY_CANDIDATE_GUESSES_LOG10 = 308.0

_ESTIMATOR = Callable[[str], float]


@dataclass(frozen=True)
class RankedCandidate:
    """One candidate with its estimated guess number and origin."""

    candidate: str
    guesses_log10: float
    source: str


def _coerce_text(candidate: object) -> str:
    if candidate is None:
        return ""
    if isinstance(candidate, (bytes, bytearray)):
        return bytes(candidate).decode("utf-8", errors="ignore").rstrip("\r\n")
    text = candidate if isinstance(candidate, str) else str(candidate)
    return text.rstrip("\r\n")


@lru_cache(maxsize=65536)
def _estimate_cached(candidate: str, blocklist: object) -> float:
    if not candidate:
        return EMPTY_CANDIDATE_GUESSES_LOG10
    guesses, _shannon, _matches = estimate_guesses(candidate, blocklist)  # type: ignore[arg-type]
    if guesses == float("inf"):
        return EMPTY_CANDIDATE_GUESSES_LOG10
    try:
        value = math.log10(max(float(guesses), 1.0))
    except (TypeError, ValueError, OverflowError):
        return EMPTY_CANDIDATE_GUESSES_LOG10
    if math.isnan(value):
        return EMPTY_CANDIDATE_GUESSES_LOG10
    return min(value, EMPTY_CANDIDATE_GUESSES_LOG10)


def estimate_candidate_guesses(candidate: str, blocklist=None) -> float:
    """Return log10 of the estimated guess number for *candidate*.

    Delegates to :func:`strength_v2.estimate_guesses` (which returns a raw
    guess count) and converts to log10.  Results are cached (keyed by the
    candidate and the blocklist object), so a shared ``blocklist`` instance
    is reused rather than rebuilt per call and repeated candidates are not
    re-scored.  The empty candidate returns a large value
    (:data:`EMPTY_CANDIDATE_GUESSES_LOG10`) so it sorts last, instead of
    the raw estimator's misleading 0.0.
    """
    text = _coerce_text(candidate)
    if not text:
        return EMPTY_CANDIDATE_GUESSES_LOG10
    try:
        return _estimate_cached(text, blocklist)
    except TypeError:
        # An unhashable custom blocklist-like object: score without caching.
        guesses, _shannon, _matches = estimate_guesses(text, blocklist)
        if guesses == float("inf"):
            return EMPTY_CANDIDATE_GUESSES_LOG10
        return min(math.log10(max(float(guesses), 1.0)), EMPTY_CANDIDATE_GUESSES_LOG10)


def _normalise_score(value: object) -> float:
    try:
        score = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return EMPTY_CANDIDATE_GUESSES_LOG10
    if math.isnan(score):
        return EMPTY_CANDIDATE_GUESSES_LOG10
    return score


def merge_ranked_streams(
    sources: Mapping[str, Iterable[str]],
    max_candidates: int = 0,
    estimator: Optional[_ESTIMATOR] = None,
    source_offsets: Optional[Mapping[str, float]] = None,
) -> Iterator[RankedCandidate]:
    """Heap-merge *sources* best-first by estimated log10 guesses.

    Ordering key per candidate is ``estimator(candidate) + offset`` where
    the offset comes from *source_offsets* (default 0.0 per source); a
    negative offset promotes a source's candidates and a positive offset
    demotes them.  The yielded :attr:`RankedCandidate.guesses_log10` is the
    raw estimator value (without the offset) so callers can see the
    intrinsic estimate of the winning candidate.

    The merge is streaming: only the current head of each source is held
    in the heap, so arbitrarily large/infinite sources can be consumed
    lazily (subject to ``max_candidates``).  Exact ordering assumes each
    source is roughly ascending by the same key; otherwise a valid merged
    stream is still produced.  Candidates are de-duplicated across (and
    within) sources: the copy with the lowest effective estimate wins,
    and on ties the earliest source in mapping order wins.

    ``max_candidates=0`` (the default) exhausts all sources; any positive
    value bounds the number of yielded candidates.
    """
    estimator_fn: _ESTIMATOR = estimator if estimator is not None else estimate_candidate_guesses
    offsets: Mapping[str, float] = source_offsets or {}
    limit = int(max_candidates) if max_candidates and int(max_candidates) > 0 else None

    # Heap entries: (effective, source_index, counter, raw_log10, candidate,
    # source_name, iterator).  source_index breaks ties in favour of the
    # earliest source; counter guarantees the iterator is never compared.
    heap: list = []
    counter = 0

    def push_next(source_index: int, source_name: str, iterator: Iterator[str]) -> None:
        nonlocal counter
        try:
            raw_candidate = next(iterator)
        except StopIteration:
            return
        candidate = _coerce_text(raw_candidate)
        raw_score = _normalise_score(estimator_fn(candidate))
        effective = raw_score + float(offsets.get(source_name, 0.0))
        heapq.heappush(
            heap,
            (effective, source_index, counter, raw_score, candidate, source_name, iterator),
        )
        counter += 1

    iterators: list[tuple[int, str, Iterator[str]]] = []
    for source_index, (source_name, iterable) in enumerate(sources.items()):
        if iterable is None:
            iterator: Iterator[str] = iter(())
        elif isinstance(iterable, (str, bytes)):
            # A lone string is a single candidate, not an iterable of chars.
            iterator = iter([_coerce_text(iterable)])
        else:
            iterator = iter(iterable)
        iterators.append((source_index, str(source_name), iterator))
        push_next(source_index, str(source_name), iterator)

    seen: set[bytes] = set()
    produced = 0
    while heap and (limit is None or produced < limit):
        _effective, source_index, _seq, raw_score, candidate, source_name, iterator = heapq.heappop(heap)
        # Replenish this source's heap head before yielding/skipping so the
        # heap always reflects the current front of every live source.
        push_next(source_index, source_name, iterator)
        key = hashlib.sha1(candidate.encode("utf-8")).digest()
        if key in seen:
            continue
        seen.add(key)
        produced += 1
        yield RankedCandidate(candidate=candidate, guesses_log10=raw_score, source=source_name)


def write_ranked(
    sources: Mapping[str, Iterable[str]],
    output: Union[str, "object"],
    max_candidates: int = 0,
    estimator: Optional[_ESTIMATOR] = None,
    source_offsets: Optional[Mapping[str, float]] = None,
) -> int:
    """Merge *sources* via :func:`merge_ranked_streams` to *output*.

    *output* may be a filesystem path (``str``/``os.PathLike``), opened for
    writing with UTF-8 encoding, or an already-open text stream with a
    ``write`` method.  One candidate per line.  Returns the number of
    candidates written.
    """
    merged = merge_ranked_streams(
        sources,
        max_candidates=max_candidates,
        estimator=estimator,
        source_offsets=source_offsets,
    )
    write = getattr(output, "write", None)
    if callable(write):
        count = 0
        for item in merged:
            write(item.candidate + "\n")
            count += 1
        return count
    count = 0
    with open(output, "w", encoding="utf-8", newline="\n") as handle:  # type: ignore[arg-type]
        for item in merged:
            handle.write(item.candidate + "\n")
            count += 1
    return count
