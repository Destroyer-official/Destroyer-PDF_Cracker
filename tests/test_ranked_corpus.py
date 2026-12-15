"""Tests for ranked_stream (guess-number merge) and corpus_manager.

Only synthetic words are used (alex / mercer / 14051996 and generic
strong/weak stand-ins); no real personal data.
"""

import gzip
import hashlib

import pytest

from corpus_manager import CorpusManager, sha256_file
from ranked_stream import (
    RankedCandidate,
    estimate_candidate_guesses,
    merge_ranked_streams,
    write_ranked,
)
from strength_v2 import Blocklist

STRONG = "Tr7!zQ9mK2xP4w"  # synthetic, high guess number


# --------------------------------------------------------------------------- #
# ranked_stream: estimation
# --------------------------------------------------------------------------- #

def test_estimate_empty_is_large():
    assert estimate_candidate_guesses("") > estimate_candidate_guesses("14051996")
    assert estimate_candidate_guesses("") > estimate_candidate_guesses(STRONG)


def test_estimate_weak_before_strong_real_estimator():
    # Synthetic ordering sanity check with the real strength_v2 estimator:
    # a blocklisted word and a date both rank far below a long random string.
    assert estimate_candidate_guesses("password123") < estimate_candidate_guesses("14051996")
    assert estimate_candidate_guesses("14051996") < estimate_candidate_guesses(STRONG)


def test_estimate_blocklist_reuse_and_cache():
    custom = Blocklist(extra=["alex"])
    # 'alex' is forced into the blocklist, so it becomes cheap to guess,
    # and repeated calls with the same blocklist object are stable/cached.
    assert estimate_candidate_guesses("alex", custom) < estimate_candidate_guesses("alex")
    assert estimate_candidate_guesses("alex", custom) == estimate_candidate_guesses("alex", custom)


# --------------------------------------------------------------------------- #
# ranked_stream: merge ordering
# --------------------------------------------------------------------------- #

def test_merge_ordering_weak_before_strong_real_estimator():
    # Each source is internally ascending by real guess number, so the heap
    # merge must produce the fully sorted order.
    sources = {
        "dates": ["14051996", "mercer"],
        "common": ["password123", "alex"],
    }
    merged = list(merge_ranked_streams(sources))
    assert [m.candidate for m in merged] == ["password123", "14051996", "alex", "mercer"]
    assert [m.source for m in merged] == ["common", "dates", "common", "dates"]
    scores = [m.guesses_log10 for m in merged]
    assert scores == sorted(scores)
    assert all(isinstance(m, RankedCandidate) for m in merged)


def test_merge_strong_example_sinks():
    sources = {"mixed": ["14051996", STRONG], "names": ["alex"]}
    merged = [m.candidate for m in merge_ranked_streams(sources)]
    assert merged[-1] == STRONG
    assert merged[0] == "14051996"


def test_merge_max_candidates_bound():
    sources = {"a": ["14051996", "mercer"], "b": ["password123", "alex"]}
    merged = list(merge_ranked_streams(sources, max_candidates=2))
    assert [m.candidate for m in merged] == ["password123", "14051996"]
    assert len(list(merge_ranked_streams(sources, max_candidates=0))) == 4


def test_merge_empty_sources():
    assert list(merge_ranked_streams({})) == []
    assert list(merge_ranked_streams({"a": [], "b": iter([])})) == []


def test_merge_dedupes_within_and_across_sources():
    sources = {"a": ["alex", "alex", "mercer"], "b": ["mercer", "14051996"]}
    merged = list(merge_ranked_streams(sources))
    candidates = [m.candidate for m in merged]
    assert sorted(candidates) == ["14051996", "alex", "mercer"]
    assert len(candidates) == len(set(candidates))


def test_merge_dedupe_tie_first_source_wins():
    scores = {"alex": 5.0, "mercer": 6.0}
    merged = list(
        merge_ranked_streams(
            {"first": ["alex"], "second": ["alex", "mercer"]},
            estimator=lambda c: scores[c],
        )
    )
    alex = [m for m in merged if m.candidate == "alex"]
    assert len(alex) == 1
    assert alex[0].source == "first"
    assert alex[0].guesses_log10 == 5.0


def test_merge_dedupe_best_estimate_wins():
    # Same candidate via two sources: the copy whose effective estimate
    # (raw + offset) is lowest must be the one kept.
    scores = {"alex": 5.0, "mercer": 6.0}
    merged = list(
        merge_ranked_streams(
            {"high": ["alex"], "low": ["alex", "mercer"]},
            estimator=lambda c: scores[c],
            source_offsets={"low": -10.0},
        )
    )
    alex = [m for m in merged if m.candidate == "alex"][0]
    assert alex.source == "low"


def test_merge_source_offset_effect():
    scores = {"alex": 5.0, "mercer": 6.0}
    sources = {"a": ["alex"], "b": ["mercer"]}
    plain = [m.candidate for m in merge_ranked_streams(sources, estimator=lambda c: scores[c])]
    assert plain == ["alex", "mercer"]
    promoted = [
        m.candidate
        for m in merge_ranked_streams(
            sources, estimator=lambda c: scores[c], source_offsets={"b": -10.0}
        )
    ]
    assert promoted == ["mercer", "alex"]
    demoted = [
        m.candidate
        for m in merge_ranked_streams(
            sources, estimator=lambda c: scores[c], source_offsets={"a": 10.0}
        )
    ]
    assert demoted == ["mercer", "alex"]


def test_merge_is_streaming_with_infinite_source():
    # Must yield lazily / stop at the bound without exhausting the source.
    def infinite():
        n = 0
        while True:
            yield f"extra{n}"
            n += 1

    merged = list(
        merge_ranked_streams(
            {"inf": infinite(), "one": ["alex"]},
            max_candidates=3,
            estimator=lambda c: 1.0,
        )
    )
    assert len(merged) == 3


def test_write_ranked(tmp_path):
    out = tmp_path / "ranked.txt"
    scores = {"alex": 1.0, "mercer": 2.0, "14051996": 0.0}
    count = write_ranked(
        {"a": ["alex", "mercer"], "b": ["14051996"]},
        out,
        estimator=lambda c: scores[c],
    )
    assert count == 3
    assert out.read_text(encoding="utf-8").splitlines() == ["14051996", "alex", "mercer"]

    out2 = tmp_path / "ranked2.txt"
    assert write_ranked({"a": ["alex", "mercer"]}, str(out2), max_candidates=1) == 1
    assert out2.read_text(encoding="utf-8").splitlines() == ["alex"]

    out3 = tmp_path / "empty.txt"
    assert write_ranked({}, out3) == 0
    assert out3.read_text(encoding="utf-8") == ""


# --------------------------------------------------------------------------- #
# corpus_manager
# --------------------------------------------------------------------------- #

def _write_plain(path, words):
    path.write_text("\n".join(words) + "\n", encoding="utf-8")
    return path


def _write_gz(path, words):
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        handle.write("\n".join(words) + "\n")
    return path


def test_corpus_ingest_dedup_counts_plain_and_gz(tmp_path):
    first = _write_plain(tmp_path / "one.txt", ["alex", "mercer", "alex", "14051996"])
    second = _write_gz(tmp_path / "two.txt.gz", ["mercer", "14051996", "alex14051996"])

    with CorpusManager(str(tmp_path / "corpus.db")) as cm:
        r1 = cm.ingest(first, label="first")
        assert r1 == {
            "label": "first",
            "path": str(first),
            "sha256": hashlib.sha256(first.read_bytes()).hexdigest(),
            "lines": 4,
            "added": 3,
            "duplicates": 1,
            "total": 3,
        }
        r2 = cm.ingest(second, label="second")
        assert r2["lines"] == 3
        assert r2["added"] == 1
        assert r2["duplicates"] == 2
        assert r2["total"] == 4
        assert r2["sha256"] == hashlib.sha256(second.read_bytes()).hexdigest()
        assert len(cm) == 4


def test_corpus_contains_len_and_iter_order(tmp_path):
    words = ["alex", "mercer", "14051996"]
    path = _write_plain(tmp_path / "w.txt", words)
    with CorpusManager() as cm:
        cm.ingest(path)
        assert len(cm) == 3
        assert cm.contains("alex")
        assert cm.contains("14051996")
        assert not cm.contains("notpresent123")
        assert "mercer" in cm
        assert list(cm.iter_words()) == words  # insertion order
        # Re-ingesting the same file adds nothing.
        again = cm.ingest(path)
        assert again["added"] == 0
        assert again["duplicates"] == 3
        assert again["total"] == 3
        assert len(cm) == 3


def test_corpus_export_order_count_and_bound(tmp_path):
    path = _write_plain(tmp_path / "w.txt", ["mercer", "alex", "14051996", "mercer"])
    out = tmp_path / "export.txt"
    with CorpusManager() as cm:
        cm.ingest(path)
        assert cm.export(out) == 3
        assert out.read_text(encoding="utf-8").splitlines() == ["mercer", "alex", "14051996"]
        assert cm.export(out, max_candidates=2) == 2
        assert out.read_text(encoding="utf-8").splitlines() == ["mercer", "alex"]
        assert cm.export(out, max_candidates=0) == 3


def test_corpus_ingest_lines(tmp_path):
    with CorpusManager() as cm:
        record = cm.ingest_lines(["alex", "mercer", "alex", ""], label="mem")
        assert record["lines"] == 3
        assert record["added"] == 2
        assert record["duplicates"] == 1
        assert record["total"] == 2
        assert record["label"] == "mem"
        assert list(cm.iter_words()) == ["alex", "mercer"]


def test_corpus_sources_metadata_and_sha256(tmp_path):
    first = _write_plain(tmp_path / "a.txt", ["alex"])
    second = _write_gz(tmp_path / "b.txt.gz", ["mercer"])
    with CorpusManager() as cm:
        cm.ingest(first, label="alpha")
        cm.ingest(second, label="beta")
        cm.ingest_lines(["14051996"], label="mem")
        records = cm.sources()
        assert [r["label"] for r in records] == ["alpha", "beta", "mem"]
        assert records[0]["path"] == str(first)
        assert records[0]["sha256"] == sha256_file(first) == hashlib.sha256(first.read_bytes()).hexdigest()
        assert records[1]["path"] == str(second)
        assert records[1]["sha256"] == hashlib.sha256(second.read_bytes()).hexdigest()
        assert records[2]["sha256"] == ""
        assert all(isinstance(r["lines"], int) for r in records)
        assert records[-1]["total"] == 3


def test_sha256_file_helper(tmp_path):
    path = tmp_path / "data.txt"
    path.write_bytes(b"alex\nmercer\n")
    assert sha256_file(path) == hashlib.sha256(b"alex\nmercer\n").hexdigest()
    assert sha256_file(str(path)) == hashlib.sha256(path.read_bytes()).hexdigest()


def test_corpus_reopen_persistence(tmp_path):
    db = tmp_path / "persist.db"
    path = _write_plain(tmp_path / "w.txt", ["alex", "mercer"])
    with CorpusManager(db) as cm:  # PathLike db_path also accepted
        cm.ingest(path, label="persisted")
        assert len(cm) == 2
    # Reopen the same on-disk database: words and metadata survive.
    with CorpusManager(str(db)) as cm2:
        assert len(cm2) == 2
        assert cm2.contains("alex")
        assert list(cm2.iter_words()) == ["alex", "mercer"]
        records = cm2.sources()
        assert len(records) == 1
        assert records[0]["label"] == "persisted"
        assert records[0]["added"] == 2


def test_corpus_temp_db_context_manager_removes_file(tmp_path):
    cm = CorpusManager()
    db_path = cm.db_path
    try:
        assert cm.contains("alex") is False
        cm.ingest_lines(["alex"])
        assert len(cm) == 1
    finally:
        cm.close()
    # Owned temp database is cleaned up on close.
    import os

    assert not os.path.exists(db_path)


def test_corpus_empty_file(tmp_path):
    empty = tmp_path / "empty.txt"
    empty.write_text("\n\n", encoding="utf-8")
    with CorpusManager() as cm:
        record = cm.ingest(empty)
        assert record["lines"] == 0
        assert record["added"] == 0
        assert record["total"] == 0
        assert record["sha256"] == hashlib.sha256(empty.read_bytes()).hexdigest()
        assert len(cm) == 0
        out = tmp_path / "out.txt"
        assert cm.export(out) == 0
        assert out.read_text(encoding="utf-8") == ""
