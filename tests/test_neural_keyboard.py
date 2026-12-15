"""Tests for neural_sampler (quantized CBOW/MLP) and keyboard_layouts.

Synthetic corpora only; no personal data.
"""

import json
import time

import pytest

from keyboard_layouts import (
    LAYOUTS,
    generate_walks,
    layout_rows,
    remap_word,
    walk_terminal_pool,
    walks_by_length,
)
from neural_sampler import EOS_TOKEN, QuantizedNeuralSampler

_CORPUS = ["password", "password1", "password123", "passw0rd"] * 10


def _trained_sampler(**kwargs):
    sampler = QuantizedNeuralSampler(**kwargs)
    sampler.train(_CORPUS, epochs=12)
    return sampler


# --------------------------------------------------------------------------- #
# Neural sampler: training / prediction
# --------------------------------------------------------------------------- #

def test_predict_proba_sums_to_one_and_favours_seen_continuation():
    sampler = QuantizedNeuralSampler()  # defaults: context=4, hidden=24, lr=0.05
    sampler.train(["password"] * 40, epochs=10)

    probs = sampler.predict_proba("pass")
    assert sum(probs.values()) == pytest.approx(1.0, abs=1e-6)
    # After "pass" in a password-only corpus, "w" must dominate.
    assert probs["w"] == max(probs.values())
    assert probs["w"] > 0.5
    assert EOS_TOKEN in probs
    assert EOS_TOKEN in sampler.vocab
    assert "p" in sampler.vocab and "w" in sampler.vocab


def test_training_is_deterministic_with_seed():
    first = _trained_sampler(seed=123)
    second = _trained_sampler(seed=123)
    p1 = first.predict_proba("pass")
    p2 = second.predict_proba("pass")
    assert p1.keys() == p2.keys()
    for token in p1:
        assert p1[token] == pytest.approx(p2[token], abs=1e-12)


def test_training_small_corpus_is_fast():
    sampler = QuantizedNeuralSampler()
    start = time.time()
    sampler.train(_CORPUS, epochs=12)
    elapsed = time.time() - start
    # Generous bound: locally this takes well under a second.
    assert elapsed < 10.0


# --------------------------------------------------------------------------- #
# Neural sampler: generation
# --------------------------------------------------------------------------- #

def test_generate_count_length_bounds_and_determinism():
    sampler = _trained_sampler()
    first = list(sampler.generate(10, seed=42, min_len=4, max_len=16))
    second = list(sampler.generate(10, seed=42, min_len=4, max_len=16))

    assert len(first) == 10
    assert first == second  # same seed -> same output
    assert all(4 <= len(c) <= 16 for c in first)
    assert all(c and all(32 <= ord(ch) <= 126 for ch in c) for c in first)


def test_generate_respects_tighter_bounds_and_zero_count():
    sampler = _trained_sampler()
    candidates = list(sampler.generate(6, seed=7, min_len=8, max_len=10))
    assert len(candidates) == 6
    assert all(8 <= len(c) <= 10 for c in candidates)
    assert list(sampler.generate(0, seed=7)) == []


def test_generate_temperature_zero_is_greedy_and_deterministic():
    sampler = _trained_sampler()
    candidates = list(sampler.generate(3, seed=999, temperature=0.0))
    assert len(candidates) == 3
    assert len(set(candidates)) == 1  # greedy: same continuation every time


# --------------------------------------------------------------------------- #
# Neural sampler: quantization + persistence
# --------------------------------------------------------------------------- #

def test_quantize_matrix_round_trip_error_bounded():
    matrix = [[0.0, 1.0, -0.5], [0.25, -2.0, 0.001]]
    q, scale = QuantizedNeuralSampler.quantize_matrix(matrix)

    assert scale > 0
    assert [len(row) for row in q] == [3, 3]
    assert all(-127 <= v <= 127 for row in q for v in row)
    assert all(isinstance(v, int) for row in q for v in row)

    restored = QuantizedNeuralSampler.dequantize_matrix(q, scale)
    for orig_row, rest_row in zip(matrix, restored):
        for orig, rest in zip(orig_row, rest_row):
            assert abs(orig - rest) <= scale / 2 + 1e-9

    zero_q, zero_scale = QuantizedNeuralSampler.quantize_matrix([[0.0, 0.0]])
    assert zero_scale == 1.0
    assert QuantizedNeuralSampler.dequantize_matrix(zero_q, zero_scale) == [[0.0, 0.0]]


def test_quantize_then_generate_and_save_load_preserves_generation(tmp_path):
    sampler = _trained_sampler()
    assert sampler.is_quantized is False

    info = sampler.quantize()
    assert sampler.is_quantized is True
    assert info["scales"]["output"] > 0
    assert info["scales"]["embeddings"] > 0
    assert info["scales"]["bias"] > 0

    after_quantize = list(sampler.generate(6, seed=99, min_len=4, max_len=16))
    assert len(after_quantize) == 6
    assert all(4 <= len(c) <= 16 for c in after_quantize)
    probs_after = sampler.predict_proba("pass")
    assert sum(probs_after.values()) == pytest.approx(1.0, abs=1e-6)

    path = tmp_path / "sampler.json"
    sampler.save(path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert "config" in payload and "vocab" in payload
    assert "quantized" in payload and "scales" in payload

    loaded = QuantizedNeuralSampler.load(path)
    assert loaded.is_quantized is True
    assert loaded.vocab == sampler.vocab
    assert list(loaded.generate(6, seed=99, min_len=4, max_len=16)) == after_quantize
    loaded_probs = loaded.predict_proba("pass")
    for token in probs_after:
        assert loaded_probs[token] == pytest.approx(probs_after[token], abs=1e-9)


def test_save_without_explicit_quantize_loads_as_quantized(tmp_path):
    sampler = _trained_sampler()
    path = tmp_path / "auto.json"
    sampler.save(path)  # save() quantizes first
    assert sampler.is_quantized is True
    loaded = QuantizedNeuralSampler.load(str(path))
    assert loaded.is_quantized is True
    assert list(loaded.generate(4, seed=5)) == list(sampler.generate(4, seed=5))


# --------------------------------------------------------------------------- #
# Keyboard layouts
# --------------------------------------------------------------------------- #

def test_layouts_contain_required_and_us_rows_exact():
    required = {"us", "de", "fr", "cz", "ru", "ar", "el", "he", "fa", "th", "vi"}
    assert required <= set(LAYOUTS)
    assert LAYOUTS["us"] == (
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
        "1234567890",
    )
    for name in required:
        rows = LAYOUTS[name]
        assert len(rows) == 4
        # Same physical columns as US so (row, col) remapping works.
        assert [len(row) for row in rows] == [10, 9, 7, 10]
        joined = "".join(rows)
        assert len(joined) == len(set(joined))  # one legend per key


def test_non_us_layouts_have_expected_characters():
    for name in ("ru", "ar", "el", "he", "fa", "th", "vi"):
        joined = "".join(LAYOUTS[name])
        assert any(ord(ch) > 127 for ch in joined), name
    # Russian row is the cyrillic ЙЦУКЕН row.
    assert "йцукен" in LAYOUTS["ru"][0]
    assert "ๆไำพะัีรนย" == LAYOUTS["th"][0]
    # Vietnamese diacritic vowels / đ are represented.
    vi_joined = "".join(LAYOUTS["vi"])
    for ch in "ăâêôơưđ":
        assert ch in vi_joined


def test_de_remap_y_z_swap_via_physical_positions():
    # US "qwerty": y is top-row col 5, which is "z" on a DE board.
    assert remap_word("qwerty", "us", "de") == "qwertz"
    assert remap_word("qwertz", "de", "us") == "qwerty"
    assert remap_word("y", "us", "de") == "z"
    assert remap_word("z", "us", "de") == "y"
    # Round trip through a non-Latin layout.
    assert remap_word(remap_word("qwer", "us", "ru"), "ru", "us") == "qwer"


def test_unknown_layout_raises_and_unmappable_returns_none():
    with pytest.raises(ValueError):
        layout_rows("xx")
    with pytest.raises(ValueError):
        generate_walks("xx")
    with pytest.raises(ValueError):
        remap_word("abc", "us", "xx")
    with pytest.raises(ValueError):
        walks_by_length("xx")

    assert remap_word("café", "us", "de") is None  # é not on US rows
    assert remap_word("hello!", "us", "de") is None  # ! is a shifted legend
    assert remap_word("", "us", "de") == ""
    assert layout_rows("US") == LAYOUTS["us"]  # case-insensitive name


def test_walks_deterministic_length_bounded_deduplicated():
    walks = generate_walks("us", min_len=4, max_len=6)
    assert walks == generate_walks("us", min_len=4, max_len=6)
    assert len(walks) == len(set(walks))
    assert all(4 <= len(w) <= 6 for w in walks)
    # Both directions and digit-row sequences are present.
    assert "qwer" in walks and "rewq" in walks
    assert "1234" in walks and "4321" in walks
    assert "asdf" in walks and "fdsa" in walks


def test_ru_walks_are_non_ascii_and_bounded():
    walks = generate_walks("ru", min_len=4, max_len=8)
    assert walks
    assert all(4 <= len(w) <= 8 for w in walks)
    assert any(any(ord(ch) > 127 for ch in w) for w in walks)
    assert "йцук" in walks


def test_walks_by_length_and_terminal_pool_alias():
    grouped = walks_by_length("us", min_len=4, max_len=6)
    assert set(grouped) == {4, 5, 6}
    for length, items in grouped.items():
        assert all(len(w) == length for w in items)
    flattened = [w for length in sorted(grouped) for w in grouped[length]]
    # Grouping preserves the generate_walks order within each length.
    assert sorted(flattened) == sorted(generate_walks("us", min_len=4, max_len=6))
    assert walk_terminal_pool("us", 4, 6) == grouped
    assert walk_terminal_pool("de") == walks_by_length("de")
