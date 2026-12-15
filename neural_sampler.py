"""Tiny CPU-friendly quantized character-level neural sampler.

Honest scope
------------
This is *not* a transformer and not a BitNet-scale model.  It is a
single-hidden-layer MLP in the CBOW style, loosely PassBitNet-inspired
only in that the trained weights can be stored as int8:

* vocabulary = printable ASCII characters seen in the training corpus
  plus a single end-of-sequence token (``EOS_TOKEN`` = ``"<EOS>"``);
* context embeddings are sparse: ``embedding[pos][char]`` is a
  hidden-dimensional vector, touched (and updated) only for the
  ``context`` positions actually present for a training step;
* hidden pre-activation = ``bias + sum_pos embedding[pos][char_pos]``,
  followed by ``tanh``;
* output layer is dense ``hidden x vocab`` followed by softmax over
  the next character;
* training is plain SGD on cross-entropy, deterministic for a given
  ``seed`` (weight initialisation uses ``random.Random(seed)`` and
  each epoch shuffles with a stream derived from the same seed).

Only the Python standard library is used (no numpy).  The model is
intended for tiny corpora (hundreds of passwords) on CPU.
"""

from __future__ import annotations

import json
import math
import os
import random
from operator import mul
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

__all__ = ["EOS_TOKEN", "QuantizedNeuralSampler"]

EOS_TOKEN = "<EOS>"

_PRINTABLE_ASCII = [chr(c) for c in range(32, 127)]


def _is_printable_ascii(ch: str) -> bool:
    return len(ch) == 1 and 32 <= ord(ch) <= 126


class QuantizedNeuralSampler:
    """Character-level CBOW/MLP sampler with int8 quantization support.

    Parameters
    ----------
    context:
        Number of previous characters used as context (>= 1).
    hidden:
        Hidden layer width (>= 1).
    learning_rate:
        SGD learning rate (> 0).
    seed:
        Seed for deterministic weight initialisation and epoch shuffling.
    """

    EOS_TOKEN = EOS_TOKEN

    def __init__(
        self,
        context: int = 4,
        hidden: int = 24,
        learning_rate: float = 0.05,
        seed: int = 0,
    ) -> None:
        if context < 1:
            raise ValueError("context must be >= 1")
        if hidden < 1:
            raise ValueError("hidden must be >= 1")
        if learning_rate <= 0:
            raise ValueError("learning_rate must be > 0")
        self.context = int(context)
        self.hidden = int(hidden)
        self.learning_rate = float(learning_rate)
        self.seed = int(seed)

        # Pre-training default vocabulary: EOS + all printable ASCII.
        self._vocab: List[str] = [EOS_TOKEN] + list(_PRINTABLE_ASCII)
        self._char_to_idx: Dict[str, int] = {
            tok: i for i, tok in enumerate(self._vocab)
        }
        self._quantized: Optional[dict] = None
        self._trained = False
        # Stream used only when generate() is called without a seed.
        self._gen_rng = random.Random(self.seed)
        self._init_weights(self._vocab)

    # ------------------------------------------------------------------ #
    # Basic properties / aliases
    # ------------------------------------------------------------------ #

    @property
    def vocab(self) -> List[str]:
        """Vocabulary tokens: ``[EOS_TOKEN, <chars...>]`` (a copy)."""
        return list(self._vocab)

    @property
    def context_size(self) -> int:
        return self.context

    @property
    def hidden_size(self) -> int:
        return self.hidden

    @property
    def is_quantized(self) -> bool:
        return self._quantized is not None

    # ------------------------------------------------------------------ #
    # Weight initialisation
    # ------------------------------------------------------------------ #

    def _init_weights(self, vocab: Sequence[str]) -> None:
        rng = random.Random(self.seed)
        vocab_size = len(vocab)
        # embeddings[pos][char] -> hidden-dim vector (sparse rows).
        self.embeddings: List[List[List[float]]] = [
            [
                [rng.gauss(0.0, 0.15) for _ in range(self.hidden)]
                for _ in range(vocab_size)
            ]
            for _ in range(self.context)
        ]
        self.bias: List[float] = [0.0] * self.hidden
        # Output layer: dense hidden x vocab.
        self.output_weights: List[List[float]] = [
            [rng.gauss(0.0, 0.15) for _ in range(vocab_size)]
            for _ in range(self.hidden)
        ]
        # Short alias matching the maths notation.
        self.W_out = self.output_weights

    def _rebuild_vocab(self, passwords: Sequence[str]) -> List[str]:
        chars = sorted(
            {c for pw in passwords for c in pw if _is_printable_ascii(c)}
        )
        if not chars:
            chars = list(_PRINTABLE_ASCII)
        self._vocab = [EOS_TOKEN] + chars
        self._char_to_idx = {tok: i for i, tok in enumerate(self._vocab)}
        return self._vocab

    # ------------------------------------------------------------------ #
    # Forward pass
    # ------------------------------------------------------------------ #

    def _context_indices(self, context_str: str) -> List[int]:
        """Map a string to exactly ``context`` token indices.

        The last ``context`` characters are used, left-padded with the
        EOS token (index 0); unknown characters also map to EOS.
        """
        text = context_str[-self.context :] if self.context else ""
        indices = [0] * (self.context - len(text))
        for ch in text:
            indices.append(self._char_to_idx.get(ch, 0))
        return indices

    def _forward(
        self, context_indices: Sequence[int]
    ) -> Tuple[List[float], List[float]]:
        """Return (hidden activations, softmax probabilities)."""
        hidden_pre = list(self.bias)
        for pos, tok in enumerate(context_indices):
            row = self.embeddings[pos][tok]
            for h in range(self.hidden):
                hidden_pre[h] += row[h]
        activations = [math.tanh(v) for v in hidden_pre]

        vocab_size = len(self._vocab)
        logits = [0.0] * vocab_size
        for h, act in enumerate(activations):
            if act == 0.0:
                continue
            w_row = self.output_weights[h]
            logits = [lv + act * wv for lv, wv in zip(logits, w_row)]

        peak = max(logits) if logits else 0.0
        exps = [math.exp(x - peak) for x in logits]
        total = sum(exps)
        if total <= 0.0 or not math.isfinite(total):
            probs = [1.0 / vocab_size] * vocab_size
        else:
            probs = [e / total for e in exps]
        return activations, probs

    def predict_proba(self, context_str: str) -> Dict[str, float]:
        """Next-character probabilities for ``context_str``.

        Keys are every vocabulary token (including ``EOS_TOKEN``);
        values sum to ~1.0.
        """
        if context_str is None:
            context_str = ""
        indices = self._context_indices(str(context_str))
        _, probs = self._forward(indices)
        return {tok: probs[i] for i, tok in enumerate(self._vocab)}

    # ------------------------------------------------------------------ #
    # Training (plain SGD on cross-entropy)
    # ------------------------------------------------------------------ #

    def train(
        self, passwords: Iterable[str], epochs: int = 10
    ) -> "QuantizedNeuralSampler":
        """Train on ``passwords`` with SGD for ``epochs`` passes."""
        if epochs < 1:
            raise ValueError("epochs must be >= 1")
        cleaned: List[str] = []
        for pw in passwords:
            if pw is None:
                continue
            text = str(pw).rstrip("\r\n")
            text = "".join(c for c in text if _is_printable_ascii(c))
            if text:
                cleaned.append(text)
        if not cleaned:
            raise ValueError("no usable (printable ASCII) passwords to train on")

        self._rebuild_vocab(cleaned)
        self._quantized = None
        self._init_weights(self._vocab)
        self._trained = True

        rng = random.Random(self.seed)
        lr = self.learning_rate
        eos_idx = 0
        order = list(range(len(cleaned)))

        for _epoch in range(int(epochs)):
            rng.shuffle(order)
            for idx in order:
                password = cleaned[idx]
                # Padded sequence: [EOS]*context + chars + [EOS].
                seq = (
                    [eos_idx] * self.context
                    + [self._char_to_idx[c] for c in password]
                    + [eos_idx]
                )
                for target_pos in range(self.context, len(seq)):
                    ctx_indices = seq[target_pos - self.context : target_pos]
                    target = seq[target_pos]

                    activations, probs = self._forward(ctx_indices)

                    # d(stage logits) = probs - one_hot(target)
                    delta = list(probs)
                    delta[target] -= 1.0

                    # Gradient w.r.t. hidden activations (before W update).
                    grad_hidden = [
                        sum(map(mul, delta, w_row))
                        for w_row in self.output_weights
                    ]

                    # SGD update of dense output layer hidden x vocab.
                    for h, act in enumerate(activations):
                        if act == 0.0:
                            continue
                        factor = lr * act
                        w_row = self.output_weights[h]
                        w_row[:] = [
                            wv - factor * dv for wv, dv in zip(w_row, delta)
                        ]

                    # Backprop through tanh, then sparse embedding updates:
                    # only rows for the touched (pos, char) pairs change.
                    for h in range(self.hidden):
                        grad_pre = grad_hidden[h] * (
                            1.0 - activations[h] * activations[h]
                        )
                        step = lr * grad_pre
                        if step == 0.0:
                            continue
                        self.bias[h] -= step
                        for pos, tok in enumerate(ctx_indices):
                            self.embeddings[pos][tok][h] -= step
        return self

    # ------------------------------------------------------------------ #
    # Generation
    # ------------------------------------------------------------------ #

    def generate(
        self,
        count: int,
        seed: Optional[int] = None,
        min_len: int = 4,
        max_len: int = 20,
        temperature: float = 1.0,
    ) -> Iterator[str]:
        """Yield ``count`` sampled passwords.

        Sampling uses a seeded RNG (``seed`` if given, otherwise an
        internal stream seeded from ``self.seed``), temperature scaling
        (0 = greedy), EOS stops a candidate, candidates shorter than
        ``min_len`` (or otherwise invalid) are skipped, and generation
        is bounded by ``max_len``.
        """
        if count < 0:
            raise ValueError("count must be >= 0")
        if min_len < 0:
            raise ValueError("min_len must be >= 0")
        if max_len < min_len:
            raise ValueError("max_len must be >= min_len")
        if temperature < 0:
            raise ValueError("temperature must be >= 0")
        count = int(count)
        min_len = int(min_len)
        max_len = int(max_len)
        temperature = float(temperature)
        rng = random.Random(seed) if seed is not None else self._gen_rng

        def _produce() -> Iterator[str]:
            produced = 0
            attempts = 0
            max_attempts = max(count * 200, count + 1000)
            while produced < count and attempts < max_attempts:
                attempts += 1
                chars: List[str] = []
                stopped_by_eos = False
                while len(chars) < max_len:
                    ctx = "".join(chars)
                    probs_dict = self.predict_proba(ctx)
                    tokens = self._vocab
                    probs = [probs_dict[tok] for tok in tokens]

                    if temperature == 0.0:
                        chosen = max(range(len(probs)), key=lambda i: probs[i])
                    else:
                        if temperature != 1.0:
                            inv = 1.0 / temperature
                            scaled = [
                                (p ** inv) if p > 0.0 else 0.0 for p in probs
                            ]
                            total = sum(scaled)
                            if total > 0.0:
                                probs = [p / total for p in scaled]
                        draw = rng.random()
                        cumulative = 0.0
                        chosen = len(probs) - 1
                        for i, p in enumerate(probs):
                            cumulative += p
                            if draw < cumulative:
                                chosen = i
                                break

                    token = tokens[chosen]
                    if token == EOS_TOKEN:
                        stopped_by_eos = True
                        break
                    if len(token) != 1 or not _is_printable_ascii(token):
                        stopped_by_eos = True
                        break
                    chars.append(token)

                candidate = "".join(chars)
                # Skip invalid: too short, or EOS before min_len.
                if len(candidate) < min_len:
                    continue
                if len(candidate) > max_len:
                    continue
                if not candidate or not all(
                    _is_printable_ascii(c) for c in candidate
                ):
                    continue
                # A candidate stopped by EOS always has len >= min_len
                # here; a max_len candidate is also valid.
                _ = stopped_by_eos
                produced += 1
                yield candidate

        return _produce()

    # ------------------------------------------------------------------ #
    # Int8 quantization
    # ------------------------------------------------------------------ #

    @staticmethod
    def quantize_matrix(
        matrix: Sequence[Sequence[float]],
    ) -> Tuple[List[List[int]], float]:
        """Quantize a 2-D float matrix to int8 with a per-matrix scale.

        Returns ``(q, scale)`` where ``q`` has the same shape and every
        entry is an ``int`` in ``[-127, 127]`` (0/127 reserved-safe).
        An all-zero (or empty) matrix gets scale ``1.0``.
        """
        if not matrix:
            return [], 1.0
        # Support a flat vector too, preserving its shape.
        if isinstance(matrix[0], (int, float)):
            max_abs = max((abs(float(v)) for v in matrix), default=0.0)  # type: ignore[arg-type]
            scale = (max_abs / 127.0) if max_abs > 0.0 else 1.0
            q_flat = [
                max(-127, min(127, int(round(float(v) / scale))))
                for v in matrix  # type: ignore[union-attr]
            ]
            return q_flat, scale  # type: ignore[return-value]
        max_abs = 0.0
        for row in matrix:
            for v in row:
                av = abs(float(v))
                if av > max_abs:
                    max_abs = av
        scale = (max_abs / 127.0) if max_abs > 0.0 else 1.0
        q: List[List[int]] = [
            [
                max(-127, min(127, int(round(float(v) / scale))))
                for v in row
            ]
            for row in matrix
        ]
        return q, scale

    @staticmethod
    def dequantize_matrix(
        q: Sequence, scale: float
    ) -> List:
        """Inverse of :meth:`quantize_matrix`: ``float = int * scale``."""
        if not q:
            return []
        if isinstance(q[0], (int, float)):
            return [float(v) * float(scale) for v in q]  # type: ignore[arg-type]
        return [
            [float(v) * float(scale) for v in row] for row in q  # type: ignore[union-attr]
        ]

    def _flatten_embeddings(self) -> List[List[float]]:
        flat: List[List[float]] = []
        for pos in range(self.context):
            for tok in range(len(self._vocab)):
                flat.append(list(self.embeddings[pos][tok]))
        return flat

    def _unflatten_embeddings(self, flat: Sequence[Sequence[float]]) -> None:
        vocab_size = len(self._vocab)
        embeddings: List[List[List[float]]] = []
        cursor = 0
        for _pos in range(self.context):
            rows: List[List[float]] = []
            for _tok in range(vocab_size):
                rows.append(list(flat[cursor]))
                cursor += 1
            embeddings.append(rows)
        self.embeddings = embeddings

    def quantize(self) -> dict:
        """Convert float weights to int8 (per-matrix scale).

        The quantized integers/scales are stored on the instance and
        the float weights are replaced by their dequantized values, so
        ``predict_proba``/``generate`` keep working afterwards while
        using the quantized values.  Returns an info dict.
        """
        emb_q, emb_scale = self.quantize_matrix(self._flatten_embeddings())
        bias_q, bias_scale = self.quantize_matrix([list(self.bias)])
        out_q, out_scale = self.quantize_matrix(self.output_weights)

        self._quantized = {
            "embeddings": {
                "q": emb_q,
                "scale": emb_scale,
                "shape": [len(emb_q), self.hidden],
            },
            "bias": {
                "q": bias_q,
                "scale": bias_scale,
                "shape": [1, self.hidden],
            },
            "output": {
                "q": out_q,
                "scale": out_scale,
                "shape": [self.hidden, len(self._vocab)],
            },
        }

        # Cache dequantized float copies for generation/prediction.
        self._unflatten_embeddings(self.dequantize_matrix(emb_q, emb_scale))
        deq_bias = self.dequantize_matrix(bias_q, bias_scale)
        self.bias = list(deq_bias[0]) if deq_bias else [0.0] * self.hidden
        self.output_weights = self.dequantize_matrix(out_q, out_scale)
        self.W_out = self.output_weights

        return {
            "quantized": True,
            "is_quantized": True,
            "scales": {
                "embeddings": emb_scale,
                "bias": bias_scale,
                "output": out_scale,
            },
            "embeddings_scale": emb_scale,
            "bias_scale": bias_scale,
            "output_scale": out_scale,
            "scale": out_scale,
            "shapes": {
                "embeddings": [len(emb_q), self.hidden],
                "bias": [1, self.hidden],
                "output": [self.hidden, len(self._vocab)],
            },
            "vocab_size": len(self._vocab),
            "hidden": self.hidden,
            "context": self.context,
        }

    # ------------------------------------------------------------------ #
    # Persistence (JSON: config, vocab, quantized weights + scales)
    # ------------------------------------------------------------------ #

    def save(self, path) -> None:
        """Save config, vocab and quantized weights/scales as JSON.

        If the model is not quantized yet it is quantized first, so
        the file always contains int8 weights with per-matrix scales.
        """
        if not self.is_quantized:
            self.quantize()
        payload = {
            "config": {
                "context": self.context,
                "hidden": self.hidden,
                "learning_rate": self.learning_rate,
                "seed": self.seed,
            },
            "vocab": list(self._vocab),
            "quantized": self._quantized,
            "scales": {
                name: entry["scale"]
                for name, entry in (self._quantized or {}).items()
            },
            "is_quantized": True,
        }
        path_str = os.fspath(path)
        directory = os.path.dirname(os.path.abspath(path_str))
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(path_str, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=True)

    @classmethod
    def load(cls, path) -> "QuantizedNeuralSampler":
        """Load a model saved with :meth:`save` (JSON)."""
        with open(os.fspath(path), "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        config = payload.get("config") or {}
        sampler = cls(
            context=int(config.get("context", 4)),
            hidden=int(config.get("hidden", 24)),
            learning_rate=float(config.get("learning_rate", 0.05)),
            seed=int(config.get("seed", 0)),
        )
        vocab = payload.get("vocab")
        if vocab:
            sampler._vocab = list(vocab)
            sampler._char_to_idx = {
                tok: i for i, tok in enumerate(sampler._vocab)
            }

        quantized = payload.get("quantized")
        if isinstance(quantized, dict) and "embeddings" in quantized:
            emb_entry = quantized["embeddings"]
            bias_entry = quantized["bias"]
            out_entry = quantized["output"]
            flat = cls.dequantize_matrix(emb_entry["q"], float(emb_entry["scale"]))
            sampler._unflatten_embeddings(flat)  # type: ignore[arg-type]
            deq_bias = cls.dequantize_matrix(
                bias_entry["q"], float(bias_entry["scale"])
            )
            sampler.bias = (
                list(deq_bias[0]) if deq_bias else [0.0] * sampler.hidden  # type: ignore[index]
            )
            sampler.output_weights = cls.dequantize_matrix(
                out_entry["q"], float(out_entry["scale"])
            )
            sampler.W_out = sampler.output_weights
            sampler._quantized = quantized
        else:
            # Fallback: float weights stored under "weights" (not produced
            # by save(), but accepted for robustness).
            weights = payload.get("weights") or {}
            if weights:
                if "embeddings" in weights:
                    sampler._unflatten_embeddings(weights["embeddings"])
                if "bias" in weights:
                    sampler.bias = list(weights["bias"])
                if "output" in weights:
                    sampler.output_weights = [list(r) for r in weights["output"]]
                    sampler.W_out = sampler.output_weights
            sampler._quantized = None

        sampler._gen_rng = random.Random(sampler.seed)
        sampler._trained = True
        return sampler
