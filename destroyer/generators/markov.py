"""
Markov and Statistical Transition Generator Module
=================================================

Role in Architecture:
---------------------
Models conditional character transition probabilities (bi-gram Markov chain)
derived from the target's vocabulary to synthesize plausible phonetic and morphological
variations.

Where and How Used:
-------------------
- Instantiated by `destroyer.core.engine.DestroyerEngine` during 'standard' and 'deep' modes.
- Generates phonetically contiguous token fragments anchored to target profile names.

Statistical Formulation:
------------------------
For a sequence of characters $C = (c_1, c_2, \\dots, c_n)$, transitions are estimated as:
$$P(c_t \\mid c_{t-1}) = \\frac{\\text{Count}(c_{t-1}, c_t)}{\\sum_{c'} \\text{Count}(c_{t-1}, c')}$$
The generator initiates paths at frequent bi-gram prefixes and greedily traverses high-probability
branches to construct realistic candidate tokens.
"""

from __future__ import annotations

import collections
import datetime
from typing import Dict, Generator, List, Set


class MarkovTransitionGenerator:
    """
    Bi-gram Markov chain generator. Models character transition probabilities
    from input target tokens to synthesize plausible variations.
    """

    def __init__(self, seed_tokens: List[str], depth: int = 2) -> None:
        self.seed_tokens: List[str] = [t.lower() for t in seed_tokens if len(t) >= 3]
        self.depth: int = depth
        self.transitions: Dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
        self.starts: List[str] = []
        self._train()

    def _train(self) -> None:
        """Construct transition probability graph from seed tokens."""
        for token in self.seed_tokens:
            if len(token) < 2:
                continue
            self.starts.append(token[:2])
            for i in range(len(token) - 1):
                state = token[i]
                next_char = token[i + 1]
                self.transitions[state][next_char] += 1

    def generate(self, max_candidates: int = 500) -> Generator[str, None, None]:
        """Generate plausible token mutations from transition paths."""
        if not self.transitions or not self.starts:
            return

        generated: Set[str] = set()

        for start_pair in set(self.starts):
            current = start_pair
            for _ in range(4):
                last_char = current[-1]
                next_options = self.transitions.get(last_char)
                if not next_options:
                    break
                most_common_next = [char for char, _ in next_options.most_common(2)]
                for next_c in most_common_next:
                    candidate = (current + next_c).capitalize()
                    if candidate not in generated:
                        generated.add(candidate)
                        yield candidate
                        current_year = datetime.datetime.now().year
                        yield f"{candidate}{current_year}!"
                        yield f"{candidate}123!"

                    if len(generated) >= max_candidates:
                        return
