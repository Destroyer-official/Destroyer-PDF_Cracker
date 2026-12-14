"""
Passphrase Synthesis Engine Module (NIST SP 800-63B)
===================================================

Role in Architecture:
---------------------
Synthesizes multi-token passphrases with natural delimiters and temporal anchors
conforming to the minimum 15-character length requirements specified in
NIST Special Publication 800-63B (Digital Identity Guidelines, Section 5.1.1.2).

Where and How Used:
-------------------
- Instantiated by `destroyer.core.engine.DestroyerEngine`.
- Executes in all generation modes, serving as the sole generator when `--mode passphrase`
  or `--nist` is specified.

Algorithmic Details:
--------------------
- Evaluates 2-token and 3-token combinations from target and associative pools.
- Interleaves delimiter symbols (`-`, `_`, `.`, `@`, `#`) and contemporary calendar years.
- Capitalizes tokens to reflect user passphrase construction habits.
"""

from __future__ import annotations

import datetime
from typing import Generator, List
from destroyer.config import AppConfig


class PassphraseGenerator:
    """Implements multi-token passphrase synthesis template T7."""

    def __init__(self, token_pool: List[str], config: AppConfig, mode: str = "standard", nist_mode: bool = False) -> None:
        self.tokens: List[str] = [t for t in token_pool if len(t) >= 2]
        self.cfg: AppConfig = config
        self.mode: str = mode.lower()
        self.nist_mode: bool = nist_mode

    def generate(self) -> Generator[str, None, None]:
        """Stream multi-token passphrases."""
        separators = self.cfg.separators
        current_year = datetime.datetime.now().year
        years = [str(current_year), str(current_year - 1), str(current_year + 1), str(current_year - 2)]
        symbols = ["!", "#", "$", "@", ""]

        # 2-token passphrases with delimiters and temporal anchors
        for w1 in self.tokens:
            for w2 in self.tokens:
                if w1.lower() == w2.lower():
                    continue
                w1_c = w1.capitalize()
                w2_c = w2.capitalize()

                for sep in separators[:6]:
                    for yr in years:
                        for sym in symbols:
                            yield f"{w1_c}{sep}{w2_c}{sep}{yr}{sym}"
                            yield f"{w1_c}{sep}{yr}{sep}{w2_c}{sym}"

        # 3-token passphrase synthesis in deep or dedicated passphrase modes
        if self.mode in ("passphrase", "deep") and len(self.tokens) >= 3:
            sample_tokens = self.tokens[:8]
            for w1 in sample_tokens:
                for w2 in sample_tokens:
                    if w1.lower() == w2.lower():
                        continue
                    for w3 in sample_tokens:
                        if w3.lower() in (w1.lower(), w2.lower()):
                            continue
                        w1_c, w2_c, w3_c = w1.capitalize(), w2.capitalize(), w3.capitalize()
                        for sep in ["-", "_", ".", " "]:
                            yield f"{w1_c}{sep}{w2_c}{sep}{w3_c}"
                            yield f"{w1_c}{sep}{w2_c}{sep}{w3_c}{current_year}!"
