"""
Crypto-agility registry for PDF Standard security handlers.

Maps (V, R) pairs to a :class:`HandlerSpec` describing the algorithm,
key size, hashcat mode and lifecycle flags (deprecated /
quantum-resistant).  Unknown or future handlers degrade gracefully to a
spec with ``hashcat_mode=None`` instead of raising, so callers can always
report something useful about an unfamiliar file.

This module is pure data / lookup logic: it performs no I/O and does not
decrypt or encrypt anything.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Optional

__all__ = ["HandlerSpec", "HANDLERS", "handler_for", "describe_handler"]


@dataclass(frozen=True)
class HandlerSpec:
    """Immutable description of one PDF Standard security handler revision."""

    v: int
    revision: int
    name: str
    algorithm_label: str
    key_bits: Optional[int]
    hashcat_mode: Optional[int]
    deprecated: bool = False
    quantum_resistant: bool = False
    note: str = ""


# (V1,R2) RC4-40, (V2,R3) RC4-128, (V4,R4) AES-128-or-RC4,
# (V5,R5) AES-256, (V5,R6) AES-256 ISO 32000-2.
# Hashcat modes: 10400 (R2), 10500 (R3/R4), 10600 (R5), 10700 (R6).
# The single V4/R4 entry below carries the RC4 label by default;
# handler_for() resolves it to the AES-128 label when CFM == "/AESV2".
HANDLERS: tuple[HandlerSpec, ...] = (
    HandlerSpec(
        v=1,
        revision=2,
        name="RC4-40",
        algorithm_label="RC4 40-bit (Revision 2)",
        key_bits=40,
        hashcat_mode=10400,
        deprecated=True,
        quantum_resistant=False,
        note="RC4 with a 40-bit key (Revision 2, PDF 1.2/1.3 era).",
    ),
    HandlerSpec(
        v=2,
        revision=3,
        name="RC4-128",
        algorithm_label="RC4 128-bit (Revision 3)",
        key_bits=128,
        hashcat_mode=10500,
        deprecated=True,
        quantum_resistant=False,
        note="RC4 with a variable-length key, commonly 128-bit (Revision 3).",
    ),
    HandlerSpec(
        v=4,
        revision=4,
        name="AES-128-or-RC4",
        algorithm_label="RC4 128-bit (Revision 4)",
        key_bits=128,
        hashcat_mode=10500,
        deprecated=True,
        quantum_resistant=False,
        note="Crypt-filter handler (Revision 4): AES-128 CBC when the "
        "standard crypt filter's CFM is /AESV2, otherwise RC4.",
    ),
    HandlerSpec(
        v=5,
        revision=5,
        name="AES-256",
        algorithm_label="AES-256 (Revision 5)",
        key_bits=256,
        hashcat_mode=10600,
        deprecated=False,
        quantum_resistant=True,
        note="AES-256, Revision 5 (ISO 32000-1 extension, Acrobat 9+).",
    ),
    HandlerSpec(
        v=5,
        revision=6,
        name="AES-256",
        algorithm_label="AES-256 (Revision 6 / ISO 32000-2)",
        key_bits=256,
        hashcat_mode=10700,
        deprecated=False,
        quantum_resistant=True,
        note="AES-256, Revision 6 (ISO 32000-2) with Algorithm 2.B hashing.",
    ),
)

_BY_PAIR = {(spec.v, spec.revision): spec for spec in HANDLERS}

_AES128_R4_LABEL = "AES-128 CBC (Revision 4)"


def handler_for(
    version: int,
    revision: int,
    cfm: Optional[str] = None,
) -> HandlerSpec:
    """Return the :class:`HandlerSpec` for a (V, R) pair.

    Known pairs return the registry entry (for V4/R4 the label is
    resolved from ``cfm``: ``"/AESV2"`` selects the AES-128 CBC label,
    anything else yields the RC4 label).  Unknown or future pairs return
    a graceful spec carrying the given V/R, ``hashcat_mode=None`` and an
    explanatory note instead of raising.
    """
    try:
        v = int(version)
    except (TypeError, ValueError):
        v = 0
    try:
        r = int(revision)
    except (TypeError, ValueError):
        r = 0

    spec = _BY_PAIR.get((v, r))
    if spec is None:
        return HandlerSpec(
            v=v,
            revision=r,
            name="Unknown/Future handler",
            algorithm_label=f"V={v} R={r}",
            key_bits=None,
            hashcat_mode=None,
            deprecated=False,
            quantum_resistant=False,
            note=(
                f"Unknown or future PDF Standard security handler "
                f"(V={v}, R={r}); no hashcat mode or algorithm label is "
                f"known for this combination. The raw /V and /R values "
                f"are reported as-is."
            ),
        )

    if spec.v == 4 and spec.revision == 4 and cfm == "/AESV2":
        return replace(
            spec,
            name="AES-128",
            algorithm_label=_AES128_R4_LABEL,
            note="Crypt-filter handler (Revision 4) using AES-128 CBC "
            "(standard crypt filter CFM=/AESV2).",
        )
    return spec


def describe_handler(
    version: int,
    revision: int,
    cfm: Optional[str] = None,
) -> dict:
    """Convenience wrapper returning the handler spec as a plain dict."""
    spec = handler_for(version, revision, cfm=cfm)
    return {
        "v": spec.v,
        "revision": spec.revision,
        "name": spec.name,
        "algorithm": spec.algorithm_label,
        "algorithm_label": spec.algorithm_label,
        "key_bits": spec.key_bits,
        "hashcat_mode": spec.hashcat_mode,
        "deprecated": spec.deprecated,
        "quantum_resistant": spec.quantum_resistant,
        "note": spec.note,
    }
