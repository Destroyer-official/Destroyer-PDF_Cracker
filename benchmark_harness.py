"""Benchmark harness + hardware-growth refresh (v3.1, roadmap 2030 item).

Measures what the roadmap's crack-time projections assume:
  * native validator throughput for the PDF actually under test
    (Revision 2-4 fast path and AES-256 R5/R6 Algorithm 2.B path),
  * candidate generation rates (smart engine sample),
and reports them next to the `strength_v2` projection model so the
1.6x/year hardware-growth assumption can be re-based against reality
instead of folklore.  Benchmarks use wrong-password candidates only;
timing never touches real credentials beyond synthetic fixtures the
caller supplies.
"""

from __future__ import annotations

import time
from typing import Callable, Dict, Iterable, List, Optional

__all__ = [
    "GROWTH_MODEL",
    "benchmark_pdf",
    "benchmark_generation",
    "full_benchmark",
]


# Documented projection model (strength_v2): GPU throughput growth/year.
GROWTH_MODEL: Dict[str, object] = {
    "base_year": 2026,
    "yearly_growth": 1.6,
    "note": "Conservative planning assumption; re-base yearly from measured rates.",
}


def benchmark_pdf(pdf_path: str, samples: int = 100) -> Dict[str, object]:
    """Time the native validator for ``pdf_path`` with wrong candidates."""
    from pdf_recover import _make_fast_validator, inspect_encryption

    info = inspect_encryption(pdf_path)
    validator = _make_fast_validator(pdf_path)
    candidates = [f"benchmark-wrong-{i}-zz" for i in range(samples)]
    started = time.perf_counter()
    hits = 0
    if validator is not None:
        for candidate in candidates:
            if validator.check_user(candidate):
                hits += 1
        elapsed = time.perf_counter() - started
        rate = samples / elapsed if elapsed > 0 else float("inf")
        mode = "native-fast-validator"
    else:
        elapsed = time.perf_counter() - started
        rate = 0.0
        mode = "pypdf-fallback (not timed here)"
    return {
        "pdf": pdf_path,
        "algorithm": info.algorithm,
        "revision": info.revision,
        "samples": samples,
        "elapsed_seconds": round(elapsed, 4),
        "checks_per_second_single_core": round(rate, 1) if rate else None,
        "mode": mode,
        "unexpected_hits": hits,
    }


def benchmark_generation(generate: Callable[[], Iterable[str]], samples: int = 20000) -> Dict[str, object]:
    started = time.perf_counter()
    count = 0
    for _candidate in generate():
        count += 1
        if count >= samples:
            break
    elapsed = time.perf_counter() - started
    return {
        "candidates": count,
        "elapsed_seconds": round(elapsed, 4),
        "words_per_second": round(count / elapsed, 1) if elapsed > 0 else None,
    }


def full_benchmark(pdf_path: Optional[str] = None, samples: int = 100) -> Dict[str, object]:
    """Validator (optional PDF) + a smart-generation sample + growth model."""
    report: Dict[str, object] = {"growth_model": GROWTH_MODEL}
    if pdf_path:
        report["validator"] = benchmark_pdf(pdf_path, samples=samples)

    def _smart_sample():
        from smart_patterns import SmartProfile, SmartWordlist

        swl = SmartWordlist(SmartProfile(), groups=["full_date"], min_len=1)
        yield from swl.iter_candidates()

    report["generation"] = benchmark_generation(_smart_sample, samples=20000)
    return report
