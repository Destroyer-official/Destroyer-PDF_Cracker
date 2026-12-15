"""NIST SP 800-63B-4 aligned password strength assessment (v3.0).

Replaces the previous bare Shannon estimate with a zxcvbn-style
*guess-number* model (Dropbox zxcvbn; KAPM/KAPSM research 2025): the
password is segmented by a minimum-cost dynamic program over dictionary,
date, sequence, repeat, keyboard-spatial and brute-force matches, giving
an estimated number of guesses an offline attacker needs.

NIST SP 800-63B-4 (2025) policy layer on top:
  * minimum length (15 chars single-factor guidance; 8 shown for MFA context)
  * mandatory blocklist comparison of the *entire* password (not substrings)
  * NO composition rules and NO periodic-rotation advice (explicitly flagged)
  * Unicode permitted; length up to 64+ encouraged

Breach checking is offline-first: feed any breached-corpus text file, or
opt into the Have I Been Pwned k-anonymity range API (only the 5-char SHA-1
prefix ever leaves the machine; the fetcher is injectable for tests).
Crack-time projections include a hardware-growth model to 2027/2030, per
the 2027-2030 roadmap in RESEARCH_2027_2030.md.
"""

from __future__ import annotations

import hashlib
import math
import re
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from password_forge import COMMON_PASSWORDS

__all__ = [
    "ATTACK_RATES",
    "Blocklist",
    "StrengthResult",
    "assess_password",
    "breached_in_file",
    "crack_time_years",
    "estimate_guesses",
    "hibp_breach_count",
    "project_rate",
]

# Attacker guesses/second scenarios (documented estimates, not benchmarks).
ATTACK_RATES: Dict[str, float] = {
    "online_throttled": 100 / 3600,      # NIST-style rate limiting
    "online_unthrottled": 10.0,          # naive online endpoint
    "offline_slow_hash": 1.0e4,          # bcrypt-class verifier
    "offline_pdf_r6_gpu": 2.0e4,         # AES-256 R6 on a modern GPU (approx.)
    "offline_pdf_r4_gpu": 5.0e6,         # AES-128 R4 on a modern GPU (approx.)
    "offline_fast_hash_gpu": 1.0e10,     # NTLM-class upper bound (worst case)
}

_YEARLY_GROWTH = 1.6  # conservative GPU throughput growth assumption / year
_BASE_YEAR = 2026

_EXTRA_COMMON: Tuple[str, ...] = (
    "qwertyuiop", "iloveyou", "football", "baseball", "welcome", "monkey",
    "dragon", "superman", "trustno1", "hello123", "freedom", "whatever",
    "qazwsx", "starwars", "pokemon", "naruto", "lol123", "secret1",
    "admin123", "root123", "letmein1", "changeme", "default1", "password1",
    "password123", "1234567890", "987654321", "11223344", "5201314",
    "88888888", "66666666", "11111111", "00000000", "12121212",
    "india123", "delhi123", "mumbai123", "aadhaar", "pan12345", "epan2024",
    "epan2025", "epan2026", "nsdl123", "utiitsl", "protean123", "covid19",
    "corona2020", "workfromhome", "online123",
)

_LEET_MAP = str.maketrans({"4": "a", "@": "a", "8": "b", "3": "e", "1": "i", "!": "i",
                           "0": "o", "$": "s", "5": "s", "7": "t", "+": "t"})


class Blocklist:
    """Case-insensitive whole-password blocklist (NIST 63B-4 §3.1.1.2)."""

    def __init__(self, extra: Iterable[str] = ()):  # noqa: B008 - simple default
        words: Dict[str, int] = {}
        for index, word in enumerate(list(COMMON_PASSWORDS) + list(_EXTRA_COMMON)):
            words.setdefault(str(word).lower(), index + 1)
        for word in extra:
            if word:
                words.setdefault(str(word).lower(), len(words) + 1)
        self._rank: Dict[str, int] = words

    def rank(self, password: str) -> int:
        return self._rank.get(password.lower(), 0)

    def __contains__(self, password: str) -> bool:
        return password.lower() in self._rank

    def __len__(self) -> int:
        return len(self._rank)


_DEFAULT_BLOCKLIST = Blocklist()

_KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
                  "qazwsxedc", "1qaz2wsx3edc", "qwertyuiop[]")
_SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
              "0123456789", "`1234567890-=", "qwertyuiop", "asdfghjkl", "zxcvbnm")


def _charset_size(ch: str) -> int:
    if ch.islower():
        return 26
    if ch.isupper():
        return 26
    if ch.isdigit():
        return 10
    if ch.isprintable() and ord(ch) < 128:
        return 33
    return 100


def _is_date_token(text: str) -> bool:
    digits = re.sub(r"\D", "", text)
    if len(digits) == 8:
        for fmt in ("%d%m%Y", "%m%d%Y", "%Y%m%d"):
            try:
                import datetime as _dt

                _dt.datetime.strptime(digits, fmt)
                return True
            except ValueError:
                continue
    return False


def _sequence_guesses(text: str) -> Optional[float]:
    lowered = text.lower()
    for seq in _SEQUENCES:
        if lowered in seq:
            base = 4 if seq[0].isalpha() else 6
            return base * len(text) * (2 if lowered.isupper() else 1)
        if lowered in seq[::-1]:
            return 8 * len(text)
    return None


def _spatial_guesses(text: str) -> Optional[float]:
    lowered = text.lower()
    if len(lowered) < 4:
        return None
    for row in _KEYBOARD_ROWS:
        if lowered in row or lowered in row[::-1]:
            turns = 1
            return 94 * len(text) * turns
    return None


def _repeat_base(text: str) -> Optional[Tuple[str, int]]:
    for size in range(1, len(text) // 2 + 1):
        unit = text[:size]
        if unit * (len(text) // size) == text[: size * (len(text) // size)] and len(text) % size == 0:
            reps = len(text) // size
            if reps >= 2:
                return unit, reps
    return None


@dataclass
class StrengthResult:
    password_length: int
    guesses_log10: float
    guesses: float
    score: int  # 0..4 zxcvbn-style
    entropy_bits: float
    shannon_entropy_bits: float
    blocklisted: bool
    blocklist_rank: int
    breached: Optional[bool] = None
    breach_count: Optional[int] = None
    matches: List[Dict[str, object]] = field(default_factory=list)
    feedback: List[str] = field(default_factory=list)
    nist_warnings: List[str] = field(default_factory=list)
    nist_compliant: bool = True
    crack_times_years: Dict[str, float] = field(default_factory=dict)
    projections: Dict[str, Dict[str, float]] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, object]:
        return {
            "length": self.password_length,
            "guesses": self.guesses,
            "guesses_log10": round(self.guesses_log10, 2),
            "score": self.score,
            "entropy_bits": round(self.entropy_bits, 1),
            "shannon_entropy_bits": round(self.shannon_entropy_bits, 1),
            "blocklisted": self.blocklisted,
            "blocklist_rank": self.blocklist_rank,
            "breached": self.breached,
            "breach_count": self.breach_count,
            "matches": self.matches,
            "feedback": self.feedback,
            "nist_warnings": self.nist_warnings,
            "nist_compliant": self.nist_compliant,
            "crack_times_years": self.crack_times_years,
            "projections": self.projections,
        }


def estimate_guesses(password: str, blocklist: Optional[Blocklist] = None) -> Tuple[float, float, List[Dict[str, object]]]:
    """Minimum-cost segmentation; returns (guesses, shannon_bits, matches)."""
    blocklist = blocklist or _DEFAULT_BLOCKLIST
    n = len(password)
    if n == 0:
        return 1.0, 0.0, []
    # Shannon (kept for backward-compatible reporting; not the decision metric)
    counts: Dict[str, int] = {}
    for ch in password:
        counts[ch] = counts.get(ch, 0) + 1
    per_char = -sum((c / n) * math.log2(c / n) for c in counts.values())
    shannon = per_char * n

    # dp[i] = log10 guesses for password[:i]
    inf = float("inf")
    dp = [inf] * (n + 1)
    dp[0] = 0.0
    back: List[Optional[Tuple[int, str]]] = [None] * (n + 1)

    def relax(end: int, start: int, guesses: float, kind: str) -> None:
        cost = dp[start] + math.log10(max(guesses, 1.0))
        if cost < dp[end]:
            dp[end] = cost
            back[end] = (start, kind)

    rank = blocklist.rank(password)
    for end in range(1, n + 1):
        # brute-force single char
        relax(end, end - 1, _charset_size(password[end - 1]), "bruteforce")
        for start in range(end):
            text = password[start:end]
            length = end - start
            if length >= 3:
                low = text.lower()
                r = blocklist.rank(low)
                if r:
                    relax(end, start, r * (2 if text == text.upper() else 1), "dictionary")
                normalized = low.translate(_LEET_MAP)
                if normalized != low:
                    r2 = blocklist.rank(normalized)
                    if r2:
                        relax(end, start, r2 * 20, "leet_dictionary")
                if _is_date_token(text):
                    relax(end, start, 36525, "date")
                seq = _sequence_guesses(text)
                if seq:
                    relax(end, start, seq, "sequence")
                sp = _spatial_guesses(text)
                if sp:
                    relax(end, start, sp, "spatial")
                rep = _repeat_base(text)
                if rep:
                    unit, reps = rep
                    # cost of one unit (approx via its own charset) x reps
                    unit_guesses = 1.0
                    for ch in unit:
                        unit_guesses *= _charset_size(ch)
                    relax(end, start, unit_guesses * reps, "repeat")
    guesses_log10 = dp[n]
    guesses = 10 ** guesses_log10 if guesses_log10 < 308 else float("inf")

    matches: List[Dict[str, object]] = []
    pos = n
    while pos > 0 and back[pos] is not None:
        start, kind = back[pos]  # type: ignore[misc]
        matches.append({"token": password[start:pos], "kind": kind})
        pos = start
    matches.reverse()

    # Whole-password blocklist dominates (attacker tries it first).
    if rank:
        guesses = min(guesses, float(rank))
        guesses_log10 = math.log10(max(guesses, 1.0))
    return guesses, shannon, matches


def project_rate(rate: float, target_year: int, base_year: int = _BASE_YEAR) -> float:
    years = max(0, target_year - base_year)
    return rate * (_YEARLY_GROWTH ** years)


def crack_time_years(guesses: float, rate_per_second: float) -> float:
    if guesses == float("inf"):
        return float("inf")
    seconds = (guesses / 2) / max(rate_per_second, 1e-12)  # expected = half space
    return seconds / (365.25 * 24 * 3600)


def _format_years(years: float) -> float:
    return years if math.isfinite(years) else -1.0  # -1 encodes "not crackable"


def breached_in_file(password: str, path: str) -> bool:
    """True if the password appears in a plaintext corpus file (streamed)."""
    target_hash = hashlib.sha1(password.encode("utf-8")).hexdigest()
    with open(path, "r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            candidate = line.rstrip("\n").rstrip("\r")
            if candidate == password:
                return True
            if hashlib.sha1(candidate.encode("utf-8")).hexdigest() == target_hash:
                return True
    return False


def hibp_breach_count(
    password: str,
    fetcher: Optional[Callable[[str], str]] = None,
) -> int:
    """Have I Been Pwned range check; only the 5-char SHA-1 prefix is sent.

    ``fetcher(prefix) -> response text`` is injectable for tests/offline use.
    Returns the breach count (0 = not found).
    """
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    if fetcher is None:
        def _fetch(p: str) -> str:
            request = urllib.request.Request(
                f"https://api.pwnedpasswords.com/range/{p}",
                headers={"User-Agent": "Destroyer-PDF-Suite/3.0"},
            )
            with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310 - fixed HIBP host
                return response.read().decode("utf-8", "ignore")

        fetcher = _fetch
    body = fetcher(prefix)
    for line in body.splitlines():
        parts = line.strip().split(":")
        if parts and parts[0].upper() == suffix:
            try:
                return int(parts[1]) if len(parts) > 1 else 1
            except ValueError:
                return 1
    return 0


def assess_password(
    password: str,
    blocklist: Optional[Blocklist] = None,
    breached_file: Optional[str] = None,
    use_hibp: bool = False,
    hibp_fetcher: Optional[Callable[[str], str]] = None,
) -> StrengthResult:
    blocklist = blocklist or _DEFAULT_BLOCKLIST
    guesses, shannon, matches = estimate_guesses(password, blocklist)
    blocklisted = password in blocklist
    rank = blocklist.rank(password)

    if guesses < 1e3:
        score = 0
    elif guesses < 1e6:
        score = 1
    elif guesses < 1e8:
        score = 2
    elif guesses < 1e10:
        score = 3
    else:
        score = 4

    feedback: List[str] = []
    kinds = {str(m["kind"]) for m in matches}
    if blocklisted:
        feedback.append("This password is on the common-password blocklist; it will be among the first guesses. Choose a different one.")
    if "date" in kinds:
        feedback.append("Avoid dates (birthdays/anniversaries): date-only secrets are searched exhaustively.")
    if "sequence" in kinds or "spatial" in kinds:
        feedback.append("Sequences and keyboard walks (abc, qwerty) are guessed almost immediately.")
    if "repeat" in kinds:
        feedback.append("Repeated patterns are far weaker than their length suggests.")
    if "leet_dictionary" in kinds:
        feedback.append("Leet-swapping a dictionary word (p@ssw0rd) adds almost no guessing cost.")
    if score < 3:
        feedback.append("Use a longer, multi-word passphrase (see 'generate --passphrase').")
    if not feedback:
        feedback.append("Reasonable guess resistance. Length remains your strongest lever.")

    nist_warnings: List[str] = []
    if len(password) < 15:
        nist_warnings.append(
            "Below the NIST SP 800-63B-4 15-character minimum for single-factor memorized secrets "
            "(8 is the floor when combined with a second factor)."
        )
    if blocklisted:
        nist_warnings.append("NIST SP 800-63B-4 §3.1.1.2: verifiers must reject blocklisted passwords (entire-password comparison).")
    nist_compliant = not nist_warnings

    breached: Optional[bool] = None
    breach_count: Optional[int] = None
    if breached_file:
        breached = breached_in_file(password, breached_file)
        breach_count = 1 if breached else 0
        if breached:
            nist_warnings.append("Found in the supplied breached corpus: must be rejected under NIST SP 800-63B-4 blocklist rules.")
            nist_compliant = False
    if use_hibp:
        breach_count = hibp_breach_count(password, hibp_fetcher)
        breached = breach_count > 0
        if breached:
            nist_warnings.append(f"Found in Have I Been Pwned breach corpus ({breach_count:,} times): must be rejected.")
            nist_compliant = False

    crack_times = {
        name: _format_years(crack_time_years(guesses, rate))
        for name, rate in ATTACK_RATES.items()
    }
    projections: Dict[str, Dict[str, float]] = {}
    for year in (2027, 2030):
        projections[str(year)] = {
            name: _format_years(crack_time_years(guesses, project_rate(rate, year)))
            for name, rate in ATTACK_RATES.items()
        }

    return StrengthResult(
        password_length=len(password),
        guesses_log10=math.log10(max(guesses, 1.0)),
        guesses=guesses,
        score=score,
        entropy_bits=math.log2(guesses) if guesses > 1 else 0.0,
        shannon_entropy_bits=shannon,
        blocklisted=blocklisted,
        blocklist_rank=rank,
        breached=breached,
        breach_count=breach_count,
        matches=matches,
        feedback=feedback,
        nist_warnings=nist_warnings,
        nist_compliant=nist_compliant,
        crack_times_years=crack_times,
        projections=projections,
    )
