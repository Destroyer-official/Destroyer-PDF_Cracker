"""
Destroyer PDF Security Suite - Target Profile Wordlist Bridge
Connects the vendored Destroyer wordlist generator (``destroyer/``) with the
PDF recovery engine. Turns a reconnaissance profile (JSON file or CLI fields)
into a stream of high-probability password candidates.

Besides the generator's PCFG / mangling / passphrase output, the bridge emits
bare date-of-birth variants first, because Indian government PDFs (e-PAN,
e-Aadhaar, Form 16, ...) are commonly protected with ``DDMMYYYY``.
"""

from __future__ import annotations

import datetime
import json
import os
from typing import Any, Dict, Iterator, Optional

from destroyer.config import load_configuration
from destroyer.core.engine import DestroyerEngine
from destroyer.core.streamer import StreamWriter
from destroyer.models.profile import TargetProfile
from password_forge import DEFAULT_DATE_FORMATS, resolve_date_format

MODE_CHOICES = ("fast", "standard", "deep", "passphrase")
LEET_CHOICES = ("off", "light", "standard")

# Additional delimited / compact layouts seen in identity documents.
EXTRA_DATE_FORMATS = (
    "ddmmyyyy",
    "ddmmyy",
    "yyyymmdd",
    "yymmdd",
    "mmddyyyy",
    "dd-mm-yyyy",
    "dd/mm/yyyy",
    "dd.mm.yyyy",
    "dd-mm-yy",
    "dd/mm/yy",
    "dd.mm.yy",
    "yyyy-mm-dd",
    "yyyy/mm/dd",
)


def load_profile_dict(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("Profile JSON must contain an object")
    return data


def collect_fields(args) -> Dict[str, Any]:
    """Extracts profile fields from parsed CLI arguments."""
    fields: Dict[str, Any] = {
        "name": getattr(args, "name", None),
        "surname": getattr(args, "surname", None),
        "nick": getattr(args, "nick", None),
        "email": getattr(args, "email", None),
        "birthdate": getattr(args, "dob", None) or getattr(args, "birthdate", None),
        "mobile": getattr(args, "phone", None),
        "company": getattr(args, "company", None),
        "company_acronym": getattr(args, "company_acronym", None),
        "department": getattr(args, "department", None),
        "city": getattr(args, "city", None),
        "sports_team": getattr(args, "team", None),
        "keywords": list(getattr(args, "keyword", None) or []),
        "pet_names": list(getattr(args, "pet", None) or []),
        "children_names": list(getattr(args, "child", None) or []),
        "handles": list(getattr(args, "handle", None) or []),
    }
    # The template engine uses --name as a repeated list; normalise to a string.
    if isinstance(fields["name"], list):
        fields["name"] = fields["name"][0] if fields["name"] else None
    return {key: value for key, value in fields.items() if value not in (None, "", [])}


def build_profile(profile_path: Optional[str] = None, fields: Optional[Dict[str, Any]] = None,
                  extra_keywords: Optional[Iterator[str]] = None) -> Optional[TargetProfile]:
    """Merges a JSON profile with CLI-supplied fields (CLI values win)."""
    data: Dict[str, Any] = {}
    if profile_path:
        data.update(load_profile_dict(profile_path))
    if fields:
        data.update(fields)

    keywords = list(data.get("keywords") or [])
    if extra_keywords:
        keywords.extend(extra_keywords)
    if keywords:
        data["keywords"] = list(dict.fromkeys(keywords))

    if not any(
        data.get(key)
        for key in ("name", "surname", "nick", "birthdate", "mobile", "email",
                    "company", "keywords", "pet_names", "children_names", "handles")
    ):
        return None
    return TargetProfile.from_dict(data)


def build_engine(
    profile: TargetProfile,
    mode: str = "standard",
    min_len: int = 1,
    max_len: int = 64,
    leet: str = "light",
    include_corporate: bool = True,
    nist: bool = False,
) -> DestroyerEngine:
    if mode not in MODE_CHOICES:
        raise ValueError(f"Unknown mode '{mode}', expected one of {MODE_CHOICES}")
    if leet not in LEET_CHOICES:
        raise ValueError(f"Unknown leet mode '{leet}', expected one of {LEET_CHOICES}")
    return DestroyerEngine(
        profile=profile,
        config=load_configuration(),
        mode=mode,
        min_len=min_len,
        max_len=max_len,
        leet_mode=leet,
        include_corporate=include_corporate,
        nist_mode=nist,
    )


def _case_variants(token: str) -> Iterator[str]:
    seen = set()
    for variant in (token, token.lower(), token.upper(), token.capitalize()):
        if variant and variant not in seen:
            seen.add(variant)
            yield variant


def _iter_birthdate_variants(profile: TargetProfile) -> Iterator[str]:
    """Yields exact date layouts and name+date combinations for the profile DOB."""
    comp = profile.birth_components or {}
    dd, mm, yyyy = comp.get("dd"), comp.get("mm"), comp.get("yyyy")
    if not (dd and mm and yyyy):
        return

    try:
        day = datetime.date(int(yyyy), int(mm), int(dd))
    except ValueError:
        return

    formats = list(dict.fromkeys(EXTRA_DATE_FORMATS + tuple(DEFAULT_DATE_FORMATS)))
    date_strings = [day.strftime(resolve_date_format(fmt)) for fmt in formats]
    date_strings.extend([
        dd + mm + yyyy,
        dd + mm + yyyy[-2:],
        yyyy + mm + dd,
        dd + mm,
        mm + dd,
        dd + yyyy,
        yyyy + dd,
        dd + "-" + mm,
        dd + "/" + mm,
        dd + mm + yyyy[-3:],
    ])
    date_strings = list(dict.fromkeys(date_strings))

    yield from date_strings

    name_tokens = [
        profile.name,
        profile.surname,
        profile.nick,
        (profile.name + profile.surname) if profile.name and profile.surname else "",
        (profile.name[0] + profile.surname) if profile.name and profile.surname else "",
    ]
    name_tokens = [token for token in dict.fromkeys(name_tokens) if len(token) >= 2]
    for token in name_tokens:
        for variant in _case_variants(token):
            for date_string in date_strings[:8]:
                yield f"{variant}{date_string}"
                yield f"{date_string}{variant}"
                for sep in ("", "_", "@", "-"):
                    yield f"{variant}{sep}{date_string}"


def iter_profile_candidates(
    profile: TargetProfile,
    mode: str = "standard",
    min_len: int = 1,
    max_len: int = 64,
    leet: str = "light",
    include_corporate: bool = True,
    nist: bool = False,
    with_dates: bool = True,
) -> Iterator[str]:
    """
    Streams targeted candidates: exact DOB layouts first, then the full
    Destroyer generator pipeline (passphrases, PCFG templates, corporate
    rollovers, mangling, keyboard walks, Markov variants).
    """
    if with_dates:
        for candidate in _iter_birthdate_variants(profile):
            if min_len <= len(candidate) <= max_len:
                yield candidate

    engine = build_engine(
        profile,
        mode=mode,
        min_len=min_len,
        max_len=max_len,
        leet=leet,
        include_corporate=include_corporate,
        nist=nist,
    )
    for candidate in engine.generate_candidates():
        if min_len <= len(candidate) <= max_len:
            yield candidate


def write_profile_wordlist(
    profile: TargetProfile,
    output_path: str,
    mode: str = "standard",
    min_len: int = 1,
    max_len: int = 64,
    leet: str = "light",
    include_corporate: bool = True,
    nist: bool = False,
    with_dates: bool = True,
) -> Dict[str, Any]:
    """Streams profile candidates straight to disk with dedupe + metrics."""
    streamer = StreamWriter(
        filepath=output_path,
        min_len=min_len,
        max_len=max_len,
        dedup_capacity=1_500_000,
    )
    return streamer.write_stream(
        iter_profile_candidates(
            profile,
            mode=mode,
            min_len=min_len,
            max_len=max_len,
            leet=leet,
            include_corporate=include_corporate,
            nist=nist,
            with_dates=with_dates,
        )
    )
