"""
Destroyer PDF Security Suite - Auto-Detect
==========================================

Best-effort extraction of identity hints from a PDF the operator owns:

* filename tokens (names, PAN / coupon identifiers, dates, application ids)
* document metadata (`/Author`, `/Title`, `/Subject`, `/Keywords`,
  `/Company`, ...)
* email addresses and phone numbers found in those fields
* date-like values in every field (``DDMMYYYY``, ``DD-MM-YYYY``, ``14 May 1996``)

Nothing is decrypted: if the PDF metadata is encrypted, hints come from the
filename only and a note says so.  Detection is intentionally conservative —
it reports candidates, it never claims they are correct.  Use the values with
``smart --template`` (or the TUI pattern composer) and override anything that
looks wrong.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List

from password_forge import COUPON_PATTERN, PAN_PATTERN
from pattern_builder import PatternError, parse_date_like

# Words that are almost never part of a person's password, or that are
# document/portal boilerplate.
STOPWORDS = {
    "pdf", "epan", "pan", "pancard", "aadhaar", "aadhar", "adhar",
    "uidai", "utiitsl", "nsdl", "income", "tax", "incometax", "itr", "form",
    "card", "application", "acknowledgement", "acknowledgment", "ack", "copy",
    "final", "new", "document", "doc", "docs", "scan", "scanned", "signed",
    "digitally", "file", "files", "download", "downloaded", "online", "print",
    "printed", "generated", "generate", "passbook", "statement", "bank",
    "account", "kyc", "india", "bharat", "gov", "govt", "government", "www",
    "http", "https", "com", "org", "net", "portal", "receipt", "invoice",
    "certificate", "notice", "return", "returns", "page", "pages", "the",
    "and", "for", "with", "from", "this", "that", "your", "you", "our",
    "e", "ekyc", "mypan", "epan", "electronic", "permanent", "number",
    "dob", "birth", "date", "details", "holder", "name", "address",
    "male", "female", "gender", "father", "mother", "signature", "photo",
    "reprint", "duplicate", "utility", "services", "limited", "private",
    "system", "systems", "soft", "software", "adobe", "microsoft", "foxit",
    "acrobat", "distiller", "writer", "word", "excel", "chrome", "edge",
}

COMPANY_HINTS = (
    "pvt", "ltd", "llp", "inc", "corp", "corporation", "bank", "technolog",
    "services", "solutions", "systems", "department", "ministry", "authority",
    "government", "enterprise", "industries", "consult", "group", "company",
    "utiitsl", "nsdl", "uidai", "infotech", "software",
)

ALPHA_TOKEN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z][A-Za-z'’.-]*")
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
DATE_TOKEN_PATTERNS = (
    re.compile(r"(?<!\d)(\d{8})(?!\d)"),
    re.compile(r"(?<!\d)(\d{6})(?!\d)"),
    re.compile(r"(?<!\d)(\d{1,4}[./-]\d{1,2}[./-]\d{1,4})(?!\d)"),
    re.compile(r"(?i)(\d{1,2}[\s-](?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*[\s-]\d{2,4})"),
)
PHONE_PATTERN = re.compile(r"\+?\d(?:[\d\s().-]{8,13})\d")

# Metadata fields that are useful for identity hints.  Creator/Producer are
# deliberately excluded from token mining (they are usually software names).
MINE_KEYS = ("author", "title", "subject", "keywords", "company", "organization")


@dataclass
class Detection:
    """Everything auto-detection could infer from one PDF."""

    path: str
    tokens: List[str] = field(default_factory=list)
    names: List[str] = field(default_factory=list)
    surnames: List[str] = field(default_factory=list)
    companies: List[str] = field(default_factory=list)
    emails: List[str] = field(default_factory=list)
    phones: List[str] = field(default_factory=list)
    identifiers: List[str] = field(default_factory=list)
    dates: List[str] = field(default_factory=list)
    parsed_dates: List[dt.date] = field(default_factory=list)
    metadata: Dict[str, str] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)

    def summary_rows(self) -> List[tuple]:
        """Rows for a Rich/plain table."""
        rows = [
            ("Identifiers", ", ".join(self.identifiers) or "—"),
            ("Names", ", ".join(self.names) or "—"),
            ("Surnames", ", ".join(self.surnames) or "—"),
            ("Dates", ", ".join(f"{d.isoformat()}" for d in self.parsed_dates) or "—"),
            ("Emails", ", ".join(self.emails) or "—"),
            ("Phones", ", ".join(self.phones) or "—"),
            ("Companies", ", ".join(self.companies) or "—"),
            ("Other tokens", ", ".join(self.tokens[:12]) or "—"),
        ]
        return rows


def _unique(values: Iterable[str]) -> List[str]:
    seen = set()
    result: List[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _clean_token(value: str) -> str:
    return value.strip(" \t\r\n'\".,;:()[]{}")


def _is_stopword(value: str) -> bool:
    lowered = value.lower()
    return lowered in STOPWORDS or len(lowered) < 2 or lowered.isdigit()


def _extract_identifiers(text: str) -> List[str]:
    upper = text.upper()
    found = PAN_PATTERN.findall(upper) + COUPON_PATTERN.findall(upper)
    # Other long mixed alphanumeric ids (application numbers, etc.)
    for chunk in re.findall(r"(?<![A-Z0-9])[A-Z0-9]{6,}(?![A-Z0-9])", upper):
        if any(ch.isdigit() for ch in chunk) and any(ch.isalpha() for ch in chunk):
            found.append(chunk)
    return _unique(found)


def _extract_dates(text: str) -> List[str]:
    values: List[str] = []
    for pattern in DATE_TOKEN_PATTERNS:
        for match in pattern.finditer(text):
            values.append(match.group(1))
    return _unique(values)


def _extract_emails(text: str) -> List[str]:
    return _unique(EMAIL_PATTERN.findall(text))


def _extract_phones(text: str) -> List[str]:
    values: List[str] = []
    for match in PHONE_PATTERN.finditer(text):
        digits = re.sub(r"\D", "", match.group(0))
        if 10 <= len(digits) <= 13 and len(set(digits)) > 2:
            values.append(digits)
    return _unique(values)


def _extract_alpha_tokens(text: str) -> List[str]:
    tokens: List[str] = []
    for match in ALPHA_TOKEN.finditer(text):
        token = _clean_token(match.group(0))
        if not token or _is_stopword(token):
            continue
        # Ignore single characters and fragments of identifiers such as
        # ABCDE1234F (the letters are followed by digits).
        if len(token) < 3:
            continue
        end = match.end()
        if end < len(text) and text[end].isdigit():
            continue
        tokens.append(token)
    return _unique(tokens)


def _looks_like_company(value: str) -> bool:
    lowered = value.lower()
    return any(hint in lowered for hint in COMPANY_HINTS)


def _read_metadata(path: str) -> Dict[str, str]:
    try:
        from pypdf import PdfReader
    except Exception:  # pragma: no cover - pypdf is a hard dependency
        return {}

    try:
        reader = PdfReader(str(path), strict=False)
    except Exception:
        return {}

    if getattr(reader, "is_encrypted", False):
        try:
            reader.decrypt("")
        except Exception:
            return {}

    try:
        info = reader.metadata
    except Exception:
        return {}
    if not info:
        return {}

    result: Dict[str, str] = {}
    try:
        items = info.items()
    except Exception:
        return {}
    for key, value in items:
        if value is None:
            continue
        name = str(key).lstrip("/").lower()
        text = re.sub(r"\s+", " ", str(value)).strip()
        if text:
            result[name] = text
    return result


def detect_from_text(text: str, path: str = "") -> Detection:
    """Detect hints from a filename or free-form text (no PDF parsing)."""
    detection = Detection(path=path)
    detection.tokens = _extract_alpha_tokens(text)
    detection.identifiers = _extract_identifiers(text)
    detection.emails = _extract_emails(text)
    detection.phones = _extract_phones(text)
    detection.dates = _extract_dates(text)

    for raw in detection.dates:
        try:
            parsed = parse_date_like(raw)
        except PatternError:
            continue
        if parsed not in detection.parsed_dates:
            detection.parsed_dates.append(parsed)

    # Heuristic name assignment: first alpha token -> given name,
    # last alpha token -> surname.  Users can override both.
    if detection.tokens:
        detection.names = [detection.tokens[0]]
        if len(detection.tokens) > 1:
            detection.surnames = [detection.tokens[-1]]
        detection.notes.append(
            "Name/surname inferred heuristically from the filename; "
            "override with --name / --surname if wrong."
        )
    return detection


def detect_from_path(path: str) -> Detection:
    """Detect hints from a PDF's filename and readable metadata."""
    source = Path(path)
    if not source.exists():
        raise FileNotFoundError(f"file not found: {path}")

    detection = detect_from_text(source.stem, str(source))
    metadata = _read_metadata(str(source))
    detection.metadata = metadata

    if not metadata:
        detection.notes.append(
            "No readable PDF metadata (absent or encrypted); hints come from "
            "the filename only."
        )

    mined_values = [metadata[key] for key in MINE_KEYS if key in metadata]
    mined_text = " | ".join(mined_values)

    if mined_text:
        for token in _extract_alpha_tokens(mined_text):
            if token not in detection.tokens:
                detection.tokens.append(token)
        for identifier in _extract_identifiers(mined_text):
            if identifier not in detection.identifiers:
                detection.identifiers.append(identifier)
        detection.emails = _unique(detection.emails + _extract_emails(mined_text))
        detection.phones = _unique(detection.phones + _extract_phones(mined_text))

        for raw in _extract_dates(mined_text):
            if raw not in detection.dates:
                detection.dates.append(raw)
            try:
                parsed = parse_date_like(raw)
            except PatternError:
                continue
            if parsed not in detection.parsed_dates:
                detection.parsed_dates.append(parsed)

        # Author metadata is the strongest name signal.
        author = metadata.get("author", "")
        author_tokens = [
            token for token in _extract_alpha_tokens(author)
            if len(token) >= 2
        ]
        if len(author_tokens) >= 2:
            detection.names = [author_tokens[0]]
            detection.surnames = [author_tokens[-1]]
            detection.notes.append(
                "Name/surname taken from PDF /Author; verify they match the owner."
            )
        elif len(author_tokens) == 1 and not detection.names:
            detection.names = author_tokens

        companies = [
            value for value in mined_values
            if _looks_like_company(value) and len(value) <= 80
        ]
        if "company" in metadata:
            companies.append(metadata["company"])
        detection.companies = _unique(companies)

    return detection
