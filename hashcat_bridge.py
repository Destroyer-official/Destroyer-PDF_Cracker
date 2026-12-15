"""Hashcat / John bridge for PDF password recovery (v3.0).

Extracts the ``$pdf$...`` hash line understood by hashcat modes
10400 (PDF 1.1-1.3, R2), 10500 (PDF 1.4-1.6, R3/R4), 10600 (PDF 1.7 Level 3,
R5) and 10700 (PDF 1.7 Level 8, R6), using the field layout documented by
John the Ripper's ``pdf2john.py`` (V, R, Length, P, EncryptMetadata, ID,
U, O, OE, UE) and hashcat's module tokenisers.  This lets users run the
GPU attack (dictionary / rule / PCFG ``-a 4`` / mask) when hashcat is
installed, while Destroyer's native engine remains the zero-dependency path.

Nothing is executed unless the tool is present *and* the caller explicitly
runs the returned command; :func:`build_hashcat_command` only constructs it.
"""

from __future__ import annotations

import shutil
import struct
from typing import Dict, List, Optional, Tuple

try:
    import pypdf
except Exception:  # pragma: no cover
    pypdf = None  # type: ignore

__all__ = [
    "BridgeError",
    "REVISION_TO_MODE",
    "build_hashcat_command",
    "command_to_string",
    "extract_encryption_fields",
    "find_tool",
    "format_pdf_hash",
    "recommend_mode",
]


class BridgeError(RuntimeError):
    """Raised when a PDF cannot be exported for an external cracker."""


REVISION_TO_MODE: Dict[int, int] = {2: 10400, 3: 10500, 4: 10500, 5: 10600, 6: 10700}

_MODE_NAMES: Dict[int, str] = {
    10400: "PDF 1.1 - 1.3 (Acrobat 2 - 4)",
    10500: "PDF 1.4 - 1.6 (Acrobat 5 - 8)",
    10600: "PDF 1.7 Level 3 (Acrobat 9)",
    10700: "PDF 1.7 Level 8 (Acrobat 10 - 11)",
}


def _entry_bytes(value) -> bytes:
    if value is None:
        return b""
    original = getattr(value, "original_bytes", None)
    if isinstance(original, (bytes, bytearray)):
        return bytes(original)
    if isinstance(value, bytes):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("latin-1", "replace")
    return bytes(value)


def _pdf_bool(value, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).lower()
    return text in ("true", "1", "/true")


def _signed32(value: int) -> int:
    value = int(value) & 0xFFFFFFFF
    return value - 0x100000000 if value >= 0x80000000 else value


def extract_encryption_fields(pdf_path: str) -> Dict[str, object]:
    """Read the Standard security handler fields needed for export."""
    if pypdf is None:
        raise BridgeError("pypdf is not installed. Run: pip install pypdf")
    reader = pypdf.PdfReader(pdf_path)
    if not reader.is_encrypted:
        raise BridgeError(f"{pdf_path} is not encrypted; nothing to export")
    encrypt = reader.trailer.get("/Encrypt")
    if encrypt is None:
        raise BridgeError("encrypted document has no /Encrypt dictionary")
    encrypt = encrypt.get_object()

    version = int(encrypt.get("/V", 0) or 0)
    revision = int(encrypt.get("/R", 0) or 0)
    length_bits = int(encrypt.get("/Length", 0) or 0)
    if revision == 2:
        length_bits = length_bits or 40
    elif revision in (3, 4):
        length_bits = length_bits or 128
    elif revision in (5, 6):
        length_bits = 256

    doc_id_raw = reader.trailer.get("/ID")
    doc_id = _entry_bytes(doc_id_raw[0]) if doc_id_raw else b""

    fields: Dict[str, object] = {
        "V": version,
        "R": revision,
        "Length": length_bits,
        "P": _signed32(int(encrypt.get("/P", 0) or 0)),
        "EncryptMetadata": 1 if _pdf_bool(encrypt.get("/EncryptMetadata", True)) else 0,
        "ID": doc_id,
        "O": _entry_bytes(encrypt.get("/O")),
        "U": _entry_bytes(encrypt.get("/U")),
        "OE": _entry_bytes(encrypt.get("/OE")),
        "UE": _entry_bytes(encrypt.get("/UE")),
    }
    return fields


def recommend_mode(fields: Dict[str, object]) -> Optional[int]:
    return REVISION_TO_MODE.get(int(fields.get("R", 0) or 0))


def format_pdf_hash(fields: Dict[str, object]) -> Tuple[int, str]:
    """Return ``(hashcat_mode, hash_line)`` for extracted fields."""
    revision = int(fields.get("R", 0) or 0)
    mode = recommend_mode(fields)
    if mode is None:
        raise BridgeError(
            f"Revision {revision} has no hashcat PDF mode "
            f"(supported: {sorted(REVISION_TO_MODE)})"
        )

    def seg(data: bytes) -> str:
        return f"{len(data)}*{data.hex()}"

    parts = [
        "$pdf$" + str(fields["V"]),
        str(revision),
        str(fields["Length"]),
        str(fields["P"]),
        str(fields["EncryptMetadata"]),
        seg(bytes(fields["ID"])),  # type: ignore[arg-type]
        seg(bytes(fields["U"])),  # type: ignore[arg-type]
        seg(bytes(fields["O"])),  # type: ignore[arg-type]
    ]
    if revision in (5, 6):
        parts.append(seg(bytes(fields["OE"])))  # type: ignore[arg-type]
        parts.append(seg(bytes(fields["UE"])))  # type: ignore[arg-type]
    return mode, "*".join(parts)


def extract_pdf_hash(pdf_path: str) -> Tuple[int, str, Dict[str, object]]:
    fields = extract_encryption_fields(pdf_path)
    mode, line = format_pdf_hash(fields)
    return mode, line, fields


def find_tool(name: str = "hashcat") -> Optional[str]:
    return shutil.which(name)


def build_hashcat_command(
    pdf_path: str,
    hash_file: str,
    wordlist: Optional[str] = None,
    attack: str = "dictionary",
    rules_file: Optional[str] = None,
    pcfg_ruleset: Optional[str] = None,
    mask: Optional[str] = None,
    mode: Optional[int] = None,
    hashcat_path: str = "hashcat",
    extra: Optional[List[str]] = None,
) -> List[str]:
    """Construct (do not run) a hashcat command line for this PDF.

    Attack modes: ``dictionary`` (-a 0), ``hybrid`` (-a 6, wordlist+mask),
    ``pcfg`` (-a 4, needs a ruleset directory from pcfg_engine export),
    ``mask`` (-a 3, brute-force mask; provide mask=...).
    """
    fields = extract_encryption_fields(pdf_path)
    resolved_mode = mode or recommend_mode(fields)
    if resolved_mode is None:
        raise BridgeError(f"no hashcat mode for Revision {fields.get('R')}")
    argv = [hashcat_path, "-m", str(resolved_mode), hash_file]
    attack = attack.lower()
    if attack == "dictionary":
        argv += ["-a", "0"]
        if not wordlist:
            raise BridgeError("dictionary attack needs a wordlist path")
        argv.append(wordlist)
    elif attack == "hybrid":
        argv += ["-a", "6"]
        if not wordlist:
            raise BridgeError("hybrid attack needs a wordlist path")
        argv.append(wordlist)
        if mask:
            argv.append(mask)
    elif attack == "pcfg":
        argv += ["-a", "4", hash_file]
        if not pcfg_ruleset:
            raise BridgeError("pcfg attack needs a ruleset directory (see pcfg export)")
        argv.append(pcfg_ruleset)
    elif attack == "mask":
        argv += ["-a", "3"]
        if not mask:
            raise BridgeError("mask attack needs a mask (e.g. ?l?l?l?d?d)")
        argv.append(mask)
    else:
        raise BridgeError(f"unknown attack {attack!r}; use dictionary|hybrid|pcfg|mask")
    if rules_file:
        argv += ["-r", rules_file]
    if extra:
        argv += list(extra)
    return argv


def command_to_string(argv: List[str]) -> str:
    import shlex

    return shlex.join(argv)
