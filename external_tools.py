"""External validator/converter integration (veraPDF, Ghostscript).

Design principle: *graceful absence everywhere*.  Every public function in
this module works (returns ``None`` / ``False`` / a documented default, or
raises the documented :class:`ArchiveExportError` where conversion was
explicitly requested) when the external tool is not installed.  Nothing
here requires the tool to be present, and subprocess failures from a
validator are reported in the returned dict rather than raised.

Resolution order
----------------
``find_verapdf`` / ``find_ghostscript`` resolve an executable as:

1. an explicit argument (strict: a path-like explicit value that does not
   exist resolves to ``None`` with *no* fallback, so
   ``executable="/nonexistent/verapdf-xyz"`` reliably means "absent");
2. an environment variable (``$VERAPDF`` / ``$GHOSTSCRIPT``);
3. ``shutil.which`` over the known candidate names
   (``verapdf``/``verapdf.bat``, ``gswin64c``/``gs``/``gswin32c``).

``find_tool`` is the generic version: environment override first, then
``shutil.which`` for each candidate.  An environment value that does not
resolve falls through to the candidates (a stale env var should not hide
a working tool on ``PATH``), whereas an *explicit* argument is strict.

veraPDF profile selection
-------------------------
``run_verapdf`` uses the profile declared in the document's catalog XMP
metadata (``pdfaid:part``/``pdfaid:conformance`` or ``pdfuaid:part``,
following the conventions in ``pdf_forensics._xmp_fields``) when one is
present, via :func:`vera_profile_for`.  When no profile can be derived --
plain PDF, missing/broken XMP, encrypted file, unreadable file -- the
documented default is ``"2b"`` (PDF/A-2 conformance B).

Note on the default: veraPDF's own CLI default profile is ``1b``
(PDF/A-1b), but this module deliberately returns ``2b`` instead.  PDF/A-2
is the most widely produced archival profile, and validating an
undeclared document against the stricter/older PDF/A-1 rules tends to
produce misleading failures; ``2b`` is the conservative common baseline.
Callers that want veraPDF's native default can pass ``profile="1b"``
explicitly.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Dict, Optional, Sequence

try:  # pypdf is a declared dependency, but profile detection must not
    import pypdf  # pragma: no cover - exercised when installed
except Exception:  # pragma: no cover
    pypdf = None  # type: ignore[assignment]

__all__ = [
    "ArchiveExportError",
    "DEFAULT_VERAPDF_PROFILE",
    "export_pdf_a4",
    "find_ghostscript",
    "find_tool",
    "find_verapdf",
    "ghostscript_available",
    "run_verapdf",
    "vera_available",
    "vera_profile_for",
]

#: Documented fallback veraPDF profile (see module docstring).
DEFAULT_VERAPDF_PROFILE = "2b"

VERAPDF_ENV_VAR = "VERAPDF"
GHOSTSCRIPT_ENV_VAR = "GHOSTSCRIPT"
_VERAPDF_CANDIDATES = ("verapdf", "verapdf.bat")
_GHOSTSCRIPT_CANDIDATES = ("gswin64c", "gs", "gswin32c")

_PDFAID_PART_RE = re.compile(
    r"(?:<pdfaid:part>(\d+)</pdfaid:part>|pdfaid:part\s*=\s*\"(\d+)\")"
)
_PDFAID_CONFORMANCE_RE = re.compile(
    r"(?:<pdfaid:conformance>([^<\s]+)</pdfaid:conformance>"
    r"|pdfaid:conformance\s*=\s*\"([^\"]+)\")"
)
_PDFUAID_PART_RE = re.compile(
    r"(?:<pdfuaid:part>(\d+)</pdfuaid:part>|pdfuaid:part\s*=\s*\"(\d+)\")"
)

# veraPDF text-output heuristics, tried in order by _count_failed_checks.
_FAILED_CHECKS_PATTERNS = (
    re.compile(r"FailedChecks\s*[:=]\s*(\d+)", re.IGNORECASE),
    re.compile(r"Failed checks?\s*[:=]\s*(\d+)", re.IGNORECASE),
    re.compile(r"number of (?:validation )?errors?\s*[:=]?\s*(\d+)", re.IGNORECASE),
    re.compile(r"validation errors?\s*[:=]\s*(\d+)", re.IGNORECASE),
    re.compile(r"\berrors?\s*[:=]\s*(\d+)", re.IGNORECASE),
    re.compile(r"\b(\d+)\s+errors?\b", re.IGNORECASE),
)


class ArchiveExportError(RuntimeError):
    """Raised when PDF/A archival export cannot be performed.

    Covers: Ghostscript not installed, conversion timeout, and
    Ghostscript exiting non-zero (the message includes an output tail).
    """


def _is_path_like(value: str) -> bool:
    return (
        "/" in value
        or "\\" in value
        or (len(value) > 1 and value[1] == ":")  # Windows drive, e.g. C:\...
        or value.lower().endswith((".bat", ".exe", ".com", ".cmd"))
        or os.path.isfile(value)
    )


def _resolve_explicit(value: str | None) -> str | None:
    """Resolve one explicit/env/candidate value, strictly.

    Path-like values are returned only when the file exists; bare names
    are looked up on ``PATH``.  Anything unresolvable returns ``None``.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if _is_path_like(text):
        return text if os.path.isfile(text) else None
    return shutil.which(text)


def find_tool(candidates: Sequence[str], env_var: str | None = None) -> str | None:
    """Find an external tool by environment override, then ``PATH``.

    The ``env_var`` value (when set and resolvable) wins.  Otherwise each
    candidate is tried in order: path-like candidates must exist as files,
    bare names go through :func:`shutil.which`.  Returns ``None`` when
    nothing resolves -- e.g. a nonexistent path-like candidate.
    """
    if env_var:
        resolved = _resolve_explicit(os.environ.get(env_var))
        if resolved is not None:
            return resolved
        # Unresolvable env override falls through to PATH candidates.
    for candidate in candidates or ():
        resolved = _resolve_explicit(str(candidate))
        if resolved is not None:
            return resolved
    return None


def find_verapdf(explicit: str | None = None) -> str | None:
    """Locate veraPDF: *explicit* > ``$VERAPDF`` > ``which``.

    An explicit value is strict: if it does not resolve (in particular a
    nonexistent path like ``/nonexistent/verapdf-xyz``) this returns
    ``None`` without falling back.
    """
    if explicit is not None:
        return _resolve_explicit(explicit)
    return find_tool(_VERAPDF_CANDIDATES, env_var=VERAPDF_ENV_VAR)


def find_ghostscript(explicit: str | None = None) -> str | None:
    """Locate Ghostscript: *explicit* > ``$GHOSTSCRIPT`` > ``which``.

    Candidates are ``gswin64c`` (Windows 64-bit), ``gs``, ``gswin32c``.
    Explicit values are strict, as in :func:`find_verapdf`.
    """
    if explicit is not None:
        return _resolve_explicit(explicit)
    return find_tool(_GHOSTSCRIPT_CANDIDATES, env_var=GHOSTSCRIPT_ENV_VAR)


def vera_available() -> bool:
    """True when a veraPDF executable can be located."""
    return find_verapdf() is not None


def ghostscript_available() -> bool:
    """True when a Ghostscript executable can be located."""
    return find_ghostscript() is not None


def _first_group(match) -> str:
    if match is None:
        return ""
    for group in match.groups():
        if group:
            return str(group).strip()
    return ""


def _profile_from_xmp_text(text: str | None) -> str:
    """Pure helper: derive a veraPDF profile id from raw XMP text.

    ``pdfuaid:part`` takes precedence (``ua2``/``ua1``) because PDF/UA
    profiles are the rarer, more specific claim; otherwise PDF/A:
    part 4 -> ``"4"`` (``"4f"`` for conformance ``f``), parts 1-3 ->
    ``"<part><conformance>"`` with conformance ``a``/``b``/``u``
    (part 1: ``a``/``b`` only), defaulting the suffix to ``b``.
    Anything unrecognised yields :data:`DEFAULT_VERAPDF_PROFILE`.
    """
    if not text:
        return DEFAULT_VERAPDF_PROFILE
    ua_part = _first_group(_PDFUAID_PART_RE.search(text))
    if ua_part:
        return "ua2" if ua_part == "2" else "ua1"
    part = _first_group(_PDFAID_PART_RE.search(text))
    if not part:
        return DEFAULT_VERAPDF_PROFILE
    conformance = _first_group(_PDFAID_CONFORMANCE_RE.search(text)).lower()
    if part == "4":
        return "4f" if conformance == "f" else "4"
    if part == "1":
        return "1" + (conformance if conformance in ("a", "b") else "b")
    if part in ("2", "3"):
        return part + (conformance if conformance in ("a", "b", "u") else "b")
    return DEFAULT_VERAPDF_PROFILE


def vera_profile_for(pdf_path: str) -> str:
    """Derive the veraPDF profile id declared by *pdf_path*'s XMP.

    Opens the file with pypdf, reads the catalog ``/Metadata`` XMP stream
    (same access pattern as ``pdf_forensics._xmp_fields``), and applies
    :func:`_profile_from_xmp_text`.  Returns ``"2b"`` -- the documented
    default -- on any error (missing file, no pypdf, encrypted/locked
    document, no XMP, unrecognised declaration).
    """
    if pypdf is None:
        return DEFAULT_VERAPDF_PROFILE
    try:
        reader = pypdf.PdfReader(str(pdf_path))
        if getattr(reader, "is_encrypted", False):
            try:
                reader.decrypt("")
            except Exception:
                pass
        root = reader.trailer["/Root"].get_object()
        metadata = root.get("/Metadata")
        if metadata is None:
            return DEFAULT_VERAPDF_PROFILE
        data = metadata.get_object().get_data()
        text = data.decode("utf-8", "ignore") if isinstance(data, (bytes, bytearray)) else str(data)
        return _profile_from_xmp_text(text)
    except Exception:
        return DEFAULT_VERAPDF_PROFILE


def _count_failed_checks(output: str, *, passed: bool = False) -> int | None:
    """Count failed checks in veraPDF *text* output, heuristically.

    Tries, in order: ``FailedChecks: N`` (veraPDF's summary key),
    ``Failed checks: N``, ``number of (validation) errors ... N``,
    ``errors: N`` / ``N errors`` forms.  When nothing parses, returns
    ``0`` if the run passed (exit code 0) else ``None`` -- ``None`` means
    "validator failed but its count could not be determined", which is
    more honest than inventing a number.
    """
    if not output:
        return 0 if passed else None
    for pattern in _FAILED_CHECKS_PATTERNS:
        match = pattern.search(output)
        if match:
            try:
                return int(match.group(1))
            except (TypeError, ValueError):  # pragma: no cover
                continue
    return 0 if passed else None


def _as_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return bytes(value).decode("utf-8", "replace")


def run_verapdf(
    pdf_path: str,
    profile: str | None = None,
    timeout: int = 120,
    executable: str | None = None,
) -> Dict[str, object] | None:
    """Run veraPDF on *pdf_path*; return ``None`` when the tool is absent.

    *executable* is strict (see :func:`find_verapdf`): a nonexistent
    explicit path yields ``None`` even if veraPDF is on ``PATH``.
    *profile* defaults to :func:`vera_profile_for` for the document.

    Never raises for validator failures: a non-zero veraPDF exit code
    (validation failures are the normal case) is reported in the dict.
    On timeout the dict has ``timed_out=True``, ``passed=False`` and
    ``returncode=None``.  Keys: ``available``, ``executable``, ``profile``,
    ``returncode``, ``passed`` (exit code 0), ``timed_out``, ``errors``
    (int failed-check count, or ``None`` when unparsable on failure --
    see :func:`_count_failed_checks`), ``output_tail`` (last 2000 chars
    of combined stdout+stderr).
    """
    exe = _resolve_explicit(executable) if executable is not None else find_verapdf()
    if exe is None:
        return None
    chosen_profile = profile or vera_profile_for(str(pdf_path))
    argv = [exe, "--profile", str(chosen_profile), "--format", "text", str(pdf_path)]
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        output = _as_text(exc.stdout) + _as_text(exc.stderr)
        return {
            "available": True,
            "executable": exe,
            "profile": chosen_profile,
            "returncode": None,
            "passed": False,
            "timed_out": True,
            "errors": None,
            "output_tail": output[-2000:],
        }
    except OSError as exc:  # e.g. executable vanished / not runnable
        return {
            "available": True,
            "executable": exe,
            "profile": chosen_profile,
            "returncode": None,
            "passed": False,
            "timed_out": False,
            "errors": None,
            "error": str(exc),
            "output_tail": "",
        }
    combined = (completed.stdout or "") + (completed.stderr or "")
    passed = completed.returncode == 0
    return {
        "available": True,
        "executable": exe,
        "profile": chosen_profile,
        "returncode": completed.returncode,
        "passed": passed,
        "timed_out": False,
        "errors": _count_failed_checks(combined, passed=passed),
        "output_tail": combined[-2000:],
    }


_GHOSTSCRIPT_INSTALL_HINT = (
    "Ghostscript was not found. Install it from https://www.ghostscript.com/ "
    "(Windows: gswin64c; Linux/macOS: the 'gs' package), put it on PATH, "
    "set the GHOSTSCRIPT environment variable to the executable path, or "
    "pass executable=... to export_pdf_a4 explicitly."
)


def export_pdf_a4(
    src,
    dst,
    timeout: int = 180,
    executable: str | None = None,
) -> Dict[str, object]:
    """Convert *src* to PDF/A-4 at *dst* using Ghostscript.

    Runs the standard documented Ghostscript PDF/A-4 invocation::

        gs -dPDFA=4 -dBATCH -dNOPAUSE -sProcessColorModel=DeviceRGB \\
           -sDEVICE=pdfwrite -sOutputFile=<dst> <src>

    Raises :class:`ArchiveExportError` with install guidance when no
    Ghostscript executable resolves (an explicit nonexistent
    *executable* counts as absent), on timeout, when Ghostscript exits
    non-zero (message includes the output tail), or when it reports
    success but produces no output file.  On success returns
    ``{"mode": "ghostscript", "executable": ..., "output": str(dst),
    "returncode": 0}``.
    """
    exe = _resolve_explicit(executable) if executable is not None else find_ghostscript()
    if exe is None:
        raise ArchiveExportError(_GHOSTSCRIPT_INSTALL_HINT)
    dst_text = str(dst)
    argv = [
        exe,
        "-dPDFA=4",
        "-dBATCH",
        "-dNOPAUSE",
        "-sProcessColorModel=DeviceRGB",
        "-sDEVICE=pdfwrite",
        f"-sOutputFile={dst_text}",
        str(src),
    ]
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        output = (_as_text(exc.stdout) + _as_text(exc.stderr))[-2000:]
        raise ArchiveExportError(
            f"Ghostscript timed out after {timeout}s converting {src!r} to PDF/A-4.\n{output}"
        ) from exc
    except OSError as exc:
        raise ArchiveExportError(
            f"Could not run Ghostscript ({exe!r}): {exc}\n{_GHOSTSCRIPT_INSTALL_HINT}"
        ) from exc
    combined = (completed.stdout or "") + (completed.stderr or "")
    if completed.returncode != 0:
        raise ArchiveExportError(
            f"Ghostscript failed (exit {completed.returncode}) converting "
            f"{str(src)!r} to PDF/A-4 ({dst_text!r}).\n{combined[-2000:]}"
        )
    if not os.path.isfile(dst_text):
        raise ArchiveExportError(
            f"Ghostscript exited 0 but produced no output file at {dst_text!r}.\n"
            f"{combined[-2000:]}"
        )
    return {
        "mode": "ghostscript",
        "executable": exe,
        "output": dst_text,
        "returncode": 0,
    }
