"""Deep PDF forensics: signatures, active content, compliance (v3.0).

The v2 auditor graded encryption and shallow active content.  This module
adds what 2024-2026 research showed matters (see RESEARCH_2027_2030.md):

  * Digital-signature inventory: /ByteRange coverage vs file size,
    incremental updates *after* signing (shadow/forgery risk, PDFex class),
    DocMDP certification, SubFilter, /Perms, DSS/LTV presence (PAdES).
  * Post-quantum awareness: ML-DSA (FIPS 204) / SLH-DSA OID presence in
    signature blobs vs classical RSA/ECDSA only (NIST IR 8547 transition).
  * Deep active-content walk: nested actions, /AA, XFA, RichMedia, Launch,
    GoToR, embedded files - not just catalog keys.
  * Compliance signals: PDF/A (pdfaid XMP + OutputIntent), PDF/UA
    (MarkInfo/Lang/StructTreeRoot), PAdES baseline, and India DPDP-style
    PII exposure in metadata / decrypted text (PAN/Aadhaar/email/phone).
  * Raw structure: header version, %%EOF count (incremental updates),
    linearized flag, object streams, xref streams, producer fingerprinting.

Output is a scored findings list (severity + standard references) with
JSON and SARIF 2.1.0 exporters for CI integration.  Nothing here modifies
the document.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

try:
    import pypdf
    from pypdf.generic import DictionaryObject
except Exception:  # pragma: no cover
    pypdf = None  # type: ignore

__all__ = [
    "Finding",
    "ForensicReport",
    "analyze_pdf",
    "to_sarif",
]

_PAN_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Z0-9])")
_AADHAAR_RE = re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}\b")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"(?:\+?91[\s-]?)?\b[6-9]\d{9}\b")

# DER-encoded OID prefixes (first bytes of the OID value encoding).
_OID_MLDSA_65 = bytes.fromhex("0609608648016503040307")   # 2.16.840.1.101.3.4.3.7 ML-DSA-65
_OID_MLDSA_44 = bytes.fromhex("0609608648016503040304")   # ML-DSA-44
_OID_SLHDSA = bytes.fromhex("0609608648016503040305")     # SLH-DSA (approx. family marker)
_OID_RSA = bytes.fromhex("06092a864886f70d010101")        # rsaEncryption
_OID_ECDSA = bytes.fromhex("06082a8648ce3d0201")          # id-ecPublicKey

_ACTIVE_KEYS = {
    "/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/SubmitForm",
    "/GoToR", "/GoToE", "/RichMedia", "/XFA", "/Sound", "/Movie", "/EF",
    "/EmbeddedFiles", "/ImportData", "/ResetForm", "/Sound", "/Hide",
    "/Named", "/Thread", "/URI", "/GoTo", "/URIAction",
}

_SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    detail: str
    recommendation: str = ""
    standards: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "id": self.id,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "recommendation": self.recommendation,
            "standards": self.standards,
        }


@dataclass
class ForensicReport:
    path: str
    file_size: int = 0
    header_version: str = ""
    page_count: int = 0
    encrypted: bool = False
    encryption: Dict[str, object] = field(default_factory=dict)
    metadata: Dict[str, str] = field(default_factory=dict)
    xmp: Dict[str, str] = field(default_factory=dict)
    signatures: List[Dict[str, object]] = field(default_factory=list)
    active_content: Dict[str, object] = field(default_factory=dict)
    structure: Dict[str, object] = field(default_factory=dict)
    compliance: Dict[str, object] = field(default_factory=dict)
    pii_exposure: Dict[str, int] = field(default_factory=dict)
    quantum: Dict[str, object] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"

    def to_dict(self) -> Dict[str, object]:
        return {
            "path": self.path,
            "file_size": self.file_size,
            "header_version": self.header_version,
            "page_count": self.page_count,
            "encrypted": self.encrypted,
            "encryption": self.encryption,
            "metadata": self.metadata,
            "xmp": self.xmp,
            "signatures": self.signatures,
            "active_content": self.active_content,
            "structure": self.structure,
            "compliance": self.compliance,
            "pii_exposure": self.pii_exposure,
            "quantum": self.quantum,
            "findings": [item.to_dict() for item in self.findings],
            "risk_score": self.risk_score,
            "grade": self.grade,
        }


def _grade(score: int) -> str:
    if score >= 75:
        return "F"
    if score >= 55:
        return "D"
    if score >= 35:
        return "C"
    if score >= 18:
        return "B"
    if score >= 1:
        return "A-"
    return "A"


def _safe_str(value) -> str:
    if value is None:
        return ""
    try:
        return str(value)
    except Exception:
        return ""


def _xmp_fields(reader) -> Dict[str, str]:
    fields: Dict[str, str] = {}
    try:
        root = reader.trailer["/Root"].get_object()
        metadata = root.get("/Metadata")
        if metadata is None:
            return fields
        data = metadata.get_object().get_data()
        text = data.decode("utf-8", "ignore")
    except Exception:
        return fields
    patterns = {
        "pdfaid_part": r"<pdfaid:part>(\d+)</pdfaid:part>",
        "pdfaid_conformance": r"<pdfaid:conformance>([^<]+)</pdfaid:conformance>",
        "pdfua_part": r"<pdfuaid:part>(\d+)</pdfuaid:part>",
        "creator_tool": r"<xmp:CreatorTool>([^<]+)</xmp:CreatorTool>",
        "create_date": r"<xmp:CreateDate>([^<]+)</xmp:CreateDate>",
        "modify_date": r"<xmp:ModifyDate>([^<]+)</xmp:ModifyDate>",
        "producer": r"<pdf:Producer>([^<]+)</pdf:Producer>",
    }
    for key, pattern in patterns.items():
        match = re.search(pattern, text)
        if match:
            fields[key] = match.group(1).strip()
    if "pdfaid" in text:
        fields.setdefault("has_pdfaid_namespace", "true")
    return fields


def _walk_active(reader) -> Dict[str, object]:
    counts: Dict[str, int] = {}
    examples: Dict[str, str] = {}
    embedded: List[str] = []
    seen: set = set()
    try:
        root = reader.trailer["/Root"]
        # Touch it: on a still-locked encrypted file this raises
        # FileNotDecryptedError — content is then simply uninspectable.
        root.get_object()
    except Exception:
        return {"counts": counts, "examples": examples, "embedded_files": embedded,
                "locked": True}
    stack = [root]
    steps = 0
    while stack and steps < 20000:
        steps += 1
        try:
            item = stack.pop()
            obj_id = id(item)
            if obj_id in seen:
                continue
            seen.add(obj_id)
            try:
                resolved = item.get_object()
            except Exception:
                continue
            if isinstance(resolved, dict):
                for key, value in resolved.items():
                    if key in _ACTIVE_KEYS:
                        counts[key] = counts.get(key, 0) + 1
                        examples.setdefault(key, _safe_str(value)[:120])
                    if key in ("/F", "/UF") and "/Type" in resolved and _safe_str(resolved.get("/Type")) == "/Filespec":
                        embedded.append(_safe_str(value))
                    stack.append(value)
            elif isinstance(resolved, (list, tuple)):
                stack.extend(resolved)
        except Exception:
            continue
    return {"counts": counts, "examples": examples, "embedded_files": embedded[:50]}


def _signatures(reader, raw: bytes, file_size: int) -> List[Dict[str, object]]:
    signatures: List[Dict[str, object]] = []
    try:
        fields = reader.get_fields() or {}
    except Exception:
        fields = {}
    for name, field_obj in fields.items():
        try:
            value = field_obj.get("/V") if isinstance(field_obj, dict) else None
            if value is None:
                continue
            value = value.get_object()
            if _safe_str(value.get("/Type")) != "/Sig":
                continue
            byte_range = value.get("/ByteRange")
            covered_to = None
            if byte_range is not None:
                try:
                    parts = [int(x) for x in byte_range]
                    if len(parts) == 4:
                        covered_to = parts[2] + parts[3]
                except Exception:
                    covered_to = None
            contents = value.get("/Contents")
            contents_len = len(contents) if contents is not None else 0
            signatures.append({
                "field": name,
                "subfilter": _safe_str(value.get("/SubFilter")),
                "filter": _safe_str(value.get("/Filter")),
                "byte_range": [int(x) for x in byte_range] if byte_range is not None else None,
                "covers_to": covered_to,
                "file_size": file_size,
                "covers_whole_file": covered_to is not None and covered_to >= file_size - 64,
                "contents_bytes": contents_len,
                "name": _safe_str(value.get("/Name")),
                "reason": _safe_str(value.get("/Reason")),
                "date": _safe_str(value.get("/M")),
                "reference_transforms": _safe_str(value.get("/Reference"))[:200],
            })
        except Exception:
            continue
    return signatures


def analyze_pdf(path: str, password: Optional[str] = None) -> ForensicReport:
    if pypdf is None:
        raise RuntimeError("pypdf is not installed. Run: pip install pypdf")
    with open(path, "rb") as handle:
        raw = handle.read()
    report = ForensicReport(path=path, file_size=len(raw))
    header = raw[:16].decode("latin-1", "ignore")
    match = re.match(r"%PDF-(\d+\.\d+)", header)
    report.header_version = match.group(1) if match else ""

    eof_count = raw.count(b"%%EOF")
    report.structure = {
        "incremental_updates": max(0, eof_count - 1),
        "eof_markers": eof_count,
        "linearized": b"/Linearized" in raw[:4096],
        "object_streams": raw.count(b"/ObjStm"),
        "xref_streams": raw.count(b"/XRef"),
        "startxref_present": b"startxref" in raw,
    }

    reader = pypdf.PdfReader(path)
    if reader.is_encrypted:
        report.encrypted = True
        if password:
            try:
                reader.decrypt(password)
            except Exception:
                pass
    try:
        report.page_count = len(reader.pages)
    except Exception:
        report.page_count = 0

    # Encryption details (reuse the recover inspector for consistency).
    try:
        from pdf_recover import inspect_encryption

        info = inspect_encryption(path)
        report.encryption = {
            "algorithm": info.algorithm,
            "version": info.version,
            "revision": info.revision,
            "key_bits": info.key_bits,
            "encrypt_metadata": info.encrypt_metadata,
        }
    except Exception as error:  # pragma: no cover - defensive
        report.encryption = {"error": str(error)}

    try:
        meta = reader.metadata
        if meta:
            report.metadata = {str(k): _safe_str(v) for k, v in meta.items() if _safe_str(v)}
    except Exception:
        report.metadata = {}

    report.xmp = _xmp_fields(reader)
    report.active_content = _walk_active(reader)
    report.signatures = _signatures(reader, raw, len(raw))

    try:
        root = reader.trailer["/Root"].get_object()
    except Exception:
        root = {}
    report.compliance = {
        "pdf_a": bool(report.xmp.get("pdfaid_part")),
        "pdf_a_part": report.xmp.get("pdfaid_part", ""),
        "pdf_ua_claimed": bool(report.xmp.get("pdfua_part")),
        "mark_info": _safe_str(root.get("/MarkInfo"))[:80],
        "lang": _safe_str(root.get("/Lang")),
        "struct_tree_root": root.get("/StructTreeRoot") is not None,
        "output_intent": b"/OutputIntent" in raw,
        "acroform": root.get("/AcroForm") is not None,
        "dss_ltv": root.get("/DSS") is not None,
        "perms": _safe_str(root.get("/Perms"))[:80],
        "docmdp_present": b"/DocMDP" in raw,
        "metadata_stream": root.get("/Metadata") is not None,
    }

    report.quantum = {
        "ml_dsa_present": (_OID_MLDSA_65 in raw) or (_OID_MLDSA_44 in raw),
        "slh_dsa_present": _OID_SLHDSA in raw,
        "rsa_present": _OID_RSA in raw,
        "ecdsa_present": _OID_ECDSA in raw,
    }
    if report.signatures and report.quantum["rsa_present"] and not report.quantum["ml_dsa_present"]:
        report.quantum["note"] = (
            "Signature uses classical RSA/ECDSA only. Under NIST IR 8547 transition "
            "timelines, plan hybrid ML-DSA (FIPS 204) co-signatures for long-lived "
            "documents (harvest-now-forge-later risk)."
        )

    # PII exposure scan (metadata + first pages of text; DPDP-style check).
    haystack = " ".join(report.metadata.values()) + " " + " ".join(report.xmp.values())
    if not report.encrypted:
        try:
            for page in list(reader.pages)[:10]:
                haystack += " " + (page.extract_text() or "")
        except Exception:
            pass
    report.pii_exposure = {
        "pan": len(_PAN_RE.findall(haystack)),
        "aadhaar_like": len(_AADHAAR_RE.findall(haystack)),
        "email": len(_EMAIL_RE.findall(haystack)),
        "phone_in": len(_PHONE_RE.findall(haystack)),
    }

    _build_findings(report, raw)
    report.risk_score = min(100, sum(_SEVERITY_WEIGHT.get(f.severity, 0) for f in report.findings))
    report.grade = _grade(report.risk_score)
    return report


def _build_findings(report: ForensicReport, raw: bytes) -> None:
    add = report.findings.append

    enc = report.encryption
    if report.encrypted:
        rev = int(enc.get("revision") or 0)
        if rev <= 2:
            add(Finding("ENC-WEAK", "critical", "Obsolete RC4-40 encryption (Revision 2)",
                        "40-bit RC4 is brute-forceable in seconds on modern hardware; treat contents as plaintext.",
                        "Re-encrypt with AES-256 (Revision 6, ISO 32000-2).", ["ISO 32000-2", "DPDP safeguards"]))
        elif rev <= 4:
            add(Finding("ENC-LEGACY", "high", "Legacy AES-128/RC4 encryption (Revision ≤4)",
                        f"Algorithm: {enc.get('algorithm')}. No integrity protection (CBC forgery/PDFex class) and fast offline guessing.",
                        "Re-encrypt with AES-256 Revision 6 and a ≥15-character password.", ["ISO 32000-2"]))
        if enc.get("encrypt_metadata") is False:
            add(Finding("META-LEAK", "medium", "Metadata is not encrypted",
                        "/EncryptMetadata=false leaves title/author/XMP readable without the password.",
                        "Encrypt metadata or scrub identifying metadata before distribution.", ["ISO 32000-2", "DPDP Act 2023"]))

    for sig in report.signatures:
        if not sig["covers_whole_file"]:
            add(Finding("SIG-UNCOVERED", "high", "Signature does not cover the whole file",
                        f"Field {sig['field']!r} ByteRange covers to byte {sig['covers_to']} of {sig['file_size']}. "
                        "Content appended after signing (shadow attack) may be displayed as signed.",
                        "Re-sign the complete document; viewers must reject content outside the ByteRange.", ["ETSI EN 319 142 (PAdES)", "PDFex research"]))
        if int(sig["contents_bytes"] or 0) == 0:
            add(Finding("SIG-EMPTY", "medium", "Signature field has empty /Contents", f"Field {sig['field']!r}.", "Complete or remove the signature field.", ["PAdES"]))
    if report.signatures and report.structure["incremental_updates"]:
        add(Finding("SIG-INCREMENTAL", "medium", "Signed document has incremental updates",
                    f"{report.structure['incremental_updates']} update(s) after the original revision. Verify they are inside the signed ByteRange.",
                    "Prefer a single-revision signed file for evidentiary use.", ["PAdES", "eIDAS"]))
    if not report.signatures and b"/Sig" in raw and not report.active_content.get("locked"):
        add(Finding("SIG-UNPARSED", "low", "Signature objects present but no form field parsed",
                    "Raw /Sig objects were found outside AcroForm fields.", "Inspect with a PAdES validator (e.g. DSS) before trusting.", ["PAdES"]))

    if report.active_content.get("locked"):
        add(Finding("CONTENT-LOCKED", "info", "Document content is locked",
                    "The PDF is encrypted and no password was supplied, so content, signatures and active content cannot be inspected. "
                    "Re-run forensics with a password for a full report.",
                    "Supply the document password (your own document) for deep analysis.", ["ISO 32000-2"]))
    counts = report.active_content.get("counts", {})  # type: ignore[assignment]
    dangerous = {"/JavaScript": "JavaScript", "/JS": "JavaScript", "/Launch": "Launch action",
                 "/SubmitForm": "SubmitForm action", "/XFA": "XFA form", "/RichMedia": "RichMedia",
                 "/GoToR": "Remote goto", "/EmbeddedFiles": "Embedded files"}
    for key, label in dangerous.items():
        if counts.get(key):
            sev = "high" if key in ("/JavaScript", "/JS", "/Launch", "/XFA") else "medium"
            add(Finding(f"ACTIVE{key}", sev, f"Active content: {label} ({counts[key]}x)",
                        "Active content executes/renders beyond static text and is a common malware vector.",
                        "Remove active content for documents shared outside your trust boundary.", ["ISO 32000-2", "PDFex research"]))

    comp = report.compliance
    if report.xmp.get("pdfaid_part"):
        add(Finding("COMP-PDFA", "info", f"Declares PDF/A-{comp['pdf_a_part']}",
                    "An XMP pdfaid declaration is present (declaration only — full validation needs veraPDF).", "", ["ISO 19005 (PDF/A)", "veraPDF"]))
    elif not report.signatures:
        add(Finding("COMP-NOA", "low", "No PDF/A declaration",
                    "No pdfaid XMP part found; long-term archival conformance is unclaimed.",
                    "For records retention, validate with veraPDF profiles (PDF/A-2/3/4).", ["ISO 19005"]))
    if not comp["struct_tree_root"]:
        add(Finding("COMP-NOUA", "low", "No structure tree (PDF/UA unlikely)",
                    "No /StructTreeRoot found; tagged-PDF accessibility is probably absent.",
                    "For accessibility, remediate tags/reading order and validate PDF/UA-1/2 (ISO 14289).", ["ISO 14289 (PDF/UA)"]))
    if report.signatures and not comp["docmdp_present"]:
        add(Finding("COMP-NODOCMDP", "low", "Signature without DocMDP certification",
                    "No /DocMDP permission restriction found; certification policy is unclear.",
                    "Certify with DocMDP (no changes / annotations only) for controlled workflows.", ["PAdES"]))

    pii = report.pii_exposure
    total_pii = sum(pii.values())
    if total_pii and not report.encrypted:
        add(Finding("PII-EXPOSED", "high", "Personal identifiers visible in plaintext",
                    f"Detected PAN={pii['pan']}, Aadhaar-like={pii['aadhaar_like']}, email={pii['email']}, phone={pii['phone_in']} in metadata/text.",
                    "Encrypt and/or truly redact (remove text layer, not just cover) before sharing; DPDP Rules 2025 require reasonable safeguards and masking in non-production use.",
                    ["DPDP Act 2023", "DPDP Rules 2025"]))
    elif total_pii:
        add(Finding("PII-INSIDE", "info", "Personal identifiers present (document encrypted)",
                    f"PAN={pii['pan']}, Aadhaar-like={pii['aadhaar_like']} inside the encrypted document.",
                    "Keep encryption; ensure decrypted copies are access-controlled.", ["DPDP Act 2023"]))

    if report.quantum.get("note"):
        add(Finding("PQC-CLASSICAL", "medium", "Classical signature only (post-quantum transition)",
                    str(report.quantum["note"]),
                    "Plan hybrid ML-DSA co-signatures for documents that must remain trustworthy past ~2030.", ["FIPS 204", "NIST IR 8547"]))

    if report.structure["incremental_updates"] >= 5:
        add(Finding("STRUCT-MANYUPDATES", "low", "Many incremental updates",
                    f"{report.structure['incremental_updates']} incremental updates increase parser-differential and hidden-content risk.",
                    "Rewrite/flatten the file to a single revision for evidentiary sharing.", ["ISO 32000-2"]))


def to_sarif(report: ForensicReport) -> Dict[str, object]:
    """Minimal SARIF 2.1.0 log for CI upload (severity -> level mapping)."""
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules = []
    seen_rules = set()
    results = []
    for finding in report.findings:
        if finding.id not in seen_rules:
            seen_rules.add(finding.id)
            rules.append({
                "id": finding.id,
                "name": finding.id,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.detail},
                "help": {"text": finding.recommendation or finding.detail},
            })
        results.append({
            "ruleId": finding.id,
            "level": level.get(finding.severity, "warning"),
            "message": {"text": f"{finding.title}: {finding.detail}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": report.path}}}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Destroyer PDF Forensics", "version": "3.0.0", "rules": rules}},
            "results": results,
        }],
    }
