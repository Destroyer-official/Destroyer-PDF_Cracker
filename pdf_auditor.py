"""
Destroyer PDF Security Suite - Security Posture & Vulnerability Auditor
Analyzes PDF files for encryption standards, permission configurations,
risky active content (JavaScript, Launch actions, exfiltration URIs),
and structural CVE risks.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

try:
    import pypdf
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, NameObject
except ImportError:
    pypdf = None

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
except ImportError:
    Console = None


@dataclass
class AuditReport:
    file_path: str
    file_size_bytes: int
    is_encrypted: bool
    pdf_version: Optional[str] = None
    encryption_filter: Optional[str] = None
    encryption_version: Optional[int] = None
    security_revision: Optional[int] = None
    key_length_bits: Optional[int] = None
    algorithm_name: str = "None"
    encrypt_metadata: bool = True
    advisory_only_restrictions: bool = False
    permissions: Dict[str, bool] = field(default_factory=dict)
    active_content: Dict[str, int] = field(default_factory=dict)
    cve_risk_factors: List[str] = field(default_factory=list)
    security_grade: str = "N/A"
    grade_explanation: str = ""
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class PDFSecurityAuditor:
    """Audits PDF files for cryptographic standards, permissions, and attack surface."""

    # Permission bits defined by ISO 32000-1 / ISO 32000-2 (Table 22)
    PERMISSION_BITS = {
        "print_low_res": 3,          # Bit 3: Print (or low-res print if bit 12 set)
        "modify_contents": 4,        # Bit 4: Modify contents
        "copy_extract": 5,           # Bit 5: Copy / extract text & graphics
        "add_annotations": 6,        # Bit 6: Add or modify text annotations
        "fill_forms": 9,             # Bit 9: Fill existing form fields
        "accessibility_extract": 10, # Bit 10: Extract for accessibility
        "assemble_document": 11,     # Bit 11: Assemble document (insert/rotate/delete pages)
        "print_high_res": 12,        # Bit 12: High resolution print
    }

    def __init__(self, file_path: str, password: Optional[str] = None):
        self.file_path = os.path.abspath(file_path)
        self.password = password

    def audit(self) -> AuditReport:
        if not os.path.exists(self.file_path):
            raise FileNotFoundError(f"PDF file not found: {self.file_path}")

        file_size = os.path.getsize(self.file_path)
        report = AuditReport(
            file_path=self.file_path,
            file_size_bytes=file_size,
            is_encrypted=False,
        )

        try:
            reader = pypdf.PdfReader(self.file_path)
        except Exception as e:
            report.grade_explanation = f"Failed to parse PDF: {e}"
            report.security_grade = "ERROR"
            report.recommendations.append("Ensure the file is a valid, non-corrupt PDF.")
            return report

        report.pdf_version = getattr(reader, "pdf_header", "Unknown")
        report.is_encrypted = reader.is_encrypted

        # Inspect encryption metadata
        if report.is_encrypted:
            self._analyze_encryption(reader, report)
        else:
            report.algorithm_name = "Unencrypted (Plaintext)"
            report.cve_risk_factors.append(
                "Document is completely unencrypted. Contents are readable and modifiable in transit and at rest."
            )
            report.recommendations.append(
                "Encrypt document using AES-256 (ISO 32000-2 Revision 6) to protect sensitive data."
            )

        # Inspect active content and exfiltration vectors
        self._analyze_active_content(reader, report)

        # Calculate security posture grade and recommendations
        self._calculate_grade_and_recommendations(report)

        return report

    def _analyze_encryption(self, reader: pypdf.PdfReader, report: AuditReport) -> None:
        """Inspects the /Encrypt dictionary and decrypts permissions."""
        encrypt_dict = getattr(reader, "trailer", {}).get("/Encrypt")
        if not encrypt_dict:
            report.algorithm_name = "Encrypted (Unknown Handler)"
            return

        if isinstance(encrypt_dict, IndirectObject):
            encrypt_dict = encrypt_dict.get_object()

        # Extract standard encryption dictionary values
        v = encrypt_dict.get("/V")
        r = encrypt_dict.get("/R")
        length = encrypt_dict.get("/Length", 40 if v == 1 else 128)
        filter_name = str(encrypt_dict.get("/Filter", ""))
        encrypt_meta = encrypt_dict.get("/EncryptMetadata", True)

        report.encryption_filter = filter_name
        report.encryption_version = int(v) if v is not None else None
        report.security_revision = int(r) if r is not None else None
        report.key_length_bits = int(length) if length is not None else None
        # pypdf BooleanObject(False) is truthy via bool(); read .value (v3.0 fix,
        # mirrors pdf_recover._pdf_bool — previously /EncryptMetadata=false graded wrong).
        _em_inner = getattr(encrypt_meta, "value", encrypt_meta)
        report.encrypt_metadata = bool(_em_inner) if not isinstance(_em_inner, str) else _em_inner.lower() in ("true", "1")

        # Determine algorithm based on ISO 32000 standard handlers
        if v == 1 and r == 2:
            report.algorithm_name = "RC4 40-bit (Standard Revision 2)"
            report.cve_risk_factors.append(
                "Critical: Uses 40-bit RC4 encryption. Trivial to break via brute-force in seconds."
            )
        elif v == 2 and r == 3:
            report.algorithm_name = f"RC4 {report.key_length_bits}-bit (Standard Revision 3)"
            report.cve_risk_factors.append(
                "High Risk: Uses deprecated RC4 stream cipher vulnerable to statistical biases and dictionary attacks."
            )
        elif v == 4 and r == 4:
            cf = encrypt_dict.get("/CF", {})
            std_cf = cf.get("/StdCF", {}) if isinstance(cf, (dict, DictionaryObject)) else {}
            cfm = str(std_cf.get("/CFM", "/AESV2")) if isinstance(std_cf, (dict, DictionaryObject)) else "/AESV2"
            
            if "AES" in cfm:
                report.algorithm_name = "AES-128 CBC (Standard Revision 4)"
                report.cve_risk_factors.append(
                    "Moderate Risk: AES-128 with MD5 key derivation (vulnerable to offline dictionary attacks if password entropy is low)."
                )
            else:
                report.algorithm_name = "RC4-128 (Standard Revision 4)"
                report.cve_risk_factors.append("High Risk: Legacy RC4 cipher.")
        elif v == 5 and r == 5:
            report.algorithm_name = "AES-256 CBC (Standard Revision 5, Acrobat 9 / ExtensionLevel 3)"
            report.cve_risk_factors.append(
                "AES-256 single-pass SHA-256 derivation. Resilient to brute-force if password has high entropy."
            )
        elif v == 5 and r == 6:
            report.algorithm_name = "AES-256 CBC (Standard Revision 6, ISO 32000-2 / PDF 2.0 Hardened)"
        else:
            report.algorithm_name = f"Custom/Other (V={v}, R={r}, {report.key_length_bits}-bit)"

        # Check metadata encryption
        if not report.encrypt_metadata:
            report.cve_risk_factors.append(
                "Metadata Leaks: /EncryptMetadata is False. Document titles, authors, and history remain plaintext."
            )
            report.recommendations.append("Set /EncryptMetadata to True to protect document metadata.")

        # Decode permissions if /P entry exists
        p_val = encrypt_dict.get("/P")
        if p_val is not None:
            try:
                p_int = int(p_val)
                # Bitwise checks (1-based bit index in spec -> 0-based bit shift)
                for perm_name, bit_idx in self.PERMISSION_BITS.items():
                    is_allowed = bool(p_int & (1 << (bit_idx - 1)))
                    report.permissions[perm_name] = is_allowed
            except (ValueError, TypeError):
                pass

        # Check for Owner-Only advisory restrictions (empty user password)
        try:
            default_auth = reader.decrypt("")
            if default_auth in (1, 2):
                report.advisory_only_restrictions = True
                report.cve_risk_factors.append(
                    "Advisory Restriction Only (Tier 0): Document sets an Owner Password with permissions restrictions "
                    "but has NO User Password. Content is decrypted with the default empty key; any viewer or parser "
                    "can read and extract content."
                )
                report.recommendations.append(
                    "Owner-only passwords provide zero confidentiality. Enforce a User Password to encrypt content."
                )
        except Exception:
            pass

        # Attempt decryption if password provided
        if self.password:
            try:
                auth_result = reader.decrypt(self.password)
                if auth_result in (1, 2):
                    report.recommendations.append("Decryption verified: Provided password successfully unlocked the file.")
                else:
                    report.recommendations.append("Warning: Provided password failed to decrypt the document.")
            except Exception as e:
                report.recommendations.append(f"Decryption test error: {e}")

    def _analyze_active_content(self, reader: pypdf.PdfReader, report: AuditReport) -> None:
        """
        Scans document catalog and pages for active scripts and exfiltration endpoints
        (JavaScript, /Launch actions, /SubmitForm, /URI exfiltration).
        """
        counts = {
            "javascript_scripts": 0,
            "launch_actions": 0,
            "external_uris": 0,
            "form_submissions": 0,
            "embedded_files": 0,
        }

        # Check document-level names & catalog
        try:
            catalog = reader.trailer.get("/Root")
            if isinstance(catalog, IndirectObject):
                catalog = catalog.get_object()

            if isinstance(catalog, (dict, DictionaryObject)):
                # Embedded files
                names = catalog.get("/Names")
                if isinstance(names, IndirectObject):
                    names = names.get_object()
                if isinstance(names, (dict, DictionaryObject)) and "/EmbeddedFiles" in names:
                    counts["embedded_files"] += 1

                # OpenAction
                open_action = catalog.get("/OpenAction")
                if open_action:
                    self._check_action(open_action, counts)

                # Document level JavaScript
                if "/JavaScript" in catalog:
                    counts["javascript_scripts"] += 1
        except Exception:
            pass

        # Scan each page for annotations and interactive actions
        try:
            for page in reader.pages:
                annots = page.get("/Annots")
                if not annots:
                    continue
                if isinstance(annots, IndirectObject):
                    annots = annots.get_object()
                if isinstance(annots, (list, ArrayObject)):
                    for annot_ref in annots:
                        annot = annot_ref.get_object() if isinstance(annot_ref, IndirectObject) else annot_ref
                        if not isinstance(annot, (dict, DictionaryObject)):
                            continue

                        # Check Action (/A)
                        action = annot.get("/A")
                        if action:
                            self._check_action(action, counts)
        except Exception:
            # If document is encrypted and not yet decrypted, page objects might be inaccessible
            pass

        report.active_content = counts

        # Flag exfiltration & code execution risks (CVE-2019-18958 / PDFex)
        if counts["javascript_scripts"] > 0:
            report.cve_risk_factors.append(
                f"Active Content: Detected {counts['javascript_scripts']} embedded JavaScript element(s). Can be leveraged for client-side exploits."
            )
            report.recommendations.append("Strip unnecessary embedded JavaScript from documents.")

        if counts["form_submissions"] > 0:
            report.cve_risk_factors.append(
                f"Exfiltration Risk (PDFex): Detected {counts['form_submissions']} form submission endpoint(s). Can be abused to exfiltrate decrypted plaintext."
            )
            report.recommendations.append("Audit form submission URLs to prevent unauthorized data exfiltration.")

        if counts["launch_actions"] > 0:
            report.cve_risk_factors.append(
                f"Critical Action: Detected {counts['launch_actions']} /Launch action(s). Attempting to execute external applications."
            )
            report.recommendations.append("Remove all /Launch actions immediately.")

    def _check_action(self, action_obj: Any, counts: Dict[str, int]) -> None:
        if isinstance(action_obj, IndirectObject):
            action_obj = action_obj.get_object()
        if not isinstance(action_obj, (dict, DictionaryObject)):
            return

        s = str(action_obj.get("/S", ""))
        if s == "/JavaScript":
            counts["javascript_scripts"] += 1
        elif s == "/Launch":
            counts["launch_actions"] += 1
        elif s == "/URI":
            counts["external_uris"] += 1
        elif s == "/SubmitForm":
            counts["form_submissions"] += 1

    def _calculate_grade_and_recommendations(self, report: AuditReport) -> None:
        """Determines an overall security posture grade (A+, A, B, C, D, F)."""
        score = 100

        # Encryption evaluation
        if not report.is_encrypted:
            score -= 50
            grade_reasons = ["Unencrypted document"]
        elif report.security_revision == 6 and report.encrypt_metadata:
            grade_reasons = ["Hardened AES-256 (ISO 32000-2 Revision 6) encryption"]
        elif report.security_revision == 5:
            score -= 10
            grade_reasons = ["Standard AES-256 (Revision 5) encryption"]
        elif report.security_revision == 4:
            score -= 30
            grade_reasons = ["Legacy AES-128 / RC4 (Revision 4)"]
        elif report.security_revision in (2, 3):
            score -= 60
            grade_reasons = ["Broken legacy RC4 encryption"]
        else:
            score -= 40
            grade_reasons = ["Unrecognized or legacy encryption"]

        # Metadata encryption check
        if report.is_encrypted and not report.encrypt_metadata:
            score -= 15
            grade_reasons.append("Unencrypted metadata")

        # Active content penalties
        if report.active_content.get("launch_actions", 0) > 0:
            score -= 40
            grade_reasons.append("Contains /Launch actions")
        if report.active_content.get("javascript_scripts", 0) > 0:
            score -= 20
            grade_reasons.append("Contains embedded JavaScript")
        if report.active_content.get("form_submissions", 0) > 0:
            score -= 15
            grade_reasons.append("Contains form submission endpoints")

        # Assign letter grade
        if score >= 95:
            grade = "A+"
        elif score >= 85:
            grade = "A"
        elif score >= 70:
            grade = "B"
        elif score >= 50:
            grade = "C"
        elif score >= 35:
            grade = "D"
        else:
            grade = "F"

        report.security_grade = grade
        report.grade_explanation = "; ".join(grade_reasons)

        if not report.recommendations:
            report.recommendations.append("Document satisfies modern cryptographic hardening baselines.")


def render_rich_report(report: AuditReport) -> None:
    """Renders a formatted visual report to the terminal using rich."""
    if Console is None:
        # Fallback to plain text if rich is unavailable
        render_plain_report(report)
        return

    console = Console()
    grade_colors = {
        "A+": "bold green",
        "A": "green",
        "B": "cyan",
        "C": "yellow",
        "D": "bold yellow",
        "F": "bold red",
        "ERROR": "bold red",
    }
    color = grade_colors.get(report.security_grade, "white")

    # Title & Grade Banner
    title_text = Text()
    title_text.append("🛡️  PDF Security Posture Report\n", style="bold white")
    title_text.append(f"Target: {report.file_path}\n", style="dim")
    title_text.append(f"Security Rating: ", style="bold")
    title_text.append(f" {report.security_grade} ", style=f"reverse {color}")
    title_text.append(f"  ({report.grade_explanation})", style=color)
    console.print(Panel(title_text, border_style="cyan", expand=False))

    # Cryptography & Storage Table
    crypto_table = Table(title="🔐 Cryptographic Architecture", border_style="blue")
    crypto_table.add_column("Property", style="bold")
    crypto_table.add_column("Value")
    crypto_table.add_column("Security Assessment")

    status_str = "Encrypted" if report.is_encrypted else "Unencrypted"
    status_style = "green" if report.is_encrypted else "red"
    crypto_table.add_row("Encryption State", f"[{status_style}]{status_str}[/{status_style}]", "AES-256 recommended")
    if report.advisory_only_restrictions:
        crypto_table.add_row("Protection Model", "[bold yellow]Advisory Only (Owner Pass)[/bold yellow]", "No User Password; content readable by all")
    else:
        crypto_table.add_row("Protection Model", "Enforced Encryption" if report.is_encrypted else "None", "Guards content confidentiality")
    crypto_table.add_row("Algorithm", report.algorithm_name, "Revision 6 / AES-256 preferred")
    crypto_table.add_row("Key Length", f"{report.key_length_bits} bits" if report.key_length_bits else "N/A", "256 bits required for modern posture")
    crypto_table.add_row("Metadata Encrypted", "Yes" if report.encrypt_metadata else "[red]No (Leaking)[/red]", "Protects title/author metadata")
    console.print(crypto_table)

    # Permissions Table
    if report.permissions:
        perm_table = Table(title="📋 User Permissions (ISO 32000 Access Flags)", border_style="magenta")
        perm_table.add_column("Permission")
        perm_table.add_column("Status")
        perm_table.add_column("Impact")

        impacts = {
            "copy_extract": "Prevents unauthorized clipboard/text extraction",
            "modify_contents": "Restricts document alteration",
            "print_high_res": "Controls high-fidelity printing",
            "print_low_res": "Controls draft/low-res printing",
            "fill_forms": "Controls form input submission",
            "add_annotations": "Controls comments and notes",
            "assemble_document": "Prevents page insertion/deletion",
            "accessibility_extract": "Screen reader accessibility",
        }

        for perm, allowed in report.permissions.items():
            status = "[green]Allowed[/green]" if allowed else "[red]Restricted[/red]"
            perm_table.add_row(perm.replace("_", " ").title(), status, impacts.get(perm, ""))
        console.print(perm_table)

    # Active Content & Threat Surface
    content_table = Table(title="⚠️  Attack Surface & Active Content", border_style="yellow")
    content_table.add_column("Vector")
    content_table.add_column("Detected Count")
    content_table.add_column("Threat Context")

    content_table.add_row("Embedded JavaScript", str(report.active_content.get("javascript_scripts", 0)), "Client-side script execution")
    content_table.add_row("/Launch Actions", str(report.active_content.get("launch_actions", 0)), "External executable invocation")
    content_table.add_row("Form Submissions (/SubmitForm)", str(report.active_content.get("form_submissions", 0)), "PDFex data exfiltration channel")
    content_table.add_row("External URIs", str(report.active_content.get("external_uris", 0)), "Phishing or external beaconing")
    content_table.add_row("Embedded Files", str(report.active_content.get("embedded_files", 0)), "Embedded payload carriers")
    console.print(content_table)

    # Actionable Recommendations
    rec_text = Text()
    for rec in report.recommendations:
        rec_text.append(f"• {rec}\n", style="bold cyan")
    console.print(Panel(rec_text, title="💡 Hardening Recommendations", border_style="green"))


def render_plain_report(report: AuditReport) -> None:
    """Plain-text output fallback."""
    print("=" * 60)
    print("PDF SECURITY POSTURE AUDIT REPORT")
    print("=" * 60)
    print(f"File: {report.file_path}")
    print(f"Security Grade: {report.security_grade} ({report.grade_explanation})")
    print(f"Encrypted: {report.is_encrypted}")
    print(f"Algorithm: {report.algorithm_name}")
    print(f"Key Length: {report.key_length_bits} bits")
    print(f"Encrypt Metadata: {report.encrypt_metadata}")
    print("-" * 60)
    print("ACTIVE CONTENT & VECTORS:")
    for k, v in report.active_content.items():
        print(f"  {k}: {v}")
    print("-" * 60)
    if report.cve_risk_factors:
        print("RISK FACTORS & CVE CONTEXT:")
        for risk in report.cve_risk_factors:
            print(f"  ! {risk}")
        print("-" * 60)
    print("RECOMMENDATIONS:")
    for rec in report.recommendations:
        print(f"  * {rec}")
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(description="PDF Security Posture & Vulnerability Auditor")
    parser.add_argument("pdf_file", help="Path to the PDF file to inspect")
    parser.add_argument("-p", "--password", help="Optional password to verify decryption permissions", default=None)
    parser.add_argument("--json", action="store_true", help="Output audit report in structured JSON format")
    args = parser.parse_args()

    auditor = PDFSecurityAuditor(args.pdf_file, password=args.password)
    report = auditor.audit()

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        render_rich_report(report)


if __name__ == "__main__":
    main()
