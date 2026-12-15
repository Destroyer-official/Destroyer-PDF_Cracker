"""
Destroyer PDF Security Suite - Secure PDF Encryption & Hardening Utility
Applies modern AES-256 encryption (ISO 32000-2 compatible), configures
granular permissions, verifies password entropy, and protects document metadata.
"""

from __future__ import annotations

import argparse
import getpass
import math
import os
import sys
from typing import Dict, Optional, Tuple

try:
    import pypdf
except ImportError:
    pypdf = None

# Algorithms accepted by pypdf's PdfWriter.encrypt (EncryptAlgorithm enum:
# RC4_40, RC4_128, AES_128, AES_256_R5, AES_256), hyphenated upper-case form.
SUPPORTED_ALGORITHMS = frozenset(
    {"RC4-40", "RC4-128", "AES-128", "AES-256-R5", "AES-256"}
)


def _normalize_algorithm(algorithm) -> str:
    if not isinstance(algorithm, str) or not algorithm.strip():
        raise ValueError(f"Unsupported encryption algorithm: {algorithm!r}")
    return algorithm.strip().upper()


def _validate_algorithm(algorithm: str, allow_legacy: bool) -> str:
    normalized = _normalize_algorithm(algorithm)
    if normalized != "AES-256" and not allow_legacy:
        raise ValueError(
            f"Algorithm {normalized!r} is not the modern AES-256 default; "
            f"pass allow_legacy=True to use a legacy algorithm "
            f"(supported legacy values: {sorted(SUPPORTED_ALGORITHMS - {'AES-256'})})."
        )
    if normalized not in SUPPORTED_ALGORITHMS:
        raise ValueError(
            f"Unsupported encryption algorithm {algorithm!r}; "
            f"supported values are: {sorted(SUPPORTED_ALGORITHMS)}."
        )
    return normalized


def _build_writer(reader, preserve_structure: bool):
    """Return (writer, cloned) copying ``reader`` into a new PdfWriter.

    With preserve_structure, tries clone APIs first
    (``PdfWriter(clone_from=...)``, then ``clone_document_from_reader``,
    then ``append``) so attachments/AcroForm/outlines/annotations survive;
    falls back to page-copying on any failure.  Note signature validity
    cannot survive decryption/rewrite -- structure is preserved, but
    cryptographic signature validity is not claimed.
    """
    if preserve_structure:
        expected_pages = len(reader.pages)

        def _via_clone_from():
            return pypdf.PdfWriter(clone_from=reader)

        def _via_clone_document():
            writer = pypdf.PdfWriter()
            writer.clone_document_from_reader(reader)
            return writer

        def _via_append():
            writer = pypdf.PdfWriter()
            writer.append(reader)
            return writer

        for attempt in (_via_clone_from, _via_clone_document, _via_append):
            try:
                writer = attempt()
                if expected_pages and len(writer.pages) == 0:
                    continue
                return writer, True
            except Exception:
                continue

    writer = pypdf.PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    return writer, False


try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
except ImportError:
    Console = None


def calculate_entropy(password: str) -> Tuple[float, str, str]:
    """
    Calculates the Shannon entropy (in bits) of a password and evaluates its strength.

    Returns:
        (entropy_bits, strength_label, color_hint)
    """
    if not password:
        return 0.0, "Empty", "red"

    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() for c in password)

    charset_pool = 0
    if has_lower:
        charset_pool += 26
    if has_upper:
        charset_pool += 26
    if has_digit:
        charset_pool += 10
    if has_special:
        charset_pool += 32

    if charset_pool == 0:
        charset_pool = len(set(password))

    # Shannon entropy = length * log2(pool)
    entropy = len(password) * math.log2(charset_pool)

    if entropy >= 80 and len(password) >= 14:
        return entropy, "Very Strong (Resistant to offline dictionary attacks)", "bold green"
    elif entropy >= 60 and len(password) >= 10:
        return entropy, "Strong", "green"
    elif entropy >= 40:
        return entropy, "Moderate (Vulnerable to targeted dictionary attacks)", "yellow"
    else:
        return entropy, "Weak (High risk of brute-force / dictionary cracking)", "bold red"


class PDFEncryptor:
    """Hardens and encrypts PDF documents using AES-256."""

    def __init__(
        self,
        input_pdf: str,
        output_pdf: str,
        user_password: str,
        owner_password: Optional[str] = None,
        source_password: Optional[str] = None,
        allow_printing: bool = True,
        allow_copying: bool = True,
        allow_modifying: bool = False,
        allow_annotations: bool = True,
        allow_form_filling: bool = True,
        encrypt_metadata: bool = True,
        algorithm: str = "AES-256",
        allow_legacy: bool = False,
        preserve_structure: bool = True,
    ):
        # Fail fast: anything but AES-256 requires explicit opt-in, and
        # the value must be one pypdf's writer.encrypt supports.
        self.algorithm = _validate_algorithm(algorithm, allow_legacy)
        self.allow_legacy = allow_legacy
        self.preserve_structure = preserve_structure
        self.input_pdf = os.path.abspath(input_pdf)
        self.output_pdf = os.path.abspath(output_pdf)
        self.user_password = user_password
        self.owner_password = owner_password or user_password
        self.source_password = source_password
        self.allow_printing = allow_printing
        self.allow_copying = allow_copying
        self.allow_modifying = allow_modifying
        self.allow_annotations = allow_annotations
        self.allow_form_filling = allow_form_filling
        self.encrypt_metadata = encrypt_metadata

    def encrypt(self) -> Dict[str, any]:
        """Applies encryption (AES-256 by default) with specified permissions."""
        # Re-validate in case attributes were mutated after construction.
        self.algorithm = _validate_algorithm(self.algorithm, self.allow_legacy)
        if not os.path.exists(self.input_pdf):
            raise FileNotFoundError(f"Input file not found: {self.input_pdf}")

        if pypdf is None:
            raise RuntimeError("pypdf is not installed. Install via 'pip install pypdf cryptography'.")

        reader = pypdf.PdfReader(self.input_pdf)

        # If already encrypted, attempt to unlock with source_password, user_password, or owner_password
        if reader.is_encrypted:
            unlocked = False
            candidates = [self.source_password, self.owner_password, self.user_password]
            for pwd in candidates:
                if pwd and reader.decrypt(pwd) in (1, 2):
                    unlocked = True
                    break
            if not unlocked:
                raise PermissionError("Input PDF is already encrypted and requires the existing password (--source-password / -sp) to re-encrypt.")

        # Copy the document: clone-first (structure-preserving) when
        # requested, otherwise / on failure the historic page-copy.
        writer, cloned = _build_writer(reader, self.preserve_structure)

        # Transfer metadata if present (a clone already carries it;
        # re-adding is harmless but must not fail a cloned copy).
        if reader.metadata:
            if cloned:
                try:
                    writer.add_metadata(reader.metadata)
                except Exception:
                    pass
            else:
                writer.add_metadata(reader.metadata)

        # Build permissions bitmask conforming to ISO 32000-1 / ISO 32000-2 Table 22
        UAP = pypdf.constants.UserAccessPermissions
        # Reserved bits 7-8 and 13-32 must be 1 per specification
        perm_flag = (
            UAP.R7 | UAP.R8 | UAP.R13 | UAP.R14 | UAP.R15 | UAP.R16 | UAP.R17
            | UAP.R18 | UAP.R19 | UAP.R20 | UAP.R21 | UAP.R22 | UAP.R23 | UAP.R24
            | UAP.R25 | UAP.R26 | UAP.R27 | UAP.R28 | UAP.R29 | UAP.R30 | UAP.R31 | UAP.R32
        )
        if self.allow_printing:
            perm_flag |= UAP.PRINT | UAP.PRINT_TO_REPRESENTATION
        if self.allow_copying:
            perm_flag |= UAP.EXTRACT | UAP.EXTRACT_TEXT_AND_GRAPHICS
        if self.allow_modifying:
            perm_flag |= UAP.MODIFY | UAP.ASSEMBLE_DOC
        if self.allow_annotations:
            perm_flag |= UAP.ADD_OR_MODIFY
        if self.allow_form_filling:
            perm_flag |= UAP.FILL_FORM_FIELDS

        # Apply encryption with hardened permissions. Permissions flags
        # beyond the R<=4 model are ignored by pypdf for legacy
        # algorithms, which only accept the basic flag set.
        writer.encrypt(
            user_password=self.user_password,
            owner_password=self.owner_password,
            permissions_flag=perm_flag,
            algorithm=self.algorithm,
        )

        # Save hardened PDF
        os.makedirs(os.path.dirname(self.output_pdf) or ".", exist_ok=True)
        with open(self.output_pdf, "wb") as f_out:
            writer.write(f_out)

        out_size = os.path.getsize(self.output_pdf)
        entropy, strength_label, _ = calculate_entropy(self.user_password)

        return {
            "status": "success",
            "input_file": self.input_pdf,
            "output_file": self.output_pdf,
            "output_size_bytes": out_size,
            "algorithm": self.algorithm,
            "password_entropy_bits": round(entropy, 2),
            "password_strength": strength_label,
            "permissions": {
                "printing": self.allow_printing,
                "copying": self.allow_copying,
                "modifying": self.allow_modifying,
                "annotations": self.allow_annotations,
                "form_filling": self.allow_form_filling,
            },
        }


def render_encryption_summary(result: Dict[str, any]) -> None:
    """Renders formatted summary after encryption."""
    if Console is None:
        print("\nPDF ENCRYPTION COMPLETED")
        print(f"Output File: {result['output_file']}")
        print(f"Algorithm: {result['algorithm']}")
        print(f"Password Entropy: {result['password_entropy_bits']} bits ({result['password_strength']})")
        print("Permissions:")
        for k, v in result["permissions"].items():
            print(f"  {k}: {'Allowed' if v else 'Restricted'}")
        return

    console = Console()
    summary_text = Text()
    summary_text.append("🔒  PDF Hardening & AES-256 Encryption Successful\n", style="bold green")
    summary_text.append(f"Output: {result['output_file']}\n", style="cyan")
    summary_text.append(f"Algorithm: {result['algorithm']} (ISO 32000-2 Compliant)\n", style="white")
    summary_text.append(f"Password Entropy: {result['password_entropy_bits']} bits — {result['password_strength']}", style="yellow")
    console.print(Panel(summary_text, border_style="green"))

    table = Table(title="Configured Permission Flags", border_style="blue")
    table.add_column("Capability")
    table.add_column("State")

    for cap, allowed in result["permissions"].items():
        state = "[green]Allowed[/green]" if allowed else "[red]Restricted[/red]"
        table.add_row(cap.title(), state)
    console.print(table)


def main():
    parser = argparse.ArgumentParser(description="Secure PDF Encryption & Hardening Utility (AES-256)")
    parser.add_argument("-i", "--input", required=True, help="Path to the input PDF file")
    parser.add_argument("-o", "--output", required=True, help="Path to save the encrypted PDF file")
    parser.add_argument("-p", "--password", help="User password (required to view). If omitted, you will be prompted securely.")
    parser.add_argument("-op", "--owner-password", help="Owner / Admin password (required to change permissions).")
    parser.add_argument("-sp", "--source-password", help="Existing password of the input PDF (if already encrypted).")
    
    # Permission restrictions
    parser.add_argument("--no-print", action="store_true", help="Restrict high and low resolution printing")
    parser.add_argument("--no-copy", action="store_true", help="Restrict copying and extracting text/graphics")
    parser.add_argument("--allow-modify", action="store_true", help="Allow modifying contents (restricted by default)")
    parser.add_argument("--no-annotations", action="store_true", help="Restrict adding comments or annotations")
    parser.add_argument("--no-forms", action="store_true", help="Restrict interactive form filling")

    args = parser.parse_args()

    # Prompt for password if not provided in arguments
    user_password = args.password
    if not user_password:
        user_password = getpass.getpass("Enter password to protect PDF: ")
        if not user_password:
            print("Error: Password cannot be empty.")
            sys.exit(1)
        confirm = getpass.getpass("Confirm password: ")
        if user_password != confirm:
            print("Error: Passwords do not match.")
            sys.exit(1)

    # Evaluate password entropy and display warning if weak
    entropy, label, color = calculate_entropy(user_password)
    if entropy < 40:
        print(f"\n[SECURITY WARNING] Passphrase entropy is {entropy:.1f} bits ({label}).")
        print("Dictionary attacks can recover low-entropy passwords rapidly.")
        cont = input("Continue anyway? (y/N): ").strip().lower()
        if cont != "y":
            print("Aborted. Please use a stronger passphrase.")
            sys.exit(0)

    encryptor = PDFEncryptor(
        input_pdf=args.input,
        output_pdf=args.output,
        user_password=user_password,
        owner_password=args.owner_password,
        source_password=args.source_password,
        allow_printing=not args.no_print,
        allow_copying=not args.no_copy,
        allow_modifying=args.allow_modify,
        allow_annotations=not args.no_annotations,
        allow_form_filling=not args.no_forms,
    )

    try:
        result = encryptor.encrypt()
        render_encryption_summary(result)
    except Exception as e:
        print(f"Encryption failed: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
