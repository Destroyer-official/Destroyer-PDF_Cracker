"""
Destroyer PDF Security Suite - Legacy Entrypoint & Migration Bridge
NOTE: The legacy dictionary cracker has been replaced by the targeted,
parallel recovery engine (pdf_recover.py) invoked through:
    python main.py recover <file.pdf> --auto
"""

import argparse
import sys
from pdf_auditor import PDFSecurityAuditor, render_rich_report

try:
    import pypdf
except ImportError:
    pypdf = None


def print_deprecation_notice():
    print("=" * 78)
    print("🔒 DESTROYER PDF SECURITY SUITE - NOTICE & MIGRATION")
    print("=" * 78)
    print("The legacy dictionary-only cracker has been replaced by the targeted")
    print("recovery engine in the Destroyer PDF Security Suite.")
    print("\nModern tools available in this suite:")
    print("  1. Authorized Recovery:      python main.py recover <file.pdf> --auto")
    print("     DOB date sweeps, masks, numeric ranges, templates, wordlist")
    print("     mutations, parallel workers, checkpoints and auto-decryption.")
    print("\n  2. Security Posture Auditor: python main.py audit <file.pdf>")
    print("     Inspects encryption algorithms, ISO 32000-2 compliance, permissions,")
    print("     and checks for active content exfiltration vectors (PDFex/CVEs).")
    print("\n  3. AES-256 Hardener:         python main.py encrypt -i in.pdf -o out.pdf")
    print("     Applies modern AES-256 encryption, granular permission flags, and")
    print("     evaluates passphrase entropy against dictionary attacks.")
    print("\n  4. Passphrase Resilience:    python main.py check-password <passphrase>")
    print("     Evaluates password Shannon entropy against dictionary vulnerabilities.")
    print("\n  5. Strong Password Forge:    python main.py generate [-l 24] [--passphrase]")
    print("     Generates cryptographically strong random passwords and passphrases.")
    print("=" * 78)


def verify_single_credential(pdf_path: str, password: str) -> None:
    """Safely checks if an authorized recovery credential decrypts the document."""
    try:
        reader = pypdf.PdfReader(pdf_path)
        if not reader.is_encrypted:
            print(f"[i] Document '{pdf_path}' is not encrypted.")
            return

        result = reader.decrypt(password)
        if result in (1, 2):
            role = "Owner/Admin" if result == 2 else "User"
            print(f"[✓] Document unlocked successfully using authorized {role} credentials.")
        else:
            print("[✗] Decryption failed: Credential did not unlock the document.")
    except Exception as e:
        print(f"[!] Error verifying credentials: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="Destroyer PDF Security Suite - Legacy Entrypoint & Auditor Bridge"
    )
    parser.add_argument("-pdf", help="Path to the PDF file", default=None)
    parser.add_argument("-pass", "--password", help="Verify authorized administrative password", default=None)
    parser.add_argument("-audit", action="store_true", help="Run comprehensive security audit on the PDF")
    args, unknown = parser.parse_known_args()

    print_deprecation_notice()

    if args.pdf:
        if args.password:
            print(f"\n[*] Verifying authorized recovery credential for: {args.pdf}")
            verify_single_credential(args.pdf, args.password)
        else:
            print(f"\n[*] Running security posture audit for: {args.pdf}")
            auditor = PDFSecurityAuditor(args.pdf)
            report = auditor.audit()
            render_rich_report(report)
    else:
        print("\nTo audit a PDF file directly, run:")
        print("    python main.py audit <path_to_pdf>")
        print("To encrypt or harden a PDF file with AES-256, run:")
        print("    python main.py encrypt -i <input.pdf> -o <output.pdf>")


if __name__ == "__main__":
    main()
