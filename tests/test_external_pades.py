"""Tests for external_tools (veraPDF/Ghostscript) and pades_hybrid.

Environment assumptions are kept explicit: veraPDF and Ghostscript are
*absent* in typical CI, so the graceful-absence paths are asserted
deterministically by forcing nonexistent explicit executables.  Where a
tool/feature may legitimately be present (veraPDF on PATH, ML-DSA in
cryptography) the tests accept either branch but assert clearly which
one happened; ML-DSA roundtrip tests skip only when genuinely absent.
"""

import hashlib
import sys

import pytest


def _make_plain_pdf(path):
    from pypdf import PdfWriter

    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    with open(path, "wb") as handle:
        writer.write(handle)
    return str(path)


def _make_xmp_pdf(path, xmp_text):
    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, NameObject

    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    stream = DecodedStreamObject()
    stream.set_data(xmp_text.encode("utf-8"))
    stream.update({
        NameObject("/Type"): NameObject("/Metadata"),
        NameObject("/Subtype"): NameObject("/XML"),
    })
    writer._root_object[NameObject("/Metadata")] = writer._add_object(stream)
    with open(path, "wb") as handle:
        writer.write(handle)
    return str(path)


# --------------------------------------------------------------------------- #
# find_tool / find_verapdf resolution
# --------------------------------------------------------------------------- #

def test_find_tool_env_override_and_candidates(monkeypatch):
    from external_tools import find_tool

    # Nonexistent path-like candidate resolves to None.
    assert find_tool(["/nonexistent/verapdf-xyz"]) is None
    assert find_tool(["definitely-missing-tool-xyz-123"]) is None

    # A real file passed as a path-like candidate resolves to itself.
    assert find_tool([sys.executable]) == sys.executable

    # Environment override wins when it resolves.
    monkeypatch.setenv("DESTROYER_TEST_TOOL", sys.executable)
    assert find_tool(["definitely-missing-tool-xyz-123"], env_var="DESTROYER_TEST_TOOL") == sys.executable

    # Unresolvable env override falls through to candidates.
    monkeypatch.setenv("DESTROYER_TEST_TOOL", "/nonexistent/tool-xyz")
    assert find_tool([sys.executable], env_var="DESTROYER_TEST_TOOL") == sys.executable
    assert find_tool(["definitely-missing-tool-xyz-123"], env_var="DESTROYER_TEST_TOOL") is None


def test_find_verapdf_explicit_nonexistent_is_none():
    from external_tools import find_verapdf, vera_available

    # Strict explicit semantics: no fallback, regardless of PATH.
    assert find_verapdf("/nonexistent/verapdf-xyz") is None
    assert find_verapdf(explicit="/nonexistent/verapdf-xyz") is None
    # Consistency of the convenience bool with the real lookup.
    assert vera_available() is (find_verapdf() is not None)


def test_run_verapdf_none_when_tool_absent(tmp_path):
    from external_tools import find_verapdf, run_verapdf

    pdf = _make_plain_pdf(tmp_path / "plain.pdf")

    # Forced nonexistent executable -> None, deterministically.
    assert run_verapdf(pdf, executable="/nonexistent/verapdf-xyz") is None

    # Unforced: None when veraPDF is absent, a well-formed dict when present.
    result = run_verapdf(pdf)
    if find_verapdf() is None:
        assert result is None
    else:
        assert result is not None
        assert result["available"] is True
        assert result["executable"]
        assert result["profile"]
        assert isinstance(result["passed"], bool)
        assert result["timed_out"] is False
        assert "output_tail" in result


# --------------------------------------------------------------------------- #
# veraPDF profile derivation
# --------------------------------------------------------------------------- #

def test_profile_from_xmp_text():
    from external_tools import _profile_from_xmp_text

    assert _profile_from_xmp_text("<pdfaid:part>4</pdfaid:part>") == "4"
    assert _profile_from_xmp_text(
        "<pdfaid:part>2</pdfaid:part><pdfaid:conformance>b</pdfaid:conformance>"
    ) == "2b"
    assert _profile_from_xmp_text(
        "<pdfaid:part>2</pdfaid:part><pdfaid:conformance>u</pdfaid:conformance>"
    ) == "2u"
    assert _profile_from_xmp_text(
        "<pdfaid:part>1</pdfaid:part><pdfaid:conformance>b</pdfaid:conformance>"
    ) == "1b"
    assert _profile_from_xmp_text(
        "<pdfaid:part>3</pdfaid:part><pdfaid:conformance>a</pdfaid:conformance>"
    ) == "3a"
    assert _profile_from_xmp_text("<pdfuaid:part>2</pdfuaid:part>") == "ua2"
    assert _profile_from_xmp_text("<pdfuaid:part>1</pdfuaid:part>") == "ua1"
    # Attribute form of the XMP properties.
    assert _profile_from_xmp_text('pdfaid:part="2" pdfaid:conformance="b"') == "2b"
    # Defaults: empty / unrelated XMP falls back to the documented "2b".
    assert _profile_from_xmp_text("") == "2b"
    assert _profile_from_xmp_text(None) == "2b"
    assert _profile_from_xmp_text("<xmp:CreatorTool>something</xmp:CreatorTool>") == "2b"


def test_count_failed_checks_helper():
    from external_tools import _count_failed_checks

    assert _count_failed_checks("Profile: PDF/A-2B\nFailedChecks: 3\n") == 3
    assert _count_failed_checks("Failed checks: 0", passed=True) == 0
    assert _count_failed_checks("no counts here", passed=True) == 0
    assert _count_failed_checks("no counts here", passed=False) is None
    assert _count_failed_checks("", passed=False) is None


def test_vera_profile_for_plain_pdf_and_errors(tmp_path):
    from external_tools import vera_profile_for

    pdf = _make_plain_pdf(tmp_path / "plain.pdf")
    profile = vera_profile_for(pdf)
    assert isinstance(profile, str) and profile
    # A plain PdfWriter blank page declares no PDF/A or PDF/UA XMP.
    assert profile == "2b"

    # Any error (missing file) returns the documented default, never raises.
    assert vera_profile_for(str(tmp_path / "missing.pdf")) == "2b"


def test_vera_profile_for_xmp_tagged_pdf(tmp_path):
    from external_tools import vera_profile_for

    xmp = (
        '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" '
        'xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/">'
        "<pdfaid:part>4</pdfaid:part>"
        "</rdf:Description></rdf:RDF></x:xmpmeta>"
    )
    pdf = _make_xmp_pdf(tmp_path / "tagged.pdf", xmp)
    assert vera_profile_for(pdf) == "4"


# --------------------------------------------------------------------------- #
# Ghostscript PDF/A-4 export
# --------------------------------------------------------------------------- #

def test_export_pdf_a4_raises_when_ghostscript_absent(tmp_path):
    from external_tools import ArchiveExportError, export_pdf_a4, find_ghostscript, ghostscript_available

    src = _make_plain_pdf(tmp_path / "src.pdf")
    dst = str(tmp_path / "out.pdf")

    # Forced nonexistent executable -> ArchiveExportError, deterministically.
    with pytest.raises(ArchiveExportError) as excinfo:
        export_pdf_a4(src, dst, executable="/nonexistent/gs-xyz")
    assert "ghostscript" in str(excinfo.value).lower()

    assert ghostscript_available() is (find_ghostscript() is not None)

    # Unforced: either a successful conversion dict, or the documented
    # ArchiveExportError when Ghostscript is genuinely absent here.
    result = None
    try:
        result = export_pdf_a4(src, dst)
    except ArchiveExportError:
        assert find_ghostscript() is None
    else:
        assert result["mode"] == "ghostscript"
        assert result["returncode"] == 0
        assert result["output"] == dst


# --------------------------------------------------------------------------- #
# ML-DSA availability / keypair / hybrid signing
# --------------------------------------------------------------------------- #

def test_mldsa_availability_is_bool():
    from pades_hybrid import mldsa_available, mldsa_variant

    available = mldsa_available()
    assert isinstance(available, bool)
    variant = mldsa_variant()
    if available:
        assert variant in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
    else:
        assert variant is None


def test_mldsa_keypair_and_sign_roundtrip():
    from cryptography.hazmat.primitives import serialization

    from pades_hybrid import generate_mldsa_keypair, mldsa_available, sign_hybrid

    if not mldsa_available():
        pytest.skip("ML-DSA not available in installed cryptography")

    private_pem, public_pem = generate_mldsa_keypair()
    assert private_pem.startswith(b"-----BEGIN")
    assert public_pem.startswith(b"-----BEGIN PUBLIC KEY-----")

    data = b"hybrid signing test payload"
    result = sign_hybrid(data, mldsa_private_key=private_pem)
    assert result["mldsa_signature"]
    assert result["mldsa_variant"] in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
    assert result["rsa_signature"] is None
    assert result["sha256"] == hashlib.sha256(data).hexdigest()

    public_key = serialization.load_pem_public_key(public_pem)
    public_key.verify(result["mldsa_signature"], data)  # raises if invalid


def test_sign_hybrid_rsa_roundtrip():
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    from pades_hybrid import sign_hybrid

    data = b"rsa signing test payload"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    # Key-object form.
    result = sign_hybrid(data, rsa_private_key=key)
    assert result["rsa_signature"]
    assert result["mldsa_signature"] is None
    assert result["mldsa_variant"] is None
    assert result["sha256"] == hashlib.sha256(data).hexdigest()
    key.public_key().verify(
        result["rsa_signature"], data, padding.PKCS1v15(), hashes.SHA256()
    )

    # PEM-bytes form.
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    result_pem = sign_hybrid(data, rsa_private_key=pem)
    key.public_key().verify(
        result_pem["rsa_signature"], data, padding.PKCS1v15(), hashes.SHA256()
    )


def test_sign_hybrid_both_keys():
    from cryptography.hazmat.primitives.asymmetric import rsa

    from pades_hybrid import generate_mldsa_keypair, mldsa_available, sign_hybrid

    if not mldsa_available():
        pytest.skip("ML-DSA not available in installed cryptography")

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    mldsa_private_pem, _ = generate_mldsa_keypair("ML-DSA-44")
    result = sign_hybrid(
        b"both", rsa_private_key=rsa_key, mldsa_private_key=mldsa_private_pem
    )
    assert result["rsa_signature"] and result["mldsa_signature"]
    assert result["mldsa_variant"] == "ML-DSA-44"


def test_sign_hybrid_no_keys_raises():
    from pades_hybrid import sign_hybrid

    with pytest.raises(ValueError):
        sign_hybrid(b"data")


# --------------------------------------------------------------------------- #
# DSS dictionary / embedding
# --------------------------------------------------------------------------- #

def test_build_dss_dictionary_structure():
    from pades_hybrid import build_dss_dictionary

    dss = build_dss_dictionary(
        ocsp_responses=[b"ocsp-1", b"ocsp-2"], crls=[b"crl-1"], certs=()
    )
    assert len(dss["/OCSPs"]) == 2
    assert dss["/OCSPs"][0].get_data() == b"ocsp-1"
    assert dss["/OCSPs"][1].get_data() == b"ocsp-2"
    assert len(dss["/CRLs"]) == 1
    assert dss["/CRLs"][0].get_data() == b"crl-1"
    assert "/Certs" not in dss  # empty input omits the key
    assert "/VRI" in dss

    empty = build_dss_dictionary()
    assert "/OCSPs" not in empty and "/CRLs" not in empty and "/Certs" not in empty


def test_embed_dss_roundtrip(tmp_path):
    from pypdf import PdfReader

    from pades_hybrid import embed_dss

    src = _make_plain_pdf(tmp_path / "src.pdf")
    dst = str(tmp_path / "dst.pdf")

    returned = embed_dss(
        src,
        dst,
        ocsp_responses=[b"ocsp-a", b"ocsp-b"],
        crls=[b"crl-a"],
        certs=[b"cert-a"],
    )
    assert returned == dst

    root = PdfReader(dst).trailer["/Root"]
    dss = root["/DSS"]
    assert len(dss["/OCSPs"]) == 2
    assert dss["/OCSPs"][0].get_object().get_data() == b"ocsp-a"
    assert dss["/OCSPs"][1].get_object().get_data() == b"ocsp-b"
    assert len(dss["/CRLs"]) == 1
    assert len(dss["/Certs"]) == 1
    assert dss["/Certs"][0].get_object().get_data() == b"cert-a"


def test_embed_dss_empty_inputs_raise(tmp_path):
    from pades_hybrid import embed_dss

    src = _make_plain_pdf(tmp_path / "src.pdf")
    dst = tmp_path / "dst.pdf"
    with pytest.raises(ValueError):
        embed_dss(src, str(dst))
    assert not dst.exists()
