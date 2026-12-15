"""Hybrid post-quantum signing primitives + LTV DSS embedding.

Honest scope
------------
This module provides the *signing primitives* and the *DSS (Document
Security Store) structure writing* needed for hybrid classical +
post-quantum PAdES signatures:

* :func:`sign_hybrid` -- RSA (PKCS#1 v1.5 + SHA-256) and/or ML-DSA
  (FIPS 204) signatures over the same bytes, returning both plus the
  SHA-256 digest of the signed data.
* :func:`build_dss_dictionary` / :func:`embed_dss` -- writing the
  catalog ``/DSS`` dictionary (``/OCSPs``, ``/CRLs``, ``/Certs`` stream
  arrays plus an empty ``/VRI``) into a PDF clone, for long-term
  validation (LTV) material.

It deliberately does **not** implement full PAdES CMS signing (building
the ``/Sig`` dictionary, ``/ByteRange``/``/Contents`` placeholder
incremental update, CMS ``SignedData`` with dual classical+PQC
signers).  That is left as a documented extension point: a future
signer would call :func:`sign_hybrid` over the detached-content digest
and embed the resulting signatures in a CMS structure, then call
:func:`embed_dss` with freshly fetched OCSP/CRL/cert material.  Nothing
here claims a document signed only with these primitives is a valid
PAdES signature -- they are the cryptographic building blocks.

ML-DSA availability
-------------------
ML-DSA classes (``MLDSA44PrivateKey`` etc., FIPS 204 parameter sets
44/65/87) ship with ``cryptography`` >= 44 (the names have also appeared
as ``ML_DSA_*`` in development builds).  Discovery here scans the
``cryptography.hazmat.primitives.asymmetric.mldsa`` module for
``*PrivateKey`` classes mentioning ML-DSA, so either naming works.
When no such class exists, :func:`mldsa_available` is ``False`` and
:func:`generate_mldsa_keypair` raises ``RuntimeError``; classical RSA
signing remains fully usable.
"""

from __future__ import annotations

import hashlib
import re
from typing import Callable, Iterable, Optional, Tuple

try:
    import pypdf
    from pypdf.generic import (
        ArrayObject,
        DecodedStreamObject,
        DictionaryObject,
        NameObject,
    )
except Exception:  # pragma: no cover
    pypdf = None  # type: ignore[assignment]
    ArrayObject = DictionaryObject = DecodedStreamObject = NameObject = None  # type: ignore

__all__ = [
    "build_dss_dictionary",
    "embed_dss",
    "generate_mldsa_keypair",
    "mldsa_available",
    "mldsa_variant",
    "sign_hybrid",
]

# Preference order when a caller does not pin a variant: ML-DSA-65 is the
# NIST mid parameter set and the usual default choice; 44 is smallest,
# 87 strongest.
_VARIANT_PREFERENCE = ("ML-DSA-65", "ML-DSA-44", "ML-DSA-87")
_VARIANT_RE = re.compile(r"(44|65|87)")


# --------------------------------------------------------------------------- #
# ML-DSA discovery / key generation
# --------------------------------------------------------------------------- #

def _mldsa_private_classes() -> dict:
    """Map ``"ML-DSA-<n>"`` -> private-key class, across naming variants."""
    classes: dict[str, type] = {}
    module = None
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa as module  # type: ignore
    except Exception:
        try:
            import cryptography.hazmat.primitives.asymmetric.mldsa as module  # type: ignore
        except Exception:
            module = None
    if module is None:
        return classes
    for name in dir(module):
        if "PrivateKey" not in name:
            continue
        upper = name.upper().replace("_", "")
        if "MLDSA" not in upper:
            continue
        match = _VARIANT_RE.search(name)
        if not match:
            continue
        cls = getattr(module, name, None)
        if isinstance(cls, type):
            classes.setdefault(f"ML-DSA-{match.group(1)}", cls)
    return classes


def mldsa_variant() -> str | None:
    """Best available ML-DSA variant (``"ML-DSA-44/65/87"``) or ``None``."""
    classes = _mldsa_private_classes()
    for variant in _VARIANT_PREFERENCE:
        if variant in classes:
            return variant
    return next(iter(classes), None)


def mldsa_available() -> bool:
    """True when the installed ``cryptography`` exposes ML-DSA key classes."""
    return mldsa_variant() is not None


def _normalise_variant(variant: str | None) -> str:
    if variant is None:
        resolved = mldsa_variant()
        if resolved is None:
            raise RuntimeError(
                "ML-DSA is not available in the installed cryptography "
                "package. Upgrade cryptography (ML-DSA / FIPS 204 support "
                "arrived in cryptography 44+) or pass an RSA key to "
                "sign_hybrid instead."
            )
        return resolved
    match = _VARIANT_RE.search(str(variant))
    if not match:
        raise ValueError(
            f"unsupported ML-DSA variant {variant!r}; expected one of "
            "'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87' (or '44'/'65'/'87')"
        )
    return f"ML-DSA-{match.group(1)}"


def generate_mldsa_keypair(variant: str | None = None) -> Tuple[bytes, bytes]:
    """Generate an ML-DSA keypair; return ``(private_pem, public_pem)``.

    *variant* accepts ``"ML-DSA-44/65/87"``, ``"MLDSA44"``, ``"44"`` etc.;
    ``None`` picks :func:`mldsa_variant` (default ML-DSA-65 when present).
    Keys are PEM-encoded (PKCS#8 private, SubjectPublicKeyInfo public,
    unencrypted -- protect the private PEM at rest yourself).

    Raises ``RuntimeError`` when ML-DSA is unavailable in the installed
    ``cryptography`` and ``ValueError`` for an unrecognised variant name.
    """
    normalised = _normalise_variant(variant)
    cls = _mldsa_private_classes().get(normalised)
    if cls is None:
        raise RuntimeError(
            f"ML-DSA variant {normalised} is not available in the "
            "installed cryptography package; upgrade cryptography."
        )
    from cryptography.hazmat.primitives import serialization

    key = cls.generate()
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def _variant_for_key(key) -> str | None:
    match = _VARIANT_RE.search(type(key).__name__)
    if match and "ML" in type(key).__name__.upper():
        return f"ML-DSA-{match.group(1)}"
    return None


def _load_private_key(material):
    """Accept a PEM ``bytes``/``str`` key or a ready key object."""
    if isinstance(material, str):
        material = material.encode("utf-8")
    if isinstance(material, (bytes, bytearray, memoryview)):
        from cryptography.hazmat.primitives import serialization

        return serialization.load_pem_private_key(bytes(material), password=None)
    return material  # already a key object


# --------------------------------------------------------------------------- #
# Hybrid signing
# --------------------------------------------------------------------------- #

def sign_hybrid(
    data: bytes,
    rsa_private_key=None,
    mldsa_private_key: bytes | None = None,
) -> dict:
    """Sign *data* with whichever keys are supplied.

    *rsa_private_key*: PEM ``bytes``/``str`` or a cryptography RSA private
    key object; signed as PKCS#1 v1.5 with SHA-256.
    *mldsa_private_key*: PEM ``bytes`` (a key object is also accepted);
    signed with the ML-DSA ``key.sign(data)`` API.

    Returns ``{"rsa_signature": bytes|None, "mldsa_signature":
    bytes|None, "mldsa_variant": str|None, "sha256": hexdigest}`` where
    ``sha256`` is always the hex digest of *data*.  Raises ``ValueError``
    when neither key is given and ``TypeError`` for non-bytes *data*.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("sign_hybrid data must be bytes-like")
    if rsa_private_key is None and mldsa_private_key is None:
        raise ValueError(
            "sign_hybrid requires at least one key: pass rsa_private_key "
            "and/or mldsa_private_key"
        )
    payload = bytes(data)
    result = {
        "rsa_signature": None,
        "mldsa_signature": None,
        "mldsa_variant": None,
        "sha256": hashlib.sha256(payload).hexdigest(),
    }
    if rsa_private_key is not None:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        rsa_key = _load_private_key(rsa_private_key)
        result["rsa_signature"] = rsa_key.sign(
            payload, padding.PKCS1v15(), hashes.SHA256()
        )
    if mldsa_private_key is not None:
        mldsa_key = _load_private_key(mldsa_private_key)
        # cryptography's ML-DSA API is sign(data) with internal hashing.
        result["mldsa_signature"] = mldsa_key.sign(payload)
        result["mldsa_variant"] = _variant_for_key(mldsa_key) or mldsa_variant()
    return result


# --------------------------------------------------------------------------- #
# DSS (Document Security Store) construction / embedding
# --------------------------------------------------------------------------- #

def _normalise_blobs(items, label: str) -> Tuple[bytes, ...]:
    """Accept ``None``, a single bytes blob, or an iterable of bytes blobs."""
    if items is None:
        return ()
    if isinstance(items, (bytes, bytearray, memoryview)):
        return (bytes(items),)
    normalised = []
    for item in items:
        if not isinstance(item, (bytes, bytearray, memoryview)):
            raise TypeError(
                f"{label} entries must be bytes-like, got {type(item).__name__}"
            )
        normalised.append(bytes(item))
    return tuple(normalised)


def _make_stream(data: bytes):
    stream = DecodedStreamObject()
    stream.set_data(data)
    return stream


def _build_dss(
    ocsp: Tuple[bytes, ...],
    crls: Tuple[bytes, ...],
    certs: Tuple[bytes, ...],
    register: Callable[[object], object] | None,
) -> "DictionaryObject":
    """Assemble the DSS dict; *register* (writer._add_object) makes streams
    indirect operands, ``None`` leaves plain direct stream objects."""
    if pypdf is None:
        raise RuntimeError("pypdf is not installed. Run: pip install pypdf")
    dss = DictionaryObject()
    for key, blobs in (("/OCSPs", ocsp), ("/CRLs", crls), ("/Certs", certs)):
        if not blobs:
            continue  # empty inputs omit the key entirely
        array = ArrayObject()
        for blob in blobs:
            stream = _make_stream(blob)
            array.append(register(stream) if register is not None else stream)
        dss[NameObject(key)] = array
    if ocsp or crls or certs:
        # ETSI EN 319 122 DSS carries a /VRI dictionary keyed by the SHA-1
        # of each certificate.  We write the dictionary (empty for now --
        # per-certificate validation entries are a documented extension
        # point, populated when a full PAdES signer fetches revocation
        # data per certificate) so the structure is present and valid.
        dss[NameObject("/VRI")] = DictionaryObject()
    return dss


def build_dss_dictionary(
    ocsp_responses: Iterable[bytes] = (),
    crls: Iterable[bytes] = (),
    certs: Iterable[bytes] = (),
) -> "DictionaryObject":
    """Build a catalog ``/DSS`` DictionaryObject from LTV material.

    Each input is an iterable of raw bytes blobs (DER OCSP responses,
    DER CRLs, DER certificates); a single ``bytes`` blob is accepted too.
    Non-empty inputs become ``/OCSPs`` / ``/CRLs`` / ``/Certs`` arrays of
    stream objects holding the blob bytes; empty inputs omit their key.
    When any material is present an (empty, see module docstring) ``/VRI``
    dictionary is included.  With no material at all, an empty
    DictionaryObject is returned.  Streams here are direct objects;
    :func:`embed_dss` registers them as indirect objects with its writer.
    """
    return _build_dss(
        _normalise_blobs(ocsp_responses, "ocsp_responses"),
        _normalise_blobs(crls, "crls"),
        _normalise_blobs(certs, "certs"),
        register=None,
    )


def embed_dss(
    src,
    dst,
    ocsp_responses: Iterable[bytes] = (),
    crls: Iterable[bytes] = (),
    certs: Iterable[bytes] = (),
    password: str | None = None,
) -> str:
    """Clone *src* to *dst* with a ``/DSS`` dictionary in the catalog.

    The source is cloned with ``PdfWriter(clone_from=...)``; when the
    source is encrypted it is first decrypted with *password* (default
    ``""`` -- the common empty user-password case), best-effort.  Stream
    objects are registered with the writer so they are stored as proper
    indirect objects.  Returns ``str(dst)``.

    Raises ``ValueError`` when all of *ocsp_responses*, *crls* and
    *certs* are empty (there would be nothing to embed).
    """
    if pypdf is None:
        raise RuntimeError("pypdf is not installed. Run: pip install pypdf")
    ocsp = _normalise_blobs(ocsp_responses, "ocsp_responses")
    crl_blobs = _normalise_blobs(crls, "crls")
    cert_blobs = _normalise_blobs(certs, "certs")
    if not ocsp and not crl_blobs and not cert_blobs:
        raise ValueError(
            "embed_dss requires at least one OCSP response, CRL, or "
            "certificate to embed"
        )

    writer = None
    try:
        writer = pypdf.PdfWriter(clone_from=str(src))
    except Exception:
        reader = pypdf.PdfReader(str(src))
        if getattr(reader, "is_encrypted", False):
            try:
                reader.decrypt(password if password is not None else "")
            except Exception:
                pass
        writer = pypdf.PdfWriter(clone_from=reader)

    dss = _build_dss(ocsp, crl_blobs, cert_blobs, register=writer._add_object)
    writer._root_object[NameObject("/DSS")] = writer._add_object(dss)
    with open(str(dst), "wb") as handle:
        writer.write(handle)
    return str(dst)
