"""
Destroyer PDF Security Suite - Authorized PDF Password Recovery Engine
Tests password candidates against an encrypted PDF using a parallel worker
pool, reports live progress, checkpoints long runs, and writes a decrypted
copy once the password is found.

Intended for documents you own or are explicitly authorized to access
(for example your own e-PAN / e-Aadhaar PDF).

Performance notes:
  * Workers hold one PdfReader each (created once per process).
  * Candidate chunks are streamed to workers so memory stays flat.
  * Default chunk size is large (10000) to minimise IPC overhead.
"""

from __future__ import annotations

import hashlib
import io
import itertools
import json
import logging
import os
import struct
import time
import unicodedata
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator, List, Optional, Tuple

try:
    import pypdf
except ImportError:  # pragma: no cover - dependency guard
    pypdf = None

try:
    from crypto_handlers import handler_for
except Exception:  # pragma: no cover - registry is part of this package
    handler_for = None  # type: ignore[assignment]

# Wrong-password attempts make pypdf log harmless padding warnings; keep the
# recovery console readable.
logging.getLogger("pypdf").setLevel(logging.ERROR)

try:
    from Crypto.Cipher import ARC4 as _ARC4

    def _rc4(key: bytes, data: bytes) -> bytes:
        return _ARC4.new(key).encrypt(data)

except Exception:  # pragma: no cover - fallback to cryptography ARC4
    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4 as _ARC4_CLS
        from cryptography.hazmat.primitives.ciphers import Cipher
    except Exception:  # pragma: no cover - older cryptography layout
        from cryptography.hazmat.primitives.ciphers import Cipher
        from cryptography.hazmat.primitives.ciphers.algorithms import ARC4 as _ARC4_CLS

    def _rc4(key: bytes, data: bytes) -> bytes:
        encryptor = Cipher(_ARC4_CLS(key), mode=None).encryptor()
        return encryptor.update(data) + encryptor.finalize()


def _pdf_bool(value, default: bool = True) -> bool:
    """pypdf BooleanObject(False) is truthy via bool(); read its .value instead."""
    if value is None:
        return default
    inner = getattr(value, "value", value)
    return bool(inner)


# Standard security-handler password padding (ISO 32000-1 §7.6.3.3 Algorithm 3.5)
_PWD_PADDING = bytes.fromhex(
    "28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a"
)

ProgressCallback = Callable[[int, Optional[int]], None]


@dataclass
class EncryptionInfo:
    is_encrypted: bool = False
    version: Optional[int] = None
    revision: Optional[int] = None
    key_bits: Optional[int] = None
    algorithm: str = "None"
    encrypt_metadata: bool = True


@dataclass
class RecoveryResult:
    password: Optional[str]
    attempts: int
    elapsed_seconds: float
    output_path: Optional[str] = None
    info: EncryptionInfo = field(default_factory=EncryptionInfo)
    checkpoint_path: Optional[str] = None
    resumed_from_chunk: int = 0
    skipped_candidates: int = 0

    @property
    def success(self) -> bool:
        return self.password is not None


def inspect_encryption(pdf_path: str) -> EncryptionInfo:
    """Reads the /Encrypt dictionary and reports the security handler details."""
    if pypdf is None:
        raise RuntimeError("pypdf is not installed. Run: pip install pypdf")

    reader = pypdf.PdfReader(pdf_path)
    info = EncryptionInfo(is_encrypted=bool(reader.is_encrypted))
    if not info.is_encrypted:
        return info

    encrypt = reader.trailer.get("/Encrypt")
    if encrypt is None:
        return info
    encrypt = encrypt.get_object()

    info.version = int(encrypt.get("/V", 0) or 0)
    info.revision = int(encrypt.get("/R", 0) or 0)
    info.key_bits = int(encrypt.get("/Length", 0) or 0) or {
        1: 40, 2: 40, 4: 128, 5: 256, 6: 256,
    }.get(info.version)
    info.encrypt_metadata = _pdf_bool(encrypt.get("/EncryptMetadata", True))

    cfm = None
    cf = encrypt.get("/CF")
    if cf:
        cf = cf.get_object()
        std_cf = cf.get("/StdCF")
        if std_cf:
            cfm = str(std_cf.get_object().get("/CFM", ""))

    if handler_for is not None:
        spec = handler_for(info.version, info.revision, cfm=cfm)
        if spec.name == "Unknown/Future handler":
            info.algorithm = f"V={info.version} R={info.revision}"
        else:
            label = spec.algorithm_label
            # RC4 labels carry the registry's default (128-bit) key size;
            # substitute the document's actual /Length when it differs,
            # preserving the historic label strings exactly.
            if info.key_bits and "128-bit" in label:
                label = label.replace("128-bit", f"{info.key_bits}-bit", 1)
            info.algorithm = label
    elif info.version <= 1:
        info.algorithm = "RC4 40-bit (Revision 2)"
    elif info.version == 2:
        info.algorithm = f"RC4 {info.key_bits or 128}-bit (Revision 3)"
    elif info.version == 4:
        if cfm == "/AESV2":
            info.algorithm = "AES-128 CBC (Revision 4)"
        else:
            info.algorithm = f"RC4 {info.key_bits or 128}-bit (Revision 4)"
    elif info.version == 5:
        info.algorithm = "AES-256 (Revision 5)"
    elif info.version == 6:
        info.algorithm = "AES-256 (Revision 6 / ISO 32000-2)"
    else:
        info.algorithm = f"V={info.version} R={info.revision}"
    return info


def _entry_bytes(value) -> bytes:
    """Robust bytes conversion for pypdf string objects (bytes or text)."""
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


class _FastValidator:
    """
    Native fast password checker for PDF Standard handler revisions 2-4
    (ISO 32000 Algorithms 3.4/3.5 user password, 3.6/3.7 owner password).

    Uses hashlib MD5 (C) + ARC4 from `cryptography` (C) instead of pypdf's
    pure-Python path. Typically 5-15x faster per core. Any hit is confirmed
    by the caller with pypdf before being accepted.
    """

    def __init__(self, owner_entry: bytes, user_entry: bytes, permissions: int,
                 revision: int, key_len: bytes, doc_id: bytes, encrypt_metadata: bool):
        self._o = owner_entry
        self._u = user_entry
        self._p_le = struct.pack("<I", permissions & 0xFFFFFFFF)
        self._r = revision
        self._key_len = key_len
        self._id0 = doc_id
        self._encrypt_metadata = encrypt_metadata
        self._md5_padding_id = hashlib.md5(_PWD_PADDING + doc_id).digest()

    # -- internals -----------------------------------------------------------

    def _user_key(self, padded: bytes) -> bytes:
        data = padded + self._o + self._p_le + self._id0
        if self._r >= 4 and not self._encrypt_metadata:
            data += b"\xff\xff\xff\xff"
        digest = hashlib.md5(data).digest()
        if self._r >= 3:
            for _ in range(50):
                digest = hashlib.md5(digest[: self._key_len]).digest()
        return digest[: self._key_len]

    def _check_padded_user(self, padded: bytes) -> bool:
        key = self._user_key(padded)
        if self._r == 2:
            return _rc4(key, _PWD_PADDING) == self._u
        value = _rc4(key, self._md5_padding_id)
        for i in range(1, 20):
            value = _rc4(bytes(b ^ i for b in key), value)
        return value == self._u[:16]

    def _check_owner(self, padded_owner: bytes) -> bool:
        digest = hashlib.md5(padded_owner).digest()
        if self._r >= 3:
            for _ in range(50):
                digest = hashlib.md5(digest).digest()
        owner_key = digest[: self._key_len]
        if self._r == 2:
            user_padded = _rc4(owner_key, self._o)
        else:
            user_padded = self._o
            for i in range(19, -1, -1):
                user_padded = _rc4(bytes(b ^ i for b in owner_key), user_padded)
        return self._check_padded_user(user_padded)

    # -- public --------------------------------------------------------------

    def check_user(self, candidate: str) -> bool:
        """Fast hot path: user-password Algorithm 3.5 check only."""
        try:
            raw = candidate.encode("latin-1")
        except (UnicodeEncodeError, AttributeError):
            return False
        padded = (raw + _PWD_PADDING)[:32]
        return self._check_padded_user(padded)

    def check_owner(self, candidate: str) -> bool:
        """Slower path: treat candidate as owner password (Algorithm 3.7)."""
        try:
            raw = candidate.encode("latin-1")
        except (UnicodeEncodeError, AttributeError):
            return False
        padded = (raw + _PWD_PADDING)[:32]
        return self._check_owner(padded)

    # Backwards-compatible alias (user password)
    def check(self, candidate: str) -> bool:
        return self.check_user(candidate)


def _aes128_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """AES-CBC encryption without padding (data length is a multiple of 16)."""
    try:
        from Crypto.Cipher import AES as _AES

        return _AES.new(key, _AES.MODE_CBC, iv).encrypt(data)
    except Exception:  # pragma: no cover - cryptography fallback
        from cryptography.hazmat.primitives.ciphers import Cipher
        from cryptography.hazmat.primitives.ciphers.algorithms import AES as _AES_CLS
        from cryptography.hazmat.primitives.ciphers.modes import CBC as _CBC

        encryptor = Cipher(_AES_CLS(key), _CBC(iv)).encryptor()
        return encryptor.update(data) + encryptor.finalize()


def _alg2b_hash(revision: int, password: bytes, salt: bytes, udata: bytes) -> bytes:
    """ISO 32000-2 Algorithm 2.B (R=6 iterative hash; R=5 is a single SHA-256)."""
    digest = hashlib.sha256(password + salt + udata).digest()
    if revision < 6:
        return digest[:32]
    count = 0
    while True:
        count += 1
        k1 = (password + digest + udata) * 64
        encrypted = _aes128_cbc_encrypt(digest[:16], digest[16:32], k1)
        hash_fn = (hashlib.sha256, hashlib.sha384, hashlib.sha512)[sum(encrypted[:16]) % 3]
        digest = hash_fn(encrypted).digest()
        if count >= 64 and encrypted[-1] <= count - 32:
            break
    return digest[:32]


class _FastAes256Validator:
    """Fast validator for AES-256 Revision 5/6 (ISO 32000-2 §7.6.4.3).

    Avoids constructing a PdfReader per candidate (the old v2 behaviour):
    only SHA-256 hashes (+ AES rounds for R=6) are needed to verify a
    user/owner candidate against /U and /O.  Hits are always confirmed by
    the caller with pypdf.  Passwords are SASLprep'd/UTF-8 truncated to 127
    bytes; non-ASCII candidates are routed to pypdf by the callers because
    stringprep edge cases cannot be reproduced exactly here (correctness
    over speed — no silent misses, the v2 R<=4 unicode bug class).
    """

    def __init__(self, user_entry: bytes, owner_entry: bytes, revision: int):
        self._u = user_entry
        self._o = owner_entry
        self._r = revision

    @staticmethod
    def _encode(candidate: str) -> bytes:
        normalized = unicodedata.normalize("NFKC", candidate)
        return normalized.encode("utf-8")[:127]

    def check_user(self, candidate: str) -> bool:
        try:
            password = self._encode(candidate)
        except Exception:
            return False
        if len(self._u) < 48:
            return False
        return _alg2b_hash(self._r, password, self._u[32:40], b"") == self._u[:32]

    def check_owner(self, candidate: str) -> bool:
        try:
            password = self._encode(candidate)
        except Exception:
            return False
        if len(self._o) < 48 or len(self._u) < 48:
            return False
        return _alg2b_hash(self._r, password, self._o[32:40], self._u) == self._o[:32]

    def check(self, candidate: str) -> bool:
        return self.check_user(candidate)


def _validator_needs_pypdf(candidate: str, validator) -> bool:
    """True when the fast path cannot faithfully test this candidate."""
    if validator is None:
        return True
    if isinstance(validator, _FastValidator):
        try:
            candidate.encode("latin-1")
            return False
        except (UnicodeEncodeError, AttributeError):
            return True
    # AES-256 validator: ASCII is exact; anything else goes to pypdf (SASLprep).
    return any(ord(ch) > 127 for ch in candidate)


def _make_fast_validator(pdf_path: str):
    """Builds a fast validator for R=2/3/4 and AES-256 R=5/6 files."""
    if pypdf is None:
        return None
    try:
        reader = pypdf.PdfReader(pdf_path)
        if not reader.is_encrypted:
            return None
        encrypt = reader.trailer.get("/Encrypt")
        if encrypt is None:
            return None
        encrypt = encrypt.get_object()
        revision = int(encrypt.get("/R", 0) or 0)
        if revision in (5, 6):
            return _FastAes256Validator(
                user_entry=_entry_bytes(encrypt["/U"]),
                owner_entry=_entry_bytes(encrypt["/O"]),
                revision=revision,
            )
        if revision not in (2, 3, 4):
            return None
        version = int(encrypt.get("/V", 0) or 0)
        length_bits = int(encrypt.get("/Length", 0) or 0)
        if version == 1 or revision == 2:
            key_len = 5
        elif length_bits:
            key_len = length_bits // 8
        else:
            key_len = 16
        doc_id = reader.trailer.get("/ID")
        id0 = b""
        if doc_id:
            id0 = _entry_bytes(doc_id[0])
        return _FastValidator(
            owner_entry=_entry_bytes(encrypt["/O"]),
            user_entry=_entry_bytes(encrypt["/U"]),
            permissions=int(encrypt["/P"]),
            revision=revision,
            key_len=key_len,
            doc_id=id0,
            encrypt_metadata=_pdf_bool(encrypt.get("/EncryptMetadata", True)),
        )
    except Exception:
        return None


def _test_chunk(task) -> Optional[str]:
    """Worker entrypoint: returns the first candidate that unlocks the file.

    Task is (pdf_path, candidates) or (pdf_path, candidates, check_owner).
    Fast path (R=2/3/4): native user-password check per candidate, plus an
    owner-password check only when check_owner is set. Hits are confirmed
    with pypdf before being returned.
    """
    pdf_path = task[0]
    candidates = task[1]
    check_owner = bool(task[2]) if len(task) > 2 else False
    validator = _make_fast_validator(pdf_path)
    if validator is not None:
        reader = None
        for candidate in candidates:
            try:
                if _validator_needs_pypdf(candidate, validator):
                    # Non-Latin-1 (R<=4) / non-ASCII (R5/R6): fast path would
                    # silently miss; fall back to pypdf for this candidate.
                    if reader is None:
                        reader = pypdf.PdfReader(pdf_path)
                    if reader.decrypt(candidate):
                        return candidate
                    continue
                if validator.check_user(candidate) or (
                    check_owner and validator.check_owner(candidate)
                ):
                    if reader is None:
                        reader = pypdf.PdfReader(pdf_path)
                    if reader.decrypt(candidate):
                        return candidate
            except Exception:
                continue
        return None
    reader = pypdf.PdfReader(pdf_path)
    for candidate in candidates:
        try:
            if reader.decrypt(candidate):
                return candidate
        except Exception:
            continue
    return None


def _chunks(candidates: Iterable[str], size: int) -> Iterator[List[str]]:
    """Yield fixed-size lists from an iterable without loading it all in RAM."""
    chunk: List[str] = []
    for candidate in candidates:
        chunk.append(candidate)
        if len(chunk) >= size:
            yield chunk
            chunk = []
    if chunk:
        yield chunk


def _write_checkpoint(path: str, signature: str, next_chunk: int, tested: int) -> None:
    payload = {
        "signature": signature,
        "next_chunk": next_chunk,
        "tested": tested,
        "updated": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    os.replace(tmp, path)


def _read_checkpoint(path: str, signature: str) -> Tuple[int, int]:
    if not os.path.exists(path):
        return 0, 0
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError):
        return 0, 0
    if payload.get("signature") != signature:
        return 0, 0
    return int(payload.get("next_chunk", 0)), int(payload.get("tested", 0))


def _skip(iterator: Iterable[str], count: int) -> Iterator[str]:
    """Drops the first `count` candidates (used when resuming)."""
    if count <= 0:
        return iter(iterator)
    it = iter(iterator)
    for _ in range(count):
        try:
            next(it)
        except StopIteration:
            break
    return it


def _clone_writer_from_reader(reader):
    """Builds a writer cloning the (already decrypted) reader's document.

    Tries clone APIs in order of structural fidelity:
    ``PdfWriter(clone_from=...)`` (preserves attachments/AcroForm/outlines),
    then ``clone_document_from_reader``, then ``append``.  Returns
    ``(writer, payload_bytes)`` with the writer already serialised once
    for validation.  Raises if every approach fails or produces a writer
    with no pages for a non-empty source, so the caller can fall back to
    plain page-copying.
    """
    expected_pages = len(reader.pages)
    attempts = []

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

    attempts = [_via_clone_from, _via_clone_document, _via_append]
    last_exc: Optional[BaseException] = None
    for attempt in attempts:
        try:
            writer = attempt()
            if expected_pages and len(writer.pages) == 0:
                raise ValueError("cloned writer has no pages")
            # Validate the writer serialises before committing to it.
            buffer = io.BytesIO()
            writer.write(buffer)
            if not buffer.getvalue():
                raise ValueError("cloned writer produced no output")
            return writer, buffer.getvalue()
        except Exception as exc:  # try the next clone strategy
            last_exc = exc
            continue
    raise RuntimeError(f"structure-preserving clone failed: {last_exc}")


def _write_page_copy(pdf_path: str, password: str, output_path: str) -> None:
    """Historic fallback: fresh decrypted reader, copy pages only."""
    reader = pypdf.PdfReader(pdf_path)
    if not reader.decrypt(password):
        raise ValueError("Recovered password no longer decrypts the document")
    writer = pypdf.PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    with open(output_path, "wb") as handle:
        writer.write(handle)


def extract_decrypted(
    pdf_path: str,
    password: str,
    output_path: str,
    preserve_structure: bool = True,
) -> None:
    """Writes an unencrypted copy of the document using the recovered password.

    With ``preserve_structure=True`` (the default) the decrypted reader is
    first cloned into a new writer (``PdfWriter(clone_from=...)`` /
    ``clone_document_from_reader`` / ``append``), so document-level
    structure such as the AcroForm, attachments, outlines and annotations
    survives.  Any failure falls back to the historic page-copy behaviour.

    Note: signature *validity* cannot survive decryption/rewrite -- the
    structure is preserved, but cryptographic signature validity is not
    claimed for the output.

    With ``preserve_structure=False`` the historic page-copy behaviour is
    used directly.
    """
    reader = pypdf.PdfReader(pdf_path)
    if not reader.decrypt(password):
        raise ValueError("Recovered password no longer decrypts the document")

    if preserve_structure:
        try:
            _writer, payload = _clone_writer_from_reader(reader)
            with open(output_path, "wb") as handle:
                handle.write(payload)
            return
        except Exception:
            # Fall through to the page-copy fallback with a fresh reader
            # (clone attempts may have disturbed the original one).
            pass

    if preserve_structure:
        _write_page_copy(pdf_path, password, output_path)
    else:
        writer = pypdf.PdfWriter()
        for page in reader.pages:
            writer.add_page(page)
        with open(output_path, "wb") as handle:
            writer.write(handle)


class RecoveryEngine:
    """Runs candidate lists against a PDF with checkpoints and progress."""

    def __init__(
        self,
        pdf_path: str,
        chunk_size: int = 10000,
        checkpoint_path: Optional[str] = None,
        signature: str = "",
        progress: Optional[ProgressCallback] = None,
        check_owner: bool = False,
    ):
        if pypdf is None:
            raise RuntimeError("pypdf is not installed. Run: pip install pypdf")
        self.pdf_path = pdf_path
        self.chunk_size = max(1, chunk_size)
        self.checkpoint_path = checkpoint_path
        self.signature = signature
        self.progress = progress
        # Fast-validator owner checks roughly halve throughput; off by default
        # (document passwords are overwhelmingly user passwords).
        self.check_owner = check_owner

    def recover(
        self,
        candidates: Iterable[str],
        total: Optional[int] = None,
        workers: int = 1,
        output_path: Optional[str] = None,
        resume: bool = True,
        stop_after: Optional[int] = None,
    ) -> RecoveryResult:
        started = time.perf_counter()
        info = inspect_encryption(self.pdf_path)
        if not info.is_encrypted:
            return RecoveryResult(None, 0, 0.0, info=info)

        completed = 0
        tested_before = 0
        if resume and self.checkpoint_path:
            completed, tested_before = _read_checkpoint(self.checkpoint_path, self.signature)
            if completed:
                candidates = _skip(candidates, completed * self.chunk_size)

        if stop_after is not None:
            candidates = itertools.islice(candidates, stop_after)

        tested = tested_before
        self._notify(tested, total)

        password: Optional[str] = None
        if workers <= 1:
            password, tested = self._recover_serial(candidates, total, tested)
        else:
            password, tested = self._recover_parallel(
                candidates, total, tested, workers, completed
            )

        elapsed = time.perf_counter() - started
        if password and output_path:
            extract_decrypted(self.pdf_path, password, output_path)

        if password and self.checkpoint_path:
            try:
                os.remove(self.checkpoint_path)
            except OSError:
                pass

        return RecoveryResult(
            password=password,
            attempts=tested,
            elapsed_seconds=elapsed,
            output_path=output_path if password else None,
            info=info,
            checkpoint_path=self.checkpoint_path,
            resumed_from_chunk=completed,
            skipped_candidates=completed * self.chunk_size if completed else 0,
        )

    # -- internals -----------------------------------------------------------

    def _notify(self, tested: int, total: Optional[int]) -> None:
        if self.progress:
            self.progress(tested, total)

    def _recover_serial(
        self, candidates: Iterable[str], total: Optional[int], tested: int
    ) -> Tuple[Optional[str], int]:
        validator = _make_fast_validator(self.pdf_path)
        reader = None if validator is not None else pypdf.PdfReader(self.pdf_path)
        last_report = time.perf_counter()
        since_report = 0
        for candidate in candidates:
            tested += 1
            since_report += 1
            try:
                if validator is not None and _validator_needs_pypdf(candidate, validator):
                    if reader is None:
                        reader = pypdf.PdfReader(self.pdf_path)
                    ok = bool(reader.decrypt(candidate))
                elif validator is not None:
                    ok = validator.check_user(candidate) or (
                        self.check_owner and validator.check_owner(candidate)
                    )
                    if ok and reader is None:
                        reader = pypdf.PdfReader(self.pdf_path)
                    if ok and not reader.decrypt(candidate):
                        ok = False
                else:
                    ok = bool(reader.decrypt(candidate))
                if ok:
                    self._notify(tested, total)
                    return candidate, tested
            except Exception:
                pass
            if since_report >= self.chunk_size or time.perf_counter() - last_report > 1.0:
                since_report = 0
                last_report = time.perf_counter()
                self._notify(tested, total)
        self._notify(tested, total)
        return None, tested

    def _recover_parallel(
        self,
        candidates: Iterable[str],
        total: Optional[int],
        tested: int,
        workers: int,
        completed_chunks: int,
    ) -> Tuple[Optional[str], int]:
        pending: dict = {}
        finished: set[int] = set()
        next_to_record = completed_chunks
        found: Optional[str] = None
        window = max(4, workers * 4)
        last_checkpoint = time.perf_counter()
        chunk_iter = enumerate(_chunks(candidates, self.chunk_size))
        exhausted = False

        with ProcessPoolExecutor(max_workers=workers) as executor:
            while pending or not exhausted:
                while not exhausted and len(pending) < window:
                    try:
                        index, chunk = next(chunk_iter)
                    except StopIteration:
                        exhausted = True
                        break
                    future = executor.submit(
                        _test_chunk, (self.pdf_path, chunk, self.check_owner)
                    )
                    pending[future] = (index, len(chunk))

                if not pending:
                    continue

                done, _ = wait(list(pending.keys()), return_when=FIRST_COMPLETED)
                for future in done:
                    index, size = pending.pop(future)
                    try:
                        result = future.result()
                    except Exception:
                        continue
                    tested += size
                    finished.add(index)
                    while next_to_record in finished:
                        finished.discard(next_to_record)
                        next_to_record += 1
                    if result:
                        found = result
                        break
                    self._notify(tested, total)

                if found:
                    break

                if (
                    self.checkpoint_path
                    and time.perf_counter() - last_checkpoint > 2.0
                ):
                    _write_checkpoint(
                        self.checkpoint_path, self.signature, next_to_record, tested
                    )
                    last_checkpoint = time.perf_counter()

            if found:
                for future in pending:
                    future.cancel()

        if self.checkpoint_path and not found:
            _write_checkpoint(self.checkpoint_path, self.signature, next_to_record, tested)

        return found, tested


def render_recovery_header(info: EncryptionInfo) -> None:
    """Plain-text header used when Rich is unavailable."""
    print(f"[i] Encryption: {info.algorithm}")
    if info.version is not None:
        print(f"    Handler: V={info.version} R={info.revision} "
              f"key={info.key_bits or '?'} bits metadata_encrypted={info.encrypt_metadata}")
