"""Disk-backed wordlist corpus ingestion with streaming de-duplication.

``CorpusManager`` keeps every distinct word in an on-disk SQLite database
(keyed by the SHA-1 of the word), inserting in streamed batches of 1000
rows via ``INSERT OR IGNORE`` + ``executemany``.  Memory use during
ingestion/export is therefore bounded by one batch regardless of corpus
size, so corpora well beyond 2M entries can be ingested without loading
them into RAM.

Schema::

    words(sha1 TEXT PRIMARY KEY, word TEXT)
    meta(id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT, path TEXT,
         sha256 TEXT, lines INTEGER, added INTEGER, duplicates INTEGER,
         total INTEGER)

``total`` on an ingestion record is the corpus size after that ingestion.
There are no network calls: "refresh" simply means re-ingesting a local
file (optionally ``.gz``-compressed) into the same database.

Counting conventions (see :meth:`CorpusManager.ingest`): ``lines`` counts
non-empty candidate lines processed, blank lines are skipped, and
``lines == added + duplicates`` for every ingestion.  Lines are stripped
of their trailing ``\\r``/``\\n`` only, so candidates containing spaces are
preserved verbatim.
"""

from __future__ import annotations

import gzip
import hashlib
import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, Tuple, Union

__all__ = ["CorpusManager", "sha256_file"]

PathLike = Union[str, os.PathLike]

_BATCH_SIZE = 1000
_WORDS_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS words "
    "(sha1 TEXT PRIMARY KEY, word TEXT NOT NULL)"
)
_META_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS meta ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
    "label TEXT NOT NULL, "
    "path TEXT NOT NULL, "
    "sha256 TEXT NOT NULL, "
    "lines INTEGER NOT NULL, "
    "added INTEGER NOT NULL, "
    "duplicates INTEGER NOT NULL, "
    "total INTEGER NOT NULL)"
)


def sha256_file(path: PathLike) -> str:
    """Return the SHA-256 hex digest of *path*, read in streamed chunks.

    The digest covers the raw file bytes (for a ``.gz`` file that means the
    compressed bytes exactly as they are on disk).
    """
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _sha1_hex(word: str) -> str:
    return hashlib.sha1(word.encode("utf-8")).hexdigest()


def _coerce_word(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="ignore").rstrip("\r\n")
    text = value if isinstance(value, str) else str(value)
    return text.rstrip("\r\n")


class CorpusManager:
    """SQLite-backed corpus of distinct words with ingestion metadata."""

    def __init__(self, db_path: Optional[PathLike] = None) -> None:
        """Open (creating if needed) the corpus database.

        With ``db_path=None`` a database file is created in the system
        temporary directory and deleted by :meth:`close`; pass an explicit
        path to persist the corpus across instances.  No network access.
        """
        if db_path is None:
            fd, created = tempfile.mkstemp(prefix="destroyer_corpus_", suffix=".db")
            os.close(fd)
            self._db_path = created
            self._owned_temp = True
        else:
            self._db_path = str(db_path)
            self._owned_temp = False
            parent = Path(self._db_path).expanduser().parent
            if str(parent) and not parent.exists():
                parent.mkdir(parents=True, exist_ok=True)
        self._closed = False
        self._conn = sqlite3.connect(self._db_path)
        try:
            self._conn.execute("PRAGMA journal_mode=DELETE")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute(_WORDS_SCHEMA)
            self._conn.execute(_META_SCHEMA)
            self._conn.commit()
        except BaseException:
            self._conn.close()
            self._closed = True
            if self._owned_temp:
                _remove_quietly(self._db_path)
            raise

    # -- basic properties / lifecycle -------------------------------------

    @property
    def db_path(self) -> str:
        """Filesystem path of the underlying SQLite database."""
        return self._db_path

    def _ensure_open(self) -> None:
        if self._closed:
            raise ValueError("CorpusManager is closed")

    def close(self) -> None:
        """Close the database; an owned temporary database is deleted."""
        if self._closed:
            return
        self._closed = True
        try:
            self._conn.close()
        finally:
            if self._owned_temp:
                _remove_quietly(self._db_path)
                _remove_quietly(self._db_path + "-journal")
                _remove_quietly(self._db_path + "-wal")
                _remove_quietly(self._db_path + "-shm")

    def __enter__(self) -> "CorpusManager":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.close()
        return False

    # -- ingestion ----------------------------------------------------------

    def _ingest_iterable(
        self,
        iterable: Iterable[object],
        *,
        label: str,
        path: str,
        sha256: str,
    ) -> dict:
        self._ensure_open()
        lines = 0
        added = 0
        batch: List[Tuple[str, str]] = []

        def flush(current: List[Tuple[str, str]]) -> int:
            if not current:
                return 0
            before = self._conn.total_changes
            self._conn.executemany(
                "INSERT OR IGNORE INTO words(sha1, word) VALUES (?, ?)",
                current,
            )
            self._conn.commit()
            return self._conn.total_changes - before

        for raw in iterable:
            word = _coerce_word(raw)
            if not word:
                continue
            lines += 1
            batch.append((_sha1_hex(word), word))
            if len(batch) >= _BATCH_SIZE:
                added += flush(batch)
                batch = []
        added += flush(batch)

        duplicates = lines - added
        total = len(self)
        self._conn.execute(
            "INSERT INTO meta(label, path, sha256, lines, added, duplicates, total) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (label, str(path), sha256, lines, added, duplicates, total),
        )
        self._conn.commit()
        return {
            "label": label,
            "path": str(path),
            "sha256": sha256,
            "lines": lines,
            "added": added,
            "duplicates": duplicates,
            "total": total,
        }

    def ingest(self, path: PathLike, label: str = "") -> dict:
        """Stream the wordlist at *path* into the corpus.

        Supports plain-text files and ``.gz`` files (detected by suffix).
        Returns ``{label, path, sha256, lines, added, duplicates, total}``
        where ``sha256`` is over the raw file bytes, ``lines`` counts
        non-empty lines processed, ``added`` counts newly inserted words,
        ``duplicates`` counts lines already present (in the corpus or
        earlier in the same file), and ``total`` is the corpus size after
        ingestion.  The record is persisted in the ``meta`` table.
        """
        self._ensure_open()
        path_str = str(path)
        digest = sha256_file(path)
        if path_str.lower().endswith(".gz"):
            handle_context = gzip.open(path, "rt", encoding="utf-8", errors="ignore")
        else:
            handle_context = open(path, "r", encoding="utf-8", errors="ignore")
        with handle_context as handle:
            return self._ingest_iterable(handle, label=label, path=path_str, sha256=digest)

    def ingest_lines(self, iterable: Iterable[object], label: str = "") -> dict:
        """Stream in-memory *iterable* of words (``path``/``sha256`` empty)."""
        self._ensure_open()
        if isinstance(iterable, (str, bytes)):
            iterable = [_coerce_word(iterable)]
        return self._ingest_iterable(iterable, label=label, path="", sha256="")

    # -- queries ------------------------------------------------------------

    def __len__(self) -> int:
        """Number of distinct words in the corpus."""
        self._ensure_open()
        row = self._conn.execute("SELECT COUNT(*) FROM words").fetchone()
        return int(row[0]) if row else 0

    def contains(self, word: object) -> bool:
        """True if *word* is present in the corpus."""
        self._ensure_open()
        text = _coerce_word(word)
        if not text:
            return False
        row = self._conn.execute(
            "SELECT 1 FROM words WHERE sha1 = ? LIMIT 1", (_sha1_hex(text),)
        ).fetchone()
        return row is not None

    def __contains__(self, word: object) -> bool:
        return self.contains(word)

    def iter_words(self) -> Iterator[str]:
        """Yield distinct words in first-ingested (insertion) order."""
        self._ensure_open()
        cursor = self._conn.cursor()
        try:
            cursor.execute("SELECT word FROM words ORDER BY rowid")
            for (word,) in cursor:
                yield word
        finally:
            cursor.close()

    def export(self, output: PathLike, max_candidates: int = 0) -> int:
        """Write corpus words (insertion order) to *output*, one per line.

        ``max_candidates=0`` exports the whole corpus.  Returns the number
        of words written.  Streaming: words are fetched from the cursor
        one row at a time.  *output* may be a path or an open text stream.
        """
        self._ensure_open()
        limit = int(max_candidates) if max_candidates and int(max_candidates) > 0 else None
        written = 0
        write = getattr(output, "write", None)
        if callable(write):
            handle = output  # type: ignore[assignment]
            close_handle = False
        else:
            handle = open(output, "w", encoding="utf-8", newline="\n")  # type: ignore[arg-type]
            close_handle = True
        try:
            cursor = self._conn.cursor()
            try:
                cursor.execute("SELECT word FROM words ORDER BY rowid")
                for (word,) in cursor:
                    if limit is not None and written >= limit:
                        break
                    handle.write(word + "\n")
                    written += 1
            finally:
                cursor.close()
        finally:
            if close_handle:
                handle.close()
        return written

    def sources(self) -> List[dict]:
        """Return persisted ingestion records, oldest first.

        Each record is ``{label, path, sha256, lines, added, duplicates,
        total}`` with integer counts.
        """
        self._ensure_open()
        cursor = self._conn.execute(
            "SELECT label, path, sha256, lines, added, duplicates, total "
            "FROM meta ORDER BY id"
        )
        records: List[dict] = []
        for label, path, sha256, lines, added_, duplicates, total in cursor:
            records.append(
                {
                    "label": label,
                    "path": path,
                    "sha256": sha256,
                    "lines": int(lines),
                    "added": int(added_),
                    "duplicates": int(duplicates),
                    "total": int(total),
                }
            )
        return records


def _remove_quietly(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass
