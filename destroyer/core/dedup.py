"""
Memory-Bounded Deduplication Module
===================================

Role in Architecture:
---------------------
Provides high-speed, memory-bounded uniqueness filtering to suppress duplicate
password candidates emitted by overlapping sub-generators or permutation loops.

Where and How Used:
-------------------
- Instantiated within `destroyer.core.streamer.StreamWriter`.
- Evaluated on each candidate token via `is_unique(candidate)` prior to disk flush.

Algorithmic Details:
--------------------
- Uses a hash table (`set[str]`) for average-case $O(1)$ membership checks.
- Enforces an upper capacity bound (default: 1,500,000 entries, ~90 MB RAM).
- When the set cardinality exceeds capacity, the cache resets its window, maintaining
  strict memory constraints regardless of wordlist scale.
"""

from __future__ import annotations

from typing import Set


class MemoryBoundedDeduplicator:
    """
    Capacity-bounded hash set for real-time stream deduplication.

    Attributes:
        capacity: Maximum number of distinct strings retained in the set before reset.
    """

    def __init__(self, capacity: int = 1_500_000) -> None:
        """
        Initialize deduplicator.

        Args:
            capacity: Maximum number of candidate hashes retained concurrently.
        """
        self.capacity: int = capacity
        self._seen: Set[str] = set()

    def is_unique(self, candidate: str) -> bool:
        """
        Check if candidate has been seen. If unique, records and returns True.

        Args:
            candidate: Candidate string to inspect.

        Returns:
            True if the candidate was unique and added, False otherwise.
        """
        if candidate in self._seen:
            return False

        self._seen.add(candidate)
        if len(self._seen) > self.capacity:
            self._seen.clear()

        return True

    def reset(self) -> None:
        """Clear all tracked entries."""
        self._seen.clear()

    def __len__(self) -> int:
        return len(self._seen)
