"""
SafeChat — Custom Hash Map
O(1) average-case lookup for user session and key caching.
Polynomial rolling hash with separate chaining collision resolution.
"""


class HashEntry:
    """Single entry in a hash bucket chain."""

    def __init__(self, key: str, value):
        self.key = key
        self.value = value
        self.next = None


class HashMap:
    """
    Custom hash map: polynomial rolling hash, separate chaining.
    Default 256 buckets → low load factor → O(1) avg complexity.
    """

    def __init__(self, size: int = 256):
        self._size = size
        self._buckets = [None] * self._size
        self._count = 0

    def _hash(self, key: str) -> int:
        """Polynomial rolling hash. Time complexity: O(k), k=key length."""
        h = 0
        for ch in key:
            h = (h * 31 + ord(ch)) % self._size
        return h

    def insert(self, key: str, value) -> None:
        """Insert or update. Time complexity: O(1) avg."""
        idx = self._hash(key)
        node = self._buckets[idx]
        while node:
            if node.key == key:
                node.value = value
                return
            node = node.next
        entry = HashEntry(key, value)
        entry.next = self._buckets[idx]
        self._buckets[idx] = entry
        self._count += 1

    def get(self, key: str):
        """Retrieve value. Returns None if missing. Time complexity: O(1) avg."""
        idx = self._hash(key)
        node = self._buckets[idx]
        while node:
            if node.key == key:
                return node.value
            node = node.next
        return None

    def delete(self, key: str) -> bool:
        """Delete by key. Returns True if deleted. Time complexity: O(1) avg."""
        idx = self._hash(key)
        node = self._buckets[idx]
        prev = None
        while node:
            if node.key == key:
                if prev:
                    prev.next = node.next
                else:
                    self._buckets[idx] = node.next
                self._count -= 1
                return True
            prev = node
            node = node.next
        return False

    def contains(self, key: str) -> bool:
        """Check existence. Time complexity: O(1) avg."""
        return self.get(key) is not None

    def keys(self) -> list:
        """All keys. Time complexity: O(n+m)."""
        result = []
        for bucket in self._buckets:
            node = bucket
            while node:
                result.append(node.key)
                node = node.next
        return result

    def values(self) -> list:
        """All values. Time complexity: O(n+m)."""
        result = []
        for bucket in self._buckets:
            node = bucket
            while node:
                result.append(node.value)
                node = node.next
        return result

    def __len__(self):
        return self._count
