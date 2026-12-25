"""What the guest looks for in its memory, said without saying it.

Before a capture the guest service searches the machine's RAM for the protected values. If
it were handed the values, the search itself would put them back into the memory it is
about to declare clean. So it gets fingerprints: a mixed 8-byte prefix to filter on and a
salted SHA-256 to be sure. `guest/src/watch.rs` computes the same two.
"""

from __future__ import annotations

from collections.abc import Iterable
from hashlib import sha256

MIN_BYTES = 8
MAX_BYTES = 256
_MASK = (1 << 64) - 1


def mix(x: int) -> int:
    """splitmix64's finaliser: a bijection on 64 bits."""
    x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & _MASK
    x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & _MASK
    return x ^ (x >> 31)


def print_of(needle: bytes, salt: bytes) -> dict[str, object]:
    prefix = int.from_bytes(needle[:8], "little") ^ int.from_bytes(salt[:8], "little")
    return {
        "len": len(needle),
        "prefix": f"{mix(prefix):016x}",
        "hash": sha256(salt + needle).hexdigest()[:32],
    }


def watch_list(values: Iterable[str], salt: bytes) -> tuple[list[dict[str, object]], int]:
    """Fingerprints of each value as UTF-8 and UTF-16, and how many were too short to search for."""
    needles: set[bytes] = set()
    skipped = 0
    for value in set(values):
        utf8 = value.encode()
        if len(utf8) < MIN_BYTES:
            skipped += 1
        for needle in (utf8, value.encode("utf-16-le")):
            if len(needle) >= MIN_BYTES:
                needles.add(needle[:MAX_BYTES])
    return [print_of(n, salt) for n in sorted(needles)], skipped
