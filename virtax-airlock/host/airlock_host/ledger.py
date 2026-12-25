"""The ledger: one append-only file of what crossed the airlock, each line chained to the last.

It holds counts, types and machine ids, never a value. The chain is RedactGate's
(`app.audit.compute_event_hash`), keyed from the master key.
"""

from __future__ import annotations

import json
import time
from collections import deque
from pathlib import Path
from typing import Any

from app.audit import GENESIS_HASH, compute_event_hash


class Ledger:
    def __init__(self, path: Path, key: bytes, *, keep: int = 5000) -> None:
        self._path = path
        self._key = key
        self._recent: deque[dict[str, Any]] = deque(maxlen=keep)
        self._last = GENESIS_HASH
        self._seq = 0
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            self._take_up(path)
        self._file = path.open("a", encoding="utf-8")

    def _take_up(self, path: Path) -> None:
        text = path.read_text(encoding="utf-8")
        whole = text[: text.rfind("\n") + 1]
        if whole != text:  # a line cut short by a crash was never answered for
            path.write_text(whole, encoding="utf-8")
        for line in whole.splitlines():
            entry = json.loads(line)
            self._recent.append(entry)
            self._last, self._seq = entry["hash"], entry["seq"]

    def write(self, event: str, machine: str, **what: Any) -> dict[str, Any]:
        self._seq += 1
        entry = {"seq": self._seq, "at": round(time.time(), 3), "event": event, "machine": machine, **what}
        entry["prev"] = self._last
        entry["hash"] = compute_event_hash(self._last, entry, self._key)
        self._last = entry["hash"]
        self._file.write(json.dumps(entry, separators=(",", ":")) + "\n")
        self._file.flush()
        self._recent.append(entry)
        return entry

    def recent(self, machine: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        found = [e for e in self._recent if machine is None or e["machine"] == machine]
        return found[-limit:]

    def broken_at(self) -> int | None:
        """The first entry of the file that does not follow from the one before; None when all do."""
        prev = GENESIS_HASH
        with self._path.open(encoding="utf-8") as lines:
            for number, line in enumerate(lines, start=1):
                entry = json.loads(line)
                said = entry.pop("hash")
                if entry["prev"] != prev or compute_event_hash(prev, entry, self._key) != said:
                    return number
                prev = said
        return None
